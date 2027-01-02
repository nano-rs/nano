// SPDX-License-Identifier: AGPL-3.0-or-later

//! `OCSF-Seg v3` Zero-`unsafe` Compact Binary Footer + Out-of-Line Binary Blob Arena (`T3.1`).
//!
//! Eliminates `serde_json` decimal-integer-array inflation (`[12,204,9,...]` ~3.8× bloat on
//! `fsst_sym_table`, `col_zstd_dict`, `MiniBlockDir` blooms, `id_filter_bytes`, and `[u8; 16]`
//! UUID bounds) and repeated JSON key/path parsing while using **zero `unsafe` code** and
//! **zero new crates**:
//!
//! - **Self-contained tail envelope (`[footer_offset .. footer_offset + footer_len]`):**
//!   Preserves the exact 12-byte `.seg` preamble (`OCSFSEG1` + `format_version: u32`) and
//!   52-byte trailing trailer (`[footer_offset: u64][footer_len: u32][sha256: 32B][OCSFSEG1]`),
//!   so `SegmentReader::open_header`, `SegmentReader::open_source`, and `catalog.rs` catalog
//!   rebuild still read the entire footer + blob arena in **1 tail-GET**!
//! - **60-byte `SEG3` Header:**
//!   Starts with `b"SEG3"` (disjoint from Zstd frame magic `0x28 B5 2F FD` and JSON `{`), carries
//!   `format_version`, `min_reader_revision`, `writer_revision`, adaptive compression `flags`,
//!   exact stored/uncompressed sizes, and three domain-separated `xxh3_64` checksums
//!   (`header_xxh3_64`, `blob_arena_xxh3_64`, `footer_body_xxh3_64`) verified **before** any
//!   decompression or decoding.
//! - **Out-of-line Binary Blob Arena (immediately preceding the v3 binary footer body):**
//!   Stores raw binary metadata blobs (`id_filter_bytes`, per-stripe/mini-block blooms,
//!   `fsst_sym_table`, `col_zstd_dict`) deduplicated and addressed by `(offset: u32, len: u32)`.
//!   Adaptively Zstd-compressed only when compression genuinely shrinks the arena, so high-entropy
//!   `BinaryFuse` arenas are borrowed zero-copy directly from the envelope with 0 decompression CPU!
//! - **Interned String Table + Dense Flat Directory (`SegV3Directory`):**
//!   Interns all column paths, array paths, source types, tenant IDs, and metadata keys ONCE in a
//!   segment-level string table (`Vec<String>`), referenced by compact `varint_u32` IDs across
//!   every stripe, and packs all `ColumnChunkMeta` / `MiniChunkMeta` flags + additive zone maps
//!   (`min_u64`, `max_u64`, `small_int_mask`, `null_count`, `trigram_index_version`,
//!   `seg_raw_filter_*`, `parser_revisions`, `stripe_checksums_xxh3`, `enrichment_provenance`).
//! - **Strict CF4 Corrupt-Input Hardening:**
//!   Pre-validates EVERY count against both hard `MAX_V3_*` caps AND remaining input bytes before
//!   every `Vec::with_capacity`, uses checked arithmetic on every slice bound, validates every
//!   enum tag / UTF-8 string / `BlobRef`, and returns clean `StorageError` with 0 panics and 0 OOMs.

use crate::storage::dremel::ColumnDtype;
use crate::storage::filter::FuseFilter;
use crate::storage::writer::{
    ArrayDirectory, ColumnChunkMeta, ColumnCodec, MiniBlockDir, MiniChunkMeta, RawOcsfChunkMeta,
    SegmentFooter, SourceTypeRange, StripeDirectory, SuperBlockDir,
};
use crate::storage::{
    zstd_decode_stream_bounded, Result, StorageError, MAX_DECOMPRESSED_CHUNK_BYTES,
    SEGMENT_FORMAT_VERSION_V3,
};
use crate::types::{EnrichmentProvenanceEntry, OcsfVersion, SegmentMeta};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

/// 4-byte magic prefix for `.seg` v3 compact binary footer envelopes.
/// Cannot collide with Zstd frame magic (`0x28 0xB5 0x2F 0xFD`) or JSON (`{`).
pub const SEG3_FOOTER_MAGIC: [u8; 4] = *b"SEG3";

/// Fixed byte length of the `SEG3` envelope header.
pub const SEG3_HEADER_LEN: usize = 60;

/// Current `.seg` v3 binary footer writer revision:
/// - `1`: initial `SEG3` binary envelope + out-of-line blob arena.
/// - `2`: optional `COL_FLAG_TIME_EQ_EVENT_TIME` (1-bit `"time" == _event_time_ms` elision).
pub const SEG3_WRITER_REVISION: u32 = 2;
/// Newest `.seg` v3 binary footer revision this reader supports.
pub const SEG3_READER_REVISION: u32 = 2;
/// Oldest `.seg` v3 reader revision that can read segments without `has_time_eq_event_time`.
pub const SEG3_MIN_READER_REVISION: u32 = 1;
/// Oldest `.seg` v3 reader revision that understands `COL_FLAG_TIME_EQ_EVENT_TIME` chunks.
pub const SEG3_MIN_READER_REVISION_TIME_ELISION: u32 = 2;

/// Envelope flag: out-of-line binary blob arena is Zstd-compressed.
pub const SEG3_FLAG_BLOB_ARENA_ZSTD: u32 = 1 << 0;
/// Envelope flag: v3 binary footer body is Zstd-compressed.
pub const SEG3_FLAG_FOOTER_BODY_ZSTD: u32 = 1 << 1;
const SEG3_KNOWN_FLAGS_MASK: u32 = SEG3_FLAG_BLOB_ARENA_ZSTD | SEG3_FLAG_FOOTER_BODY_ZSTD;

/// Domain-separated `xxh3_64` integrity seeds for header, blob arena, and footer body.
const SEG3_SEED_HEADER: u64 = 0x5345_4733_4844_5231; // "SEG3HDR1"
const SEG3_SEED_ARENA: u64 = 0x5345_4733_4152_4E31; // "SEG3ARN1"
const SEG3_SEED_BODY: u64 = 0x5345_4733_424F_4431; // "SEG3BOD1"

// =============================================================================
// Strict CF4 Pre-Validation Caps (enforced BEFORE every `Vec::with_capacity`)
// =============================================================================

pub const MAX_V3_STRINGS: usize = 131_072;
pub const MAX_V3_STRING_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_V3_SINGLE_STRING_BYTES: usize = 65_536;
pub const MAX_V3_HYDRATED_FOOTER_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_V3_STRIPES: usize = 65_536;
pub const MAX_V3_COLS_PER_STRIPE: usize = 4_096;
pub const MAX_V3_ARRAYS_PER_STRIPE: usize = 2_048;
pub const MAX_V3_ARRAY_LEVELS: usize = 16;
pub const MAX_V3_MINI_CHUNKS_PER_COL: usize = 4_096;
pub const MAX_V3_MINI_BLOCKS_PER_STRIPE: usize = 4_096;
pub const MAX_V3_SUPER_BLOCKS_PER_STRIPE: usize = 1_024;
pub const MAX_V3_ID_RANGES_PER_BLOCK: usize = 65_536;
pub const MAX_V3_SOURCE_TYPES: usize = 65_536;
pub const MAX_V3_SECTION_ENTRIES: usize = 256;
pub const MAX_V3_ENRICHMENT_ENTRIES: usize = 4_096;
pub const MAX_V3_RAW_OCSF_CHUNKS: usize = 65_536;
pub const MAX_V3_BLOB_ARENA_BYTES: usize = MAX_DECOMPRESSED_CHUNK_BYTES;
pub const MAX_V3_FOOTER_UNCOMPRESSED_BYTES: usize = MAX_DECOMPRESSED_CHUNK_BYTES;

/// Cumulative safety caps across an entire segment footer.
const MAX_V3_TOTAL_COLUMNS: usize = 1_048_576;
const MAX_V3_TOTAL_MINI_CHUNKS: usize = 2_097_152;
const MAX_V3_TOTAL_ID_RANGES: usize = 2_097_152;
const MAX_V3_TOTAL_MINI_BLOCKS: usize = 262_144;
const MAX_V3_TOTAL_SUPER_BLOCKS: usize = 262_144;
const MAX_V3_TOTAL_ARRAYS: usize = 262_144;
pub const MAX_V3_REF_COLUMNS_PER_COL: usize = 256;
const MAX_V3_TOTAL_REF_COLUMNS: usize = 2_097_152;

// ColumnChunkMeta flag bits (`u16`).
const COL_FLAG_MSG_EQ_RAW: u16 = 1 << 0;
const COL_FLAG_UID_EQ_ID: u16 = 1 << 1;
const COL_FLAG_POLYMORPHIC: u16 = 1 << 2;
const COL_FLAG_SUPER_CHUNKED: u16 = 1 << 3;
const COL_FLAG_MINI_CHUNKS: u16 = 1 << 4;
const COL_FLAG_FSST_SYM_TABLE: u16 = 1 << 5;
const COL_FLAG_COL_ZSTD_DICT: u16 = 1 << 6;
const COL_FLAG_XXH3_64: u16 = 1 << 7;
const COL_FLAG_MIN_U64: u16 = 1 << 8;
const COL_FLAG_MAX_U64: u16 = 1 << 9;
const COL_FLAG_SMALL_INT_MASK: u16 = 1 << 10;
const COL_FLAG_NULL_COUNT: u16 = 1 << 11;
const COL_FLAG_TIME_EQ_EVENT_TIME: u16 = 1 << 12;
const COL_FLAG_REF_COLUMNS: u16 = 1 << 13;
const COL_FLAGS_KNOWN_MASK: u16 = (1 << 14) - 1;

// StripeDirectory flag bits (`u8`).
const STRIPE_FLAG_XXH3_64: u8 = 1 << 0;
const STRIPE_FLAG_FILTER_XXH3_64: u8 = 1 << 1;
const STRIPE_FLAG_ID_FILTER_BLOB: u8 = 1 << 2;
const STRIPE_FLAG_ZSTD_DICT: u8 = 1 << 3;
const STRIPE_FLAG_SUPER_BLOCKS: u8 = 1 << 4;
const STRIPE_FLAGS_KNOWN_MASK: u8 = (1 << 5) - 1;

// Top-level footer flag bits (`u8`).
const TOP_FLAG_SEG_RAW_FILTER_XXH3: u8 = 1 << 0;
const TOP_FLAG_ID_FILTER_BLOB: u8 = 1 << 1;
const TOP_FLAGS_KNOWN_MASK: u8 = (1 << 2) - 1;

// MiniBlockDir flag bits (`u8`).
const MB_FLAG_ID_FILTER_BLOB: u8 = 1 << 0;
const MB_FLAGS_KNOWN_MASK: u8 = 1;

// MiniChunkMeta flag bits packed into high nibble of `mc_codec_flags: u8`.
const MC_FLAG_USES_STRIPE_DICT: u8 = 1 << 4;
const MC_FLAG_XXH3_64: u8 = 1 << 5;
const MC_FLAGS_RESERVED_MASK: u8 = 0b1100_0000;

/// Minimum encoded byte widths per element for strict CF4 pre-allocation guards.
const MIN_BYTES_SOURCE_TYPE_ID: usize = 2;
const MIN_BYTES_SECTION_ENTRY: usize = 9; // StringId(>=1) + u64(8)
const MIN_BYTES_ENRICHMENT_ENTRY: usize = 11; // 3*StringId(>=3) + i64(8)
const MIN_BYTES_SOURCE_TYPE_COUNT: usize = 10; // u16(2) + u64(8)
const MIN_BYTES_SOURCE_TYPE_NAME: usize = 3; // u16(2) + StringId(>=1)
const MIN_BYTES_SOURCE_TYPE_RANGE: usize = 5; // u16(2) + StringId(>=1) + 2*varint_u32(>=2)
const MIN_BYTES_RAW_OCSF_CHUNK: usize = 56; // u32(4) + 2*[u8;16](32) + u64(8) + 3*u32(12)
const MIN_BYTES_PARSER_REV: usize = 3; // u16(2) + StringId(>=1)
const MIN_BYTES_STRIPE: usize = 52;
const MIN_BYTES_ID_RANGE: usize = 36; // u16(2) + 2*varint_u32(>=2) + 2*[u8;16](32)
const MIN_BYTES_MINI_BLOCK: usize = 13; // flags(1) + 2*varint_u32(>=2) + u64(8) + varint_u32(>=1) + cnt(>=1)
const MIN_BYTES_SUPER_BLOCK: usize = 11; // 2*varint_u32(>=2) + u64(8) + varint_u32(>=1)
const MIN_BYTES_COL_CHUNK: usize = 6; // flags(2) + codec_dtype(1) + 3*varint(>=3)
const MIN_BYTES_NAMED_COL: usize = 7; // StringId(>=1) + col_chunk(>=6)
const MIN_BYTES_MINI_CHUNK: usize = 5; // codec_flags(1) + 4*varint(>=4)
const MIN_BYTES_ARRAY_DIR: usize = 4; // 2*StringId(>=2) + 2*cnt(>=2)
const MIN_BYTES_REF_COL: usize = 1; // StringId(>=1)

#[inline]
fn corrupt(detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind: "OCSF-Seg v3 footer",
        detail: detail.into(),
    }
}

/// Reference to a raw binary byte slice inside the out-of-line binary blob arena.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobRef {
    pub offset: u32,
    pub len: u32,
}

impl BlobRef {
    pub const EMPTY: Self = Self { offset: 0, len: 0 };

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Decoded `SEG3` 60-byte envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seg3Header {
    pub format_version: u32,
    pub min_reader_revision: u32,
    pub writer_revision: u32,
    pub flags: u32,
    pub blob_arena_stored_len: u32,
    pub blob_arena_uncompressed_len: u32,
    pub blob_arena_xxh3_64: u64,
    pub footer_body_stored_len: u32,
    pub footer_body_uncompressed_len: u32,
    pub footer_body_xxh3_64: u64,
    pub header_xxh3_64: u64,
}

/// Compact interned `SegmentMeta` inside [`SegV3Directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3SegmentMeta {
    pub segment_id: u32,
    pub path: u32,
    pub tenant_id: u32,
    pub class_uid: u32,
    pub ocsf_version: OcsfVersion,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub row_count: u64,
    pub stripe_count: u32,
    pub raw_wire_bytes: u64,
    pub segment_file_bytes: u64,
    pub source_type_ids: Vec<u16>,
    pub section_bytes: Vec<(u32, u64)>,
    pub enrichment_provenance: Vec<(u32, u32, u32, i64)>,
    pub source_type_counts: Vec<(u16, u64)>,
    pub source_type_names: Vec<(u16, u32)>,
}

/// Compact interned `SourceTypeRange` inside [`SegV3Directory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3SourceTypeRange {
    pub source_type_id: u16,
    pub source_type_id_str: u32,
    pub row_start: u32,
    pub row_end: u32,
}

/// Half-open index range `(start, len)` into one of [`SegV3Directory`]'s flat pools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlatSpan {
    pub start: u32,
    pub len: u32,
}

impl FlatSpan {
    #[inline]
    pub fn as_range(self) -> std::ops::Range<usize> {
        let s = self.start as usize;
        s..s.saturating_add(self.len as usize)
    }

    #[inline]
    pub fn slice<'a, T>(self, pool: &'a [T], label: &str) -> Result<&'a [T]> {
        let start = self.start as usize;
        let end = start
            .checked_add(self.len as usize)
            .ok_or_else(|| corrupt(format!("{label} span offset+len overflow")))?;
        pool.get(start..end).ok_or_else(|| {
            corrupt(format!(
                "{label} span {start}..{end} out of bounds for pool len {}",
                pool.len()
            ))
        })
    }
}

/// Compact flat column chunk descriptor referencing `mini_chunks` via [`FlatSpan`] and
/// binary metadata blobs via [`BlobRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3ColumnChunk {
    pub codec: ColumnCodec,
    pub dtype: ColumnDtype,
    pub offset: u64,
    pub len: u32,
    pub uncompressed_len: u32,
    pub flags: u16,
    pub mini_chunks: FlatSpan,
    pub fsst_sym_table: BlobRef,
    pub col_zstd_dict: BlobRef,
    pub xxh3_64: Option<u64>,
    pub min_u64: Option<u64>,
    pub max_u64: Option<u64>,
    pub small_int_mask: Option<u64>,
    pub null_count: Option<u32>,
    pub ref_columns: FlatSpan,
}

/// Compact flat `(interned_name_id, V3ColumnChunk)` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3NamedColumn {
    pub name_id: u32,
    pub chunk: V3ColumnChunk,
}

/// Compact flat array directory entry inside [`SegV3Directory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3ArrayEntry {
    pub map_key_id: u32,
    pub array_path_id: u32,
    pub level_chunks: FlatSpan,
    pub leaf_columns: FlatSpan,
}

/// Compact flat mini-block directory entry inside [`SegV3Directory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3MiniBlockEntry {
    pub row_start: u32,
    pub row_count: u32,
    pub data_offset: u64,
    pub data_len: u32,
    pub id_ranges: FlatSpan,
    pub id_filter_blob: BlobRef,
}

/// Compact flat stripe directory entry inside [`SegV3Directory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3StripeEntry {
    pub stripe_idx: u32,
    pub row_start: u32,
    pub row_count: u32,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub source_type_ids: FlatSpan,
    pub data_offset: u64,
    pub data_len: u32,
    pub compact_offset: u64,
    pub compact_len: u32,
    pub zstd_dict_offset: u64,
    pub zstd_dict_len: u32,
    pub zstd_dict_uncomp_len: u32,
    pub mini_blocks: FlatSpan,
    pub super_blocks: FlatSpan,
    pub id_ranges: FlatSpan,
    pub id_filter_blob: BlobRef,
    pub columns: FlatSpan,
    pub arrays: FlatSpan,
    pub filter_offset: u64,
    pub filter_len: u32,
    pub xxh3_64: Option<u64>,
    pub filter_xxh3_64: Option<u64>,
}

/// Compact, zero-`unsafe`, interned & flat in-memory directory for a `.seg` v3 footer.
///
/// Stores every repeated string once in `strings` and every binary blob in one contiguous
/// `blob_arena`, with zero `BTreeMap` node allocations across stripes (typically 3×–5× smaller
/// heap footprint than hydrated `SegmentFooter`).
#[derive(Debug, Clone)]
pub struct SegV3Directory {
    pub format_version: u32,
    pub writer_revision: u32,
    pub min_reader_revision: u32,
    pub ocsf_version: OcsfVersion,
    pub class_uid: u32,
    pub trigram_index_version: u8,
    pub seg_raw_filter_offset: u64,
    pub seg_raw_filter_len: u32,
    pub seg_raw_filter_xxh3_64: Option<u64>,
    pub id_filter_blob: BlobRef,
    pub strings: Vec<String>,
    pub blob_arena: Vec<u8>,
    pub meta: V3SegmentMeta,
    pub source_type_ranges: Vec<V3SourceTypeRange>,
    pub all_scalar_column_ids: Vec<u32>,
    pub all_array_path_ids: Vec<u32>,
    pub shredded_unmapped_path_ids: Vec<u32>,
    pub raw_ocsf_chunks: Vec<RawOcsfChunkMeta>,
    pub stripe_checksums_xxh3: Vec<u64>,
    pub parser_revisions: Vec<(u16, u32)>,
    pub stripes: Vec<V3StripeEntry>,
    pub stripe_columns: Vec<V3NamedColumn>,
    pub stripe_arrays: Vec<V3ArrayEntry>,
    pub array_level_chunks: Vec<V3ColumnChunk>,
    pub array_leaf_columns: Vec<V3NamedColumn>,
    pub mini_chunks: Vec<MiniChunkMeta>,
    pub mini_blocks: Vec<V3MiniBlockEntry>,
    pub super_blocks: Vec<SuperBlockDir>,
    pub stripe_source_type_ids: Vec<u16>,
    pub id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])>,
    pub col_ref_column_ids: Vec<u32>,
}

/// Result of single-pass `.seg` v3 decoding tailored for `SegmentReader::open_header` /
/// `open_source`: `FuseFilter`s are decoded directly from out-of-line blob-arena slices without
/// allocating intermediate `id_filter_bytes` buffers, and all hydrated `Vec`s use exact capacity.
pub(crate) struct DecodedV3ReaderFooter {
    pub footer: SegmentFooter,
    pub id_filter: Option<FuseFilter>,
    pub stripe_id_filters: Vec<Option<FuseFilter>>,
    pub mb_id_filters: Vec<Vec<Option<FuseFilter>>>,
}

// =============================================================================
// Primitive Binary Codec Helpers (Zero `unsafe`, Deterministic Little-Endian)
// =============================================================================

#[inline]
fn encode_ocsf_version(v: OcsfVersion) -> u16 {
    v.to_u16()
}

#[inline]
fn decode_ocsf_version(raw: u16) -> Result<OcsfVersion> {
    match raw {
        108 => Ok(OcsfVersion::V1_8),
        109 => Ok(OcsfVersion::V1_9),
        110 => Ok(OcsfVersion::V1_10),
        200 => Ok(OcsfVersion::V2_0),
        other => Err(corrupt(format!("unknown OcsfVersion tag {other}"))),
    }
}

#[inline]
fn encode_codec(c: ColumnCodec) -> u8 {
    match c {
        ColumnCodec::ZstdBinary => 0,
        ColumnCodec::FsstZstd => 1,
        ColumnCodec::ZstdStrings => 2,
        ColumnCodec::DictZstdStrings => 3,
        ColumnCodec::Ipv4Zstd => 4,
        ColumnCodec::HexZstd => 5,
        ColumnCodec::UnmappedTailZstd => 6,
        ColumnCodec::ClpZstd => 7,
        ColumnCodec::Fixed16DeltaZstd => 8,
        ColumnCodec::SkeletonRefZstd => 9,
        ColumnCodec::UuidZstd => 10,
        ColumnCodec::CloneElision => 11,
        ColumnCodec::FdElision => 12,
    }
}

#[inline]
fn decode_codec(tag: u8) -> Result<ColumnCodec> {
    match tag {
        0 => Ok(ColumnCodec::ZstdBinary),
        1 => Ok(ColumnCodec::FsstZstd),
        2 => Ok(ColumnCodec::ZstdStrings),
        3 => Ok(ColumnCodec::DictZstdStrings),
        4 => Ok(ColumnCodec::Ipv4Zstd),
        5 => Ok(ColumnCodec::HexZstd),
        6 => Ok(ColumnCodec::UnmappedTailZstd),
        7 => Ok(ColumnCodec::ClpZstd),
        8 => Ok(ColumnCodec::Fixed16DeltaZstd),
        9 => Ok(ColumnCodec::SkeletonRefZstd),
        10 => Ok(ColumnCodec::UuidZstd),
        11 => Ok(ColumnCodec::CloneElision),
        12 => Ok(ColumnCodec::FdElision),
        other => Err(corrupt(format!("unknown ColumnCodec tag {other}"))),
    }
}

#[inline]
fn encode_dtype(d: ColumnDtype) -> u8 {
    match d {
        ColumnDtype::String => 0,
        ColumnDtype::Int64 => 1,
        ColumnDtype::UInt64 => 2,
        ColumnDtype::Float64 => 3,
        ColumnDtype::Bool => 4,
        ColumnDtype::Fixed16 => 5,
    }
}

#[inline]
fn decode_dtype(tag: u8) -> Result<ColumnDtype> {
    match tag {
        0 => Ok(ColumnDtype::String),
        1 => Ok(ColumnDtype::Int64),
        2 => Ok(ColumnDtype::UInt64),
        3 => Ok(ColumnDtype::Float64),
        4 => Ok(ColumnDtype::Bool),
        5 => Ok(ColumnDtype::Fixed16),
        other => Err(corrupt(format!("unknown ColumnDtype tag {other}"))),
    }
}

#[inline]
fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn write_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn write_blob_ref(r: BlobRef, out: &mut Vec<u8>) {
    write_varint_u32(r.offset, out);
    write_varint_u32(r.len, out);
}

/// Safe bounds-checked little-endian cursor over an immutable byte slice.
struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| corrupt("cursor offset overflow"))?;
        if end > self.buf.len() {
            return Err(corrupt(format!(
                "truncated v3 footer: needed {len} bytes at {}, only {} remain",
                self.pos,
                self.remaining()
            )));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    #[inline]
    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8> {
        let [b] = self.read_fixed::<1>()?;
        Ok(b)
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    #[inline]
    fn read_i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.read_fixed::<8>()?))
    }

    #[inline]
    fn read_varint_u32(&mut self) -> Result<u32> {
        let mut out: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let b = self.read_u8()?;
            if shift == 28 && b >= 16 {
                return Err(corrupt("varint_u32 overflow"));
            }
            out |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(corrupt("unterminated varint_u32"))
    }

    #[inline]
    fn read_varint_u64(&mut self) -> Result<u64> {
        let mut out: u64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..10 {
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return Err(corrupt("varint_u64 overflow"));
            }
            out |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(corrupt("unterminated varint_u64"))
    }

    #[inline]
    fn read_blob_ref(&mut self) -> Result<BlobRef> {
        let offset = self.read_varint_u32()?;
        let len = self.read_varint_u32()?;
        Ok(BlobRef { offset, len })
    }

    /// Read a `varint_u32` collection length and pre-validate it against BOTH `max_cap` AND
    /// `self.remaining() / min_elem_bytes` BEFORE any `Vec::with_capacity` call (CF4).
    #[inline]
    fn read_checked_count(
        &mut self,
        label: &str,
        max_cap: usize,
        min_elem_bytes: usize,
    ) -> Result<usize> {
        let count = self.read_varint_u32()? as usize;
        self.validate_count(label, count, max_cap, min_elem_bytes)
    }

    #[inline]
    fn validate_count(
        &self,
        label: &str,
        count: usize,
        max_cap: usize,
        min_elem_bytes: usize,
    ) -> Result<usize> {
        if count > max_cap {
            return Err(corrupt(format!(
                "{label} count {count} exceeds CF4 cap {max_cap}"
            )));
        }
        let min_bytes = count
            .checked_mul(min_elem_bytes)
            .ok_or_else(|| corrupt(format!("{label} count {count} byte-size overflow")))?;
        if min_bytes > self.remaining() {
            return Err(corrupt(format!(
                "{label} count {count} requires at least {min_bytes} bytes, only {} remain",
                self.remaining()
            )));
        }
        Ok(count)
    }
}

/// Resolve a `BlobRef` against `arena` using checked arithmetic (0 panics, 0 OOB).
#[inline]
fn resolve_blob<'a>(arena: &'a [u8], r: BlobRef) -> Result<&'a [u8]> {
    if r.len == 0 {
        if r.offset != 0 {
            return Err(corrupt(format!(
                "zero-length blob ref has non-zero offset {}",
                r.offset
            )));
        }
        return Ok(&[]);
    }
    let start = r.offset as usize;
    let end = start
        .checked_add(r.len as usize)
        .ok_or_else(|| corrupt("blob ref offset+len overflow"))?;
    if end > arena.len() {
        return Err(corrupt(format!(
            "blob ref {start}..{end} exceeds blob arena len {}",
            arena.len()
        )));
    }
    Ok(&arena[start..end])
}

#[inline]
fn resolve_string<'a>(strings: &'a [String], id: u32) -> Result<&'a str> {
    strings
        .get(id as usize)
        .map(String::as_str)
        .ok_or_else(|| {
            corrupt(format!(
                "string table ID {id} out of bounds (table len {})",
                strings.len()
            ))
        })
}

#[inline]
fn clone_exact_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    out.push_str(s);
    out
}

#[inline]
fn copy_exact_bytes(slice: &[u8]) -> Vec<u8> {
    if slice.is_empty() {
        Vec::new()
    } else {
        let mut out = Vec::with_capacity(slice.len());
        out.extend_from_slice(slice);
        out
    }
}

/// Cumulative byte budget charged BEFORE every hydrated string clone, blob copy,
/// `FuseFilter::from_bytes`, and struct/collection allocation so DAG-aliased `BlobRef`s and
/// `StringId`s in a crafted `.seg` v3 envelope can never amplify into OOM.
struct HydrationBudget {
    used: usize,
    limit: usize,
}

impl HydrationBudget {
    #[inline]
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    #[inline]
    fn charge(&mut self, bytes: usize, label: &str) -> Result<()> {
        let next = self
            .used
            .checked_add(bytes)
            .ok_or_else(|| corrupt(format!("hydrated footer byte budget overflow on {label}")))?;
        if next > self.limit {
            return Err(corrupt(format!(
                "hydrated footer size {next} exceeds cap {} on {label}",
                self.limit
            )));
        }
        self.used = next;
        Ok(())
    }

    #[inline]
    fn charge_items(&mut self, count: usize, item_bytes: usize, label: &str) -> Result<()> {
        let bytes = count
            .checked_mul(item_bytes)
            .ok_or_else(|| corrupt(format!("hydrated footer item byte overflow on {label}")))?;
        self.charge(bytes, label)
    }

    #[inline]
    fn clone_string(&mut self, s: &str, label: &str) -> Result<String> {
        self.charge(s.len(), label)?;
        Ok(clone_exact_string(s))
    }

    #[inline]
    fn copy_bytes(&mut self, raw: &[u8], label: &str) -> Result<Vec<u8>> {
        self.charge(raw.len(), label)?;
        Ok(copy_exact_bytes(raw))
    }
}

// =============================================================================
// String Table & Out-of-Line Binary Blob Arena Builders
// =============================================================================

struct StringTableBuilder {
    strings: Vec<String>,
    total_bytes: usize,
    index: HashMap<String, u32>,
}

impl StringTableBuilder {
    fn new() -> Self {
        Self {
            strings: Vec::with_capacity(64),
            total_bytes: 0,
            index: HashMap::with_capacity(64),
        }
    }

    fn intern(&mut self, s: &str) -> Result<u32> {
        if s.len() > MAX_V3_SINGLE_STRING_BYTES {
            return Err(corrupt(format!(
                "single string len {} exceeds MAX_V3_SINGLE_STRING_BYTES ({MAX_V3_SINGLE_STRING_BYTES})",
                s.len()
            )));
        }
        if let Some(&id) = self.index.get(s) {
            return Ok(id);
        }
        if self.strings.len() >= MAX_V3_STRINGS {
            return Err(corrupt(format!(
                "string table exceeded MAX_V3_STRINGS ({MAX_V3_STRINGS})"
            )));
        }
        let next_bytes = self
            .total_bytes
            .checked_add(s.len())
            .ok_or_else(|| corrupt("string table byte size overflow"))?;
        if next_bytes > MAX_V3_STRING_BYTES {
            return Err(corrupt(format!(
                "string table exceeded MAX_V3_STRING_BYTES ({MAX_V3_STRING_BYTES})"
            )));
        }
        let id = u32::try_from(self.strings.len())
            .map_err(|_| corrupt("string table ID overflowed u32"))?;
        let owned = clone_exact_string(s);
        self.strings.push(owned.clone());
        self.index.insert(owned, id);
        self.total_bytes = next_bytes;
        Ok(id)
    }

    fn finish(self) -> Vec<String> {
        self.strings
    }
}

struct BlobArenaBuilder {
    arena: Vec<u8>,
    /// Deduplication map `(xxh3_64(bytes), len)` -> candidate `BlobRef`s in `arena`.
    dedup: HashMap<(u64, u32), Vec<BlobRef>>,
}

impl BlobArenaBuilder {
    fn new() -> Self {
        Self {
            arena: Vec::new(),
            dedup: HashMap::new(),
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<BlobRef> {
        if bytes.is_empty() {
            return Ok(BlobRef::EMPTY);
        }
        let len_u32 = u32::try_from(bytes.len())
            .map_err(|_| corrupt("blob length overflows u32"))?;
        let h = xxh3_64(bytes);
        if let Some(cands) = self.dedup.get(&(h, len_u32)) {
            for &cand in cands {
                let s = cand.offset as usize;
                let e = s + cand.len as usize;
                if &self.arena[s..e] == bytes {
                    return Ok(cand);
                }
            }
        }
        let next_len = self
            .arena
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| corrupt("blob arena size overflow"))?;
        if next_len > MAX_V3_BLOB_ARENA_BYTES {
            return Err(corrupt(format!(
                "blob arena size {next_len} exceeds MAX_V3_BLOB_ARENA_BYTES ({MAX_V3_BLOB_ARENA_BYTES})"
            )));
        }
        let offset = u32::try_from(self.arena.len())
            .map_err(|_| corrupt("blob arena offset overflows u32"))?;
        self.arena.extend_from_slice(bytes);
        let b_ref = BlobRef {
            offset,
            len: len_u32,
        };
        self.dedup.entry((h, len_u32)).or_default().push(b_ref);
        Ok(b_ref)
    }

    fn finish(self) -> Vec<u8> {
        self.arena
    }
}

// =============================================================================
// Encoding: `SegmentFooter` -> `SegV3Directory` -> `SEG3` Envelope Bytes
// =============================================================================

impl SegV3Directory {
    /// Build a compact interned/flat [`SegV3Directory`] from a [`SegmentFooter`].
    pub fn from_footer(footer: &SegmentFooter) -> Result<Self> {
        if footer.stripes.len() > MAX_V3_STRIPES {
            return Err(corrupt(format!(
                "stripe count {} exceeds MAX_V3_STRIPES ({MAX_V3_STRIPES})",
                footer.stripes.len()
            )));
        }
        if footer.meta.source_type_ids.len() > MAX_V3_SOURCE_TYPES
            || footer.meta.source_type_counts.len() > MAX_V3_SOURCE_TYPES
            || footer.meta.source_type_names.len() > MAX_V3_SOURCE_TYPES
            || footer.source_type_ranges.len() > MAX_V3_SOURCE_TYPES
            || footer.parser_revisions.len() > MAX_V3_SOURCE_TYPES
        {
            return Err(corrupt("source_type table exceeds MAX_V3_SOURCE_TYPES"));
        }
        if footer.meta.section_bytes.len() > MAX_V3_SECTION_ENTRIES {
            return Err(corrupt("section_bytes exceeds MAX_V3_SECTION_ENTRIES"));
        }
        if footer.meta.enrichment_provenance.len() > MAX_V3_ENRICHMENT_ENTRIES {
            return Err(corrupt(
                "enrichment_provenance exceeds MAX_V3_ENRICHMENT_ENTRIES",
            ));
        }
        if footer.raw_ocsf_chunks.len() > MAX_V3_RAW_OCSF_CHUNKS {
            return Err(corrupt("raw_ocsf_chunks exceeds MAX_V3_RAW_OCSF_CHUNKS"));
        }
        if footer.all_scalar_columns.len() > MAX_V3_STRINGS
            || footer.all_array_paths.len() > MAX_V3_STRINGS
            || footer.shredded_unmapped_paths.len() > MAX_V3_STRINGS
        {
            return Err(corrupt("footer string-ID list exceeds MAX_V3_STRINGS"));
        }
        if footer.stripe_checksums_xxh3.len() > MAX_V3_STRIPES {
            return Err(corrupt("stripe_checksums_xxh3 exceeds MAX_V3_STRIPES"));
        }

        let mut str_tbl = StringTableBuilder::new();
        let mut arena = BlobArenaBuilder::new();

        let id_filter_blob = arena.push(&footer.id_filter_bytes)?;

        // SegmentMeta
        let seg_id = str_tbl.intern(&footer.meta.segment_id)?;
        let path_id = str_tbl.intern(&footer.meta.path)?;
        let tenant_id = str_tbl.intern(&footer.meta.tenant_id)?;
        let mut section_bytes = Vec::with_capacity(footer.meta.section_bytes.len());
        for (k, &v) in &footer.meta.section_bytes {
            section_bytes.push((str_tbl.intern(k)?, v));
        }
        let mut enrichment_provenance = Vec::with_capacity(footer.meta.enrichment_provenance.len());
        for ep in &footer.meta.enrichment_provenance {
            enrichment_provenance.push((
                str_tbl.intern(&ep.feed_id)?,
                str_tbl.intern(&ep.snapshot_sha256)?,
                str_tbl.intern(&ep.revision)?,
                ep.enriched_at_ms,
            ));
        }
        let source_type_counts: Vec<(u16, u64)> = footer
            .meta
            .source_type_counts
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        let mut source_type_names = Vec::with_capacity(footer.meta.source_type_names.len());
        for (&stid, name) in &footer.meta.source_type_names {
            source_type_names.push((stid, str_tbl.intern(name)?));
        }
        let meta = V3SegmentMeta {
            segment_id: seg_id,
            path: path_id,
            tenant_id,
            class_uid: footer.meta.class_uid,
            ocsf_version: footer.meta.ocsf_version,
            min_event_time_ms: footer.meta.min_event_time_ms,
            max_event_time_ms: footer.meta.max_event_time_ms,
            row_count: footer.meta.row_count,
            stripe_count: footer.meta.stripe_count,
            raw_wire_bytes: footer.meta.raw_wire_bytes,
            segment_file_bytes: footer.meta.segment_file_bytes,
            source_type_ids: footer.meta.source_type_ids.clone(),
            section_bytes,
            enrichment_provenance,
            source_type_counts,
            source_type_names,
        };

        let mut source_type_ranges = Vec::with_capacity(footer.source_type_ranges.len());
        for r in &footer.source_type_ranges {
            source_type_ranges.push(V3SourceTypeRange {
                source_type_id: r.source_type_id,
                source_type_id_str: str_tbl.intern(&r.source_type)?,
                row_start: r.row_start,
                row_end: r.row_end,
            });
        }

        let mut all_scalar_column_ids = Vec::with_capacity(footer.all_scalar_columns.len());
        for s in &footer.all_scalar_columns {
            all_scalar_column_ids.push(str_tbl.intern(s)?);
        }
        let mut all_array_path_ids = Vec::with_capacity(footer.all_array_paths.len());
        for s in &footer.all_array_paths {
            all_array_path_ids.push(str_tbl.intern(s)?);
        }
        let mut shredded_unmapped_path_ids =
            Vec::with_capacity(footer.shredded_unmapped_paths.len());
        for s in &footer.shredded_unmapped_paths {
            shredded_unmapped_path_ids.push(str_tbl.intern(s)?);
        }
        let mut parser_revisions = Vec::with_capacity(footer.parser_revisions.len());
        for (&stid, rev) in &footer.parser_revisions {
            parser_revisions.push((stid, str_tbl.intern(rev)?));
        }

        // Flat pools across stripes
        let mut stripes = Vec::with_capacity(footer.stripes.len());
        let mut stripe_columns = Vec::new();
        let mut stripe_arrays = Vec::new();
        let mut array_level_chunks = Vec::new();
        let mut array_leaf_columns = Vec::new();
        let mut mini_chunks = Vec::new();
        let mut mini_blocks = Vec::new();
        let mut super_blocks = Vec::new();
        let mut stripe_source_type_ids = Vec::new();
        let mut id_ranges = Vec::new();
        let mut col_ref_column_ids = Vec::new();
        let mut total_columns = 0usize;
        let mut total_mini_blocks = 0usize;
        let mut total_super_blocks = 0usize;
        let mut total_arrays = 0usize;

        let mut any_v2710_feature = false;
        let mut pack_col = |cm: &ColumnChunkMeta,
                            str_tbl: &mut StringTableBuilder,
                            arena: &mut BlobArenaBuilder,
                            mini_chunks: &mut Vec<MiniChunkMeta>,
                            col_ref_column_ids: &mut Vec<u32>|
         -> Result<V3ColumnChunk> {
            if cm.mini_chunks.len() > MAX_V3_MINI_CHUNKS_PER_COL {
                return Err(corrupt("mini_chunks exceeds MAX_V3_MINI_CHUNKS_PER_COL"));
            }
            if mini_chunks.len().saturating_add(cm.mini_chunks.len()) > MAX_V3_TOTAL_MINI_CHUNKS {
                return Err(corrupt("total mini_chunks exceeds CF4 cap"));
            }
            if cm.ref_columns.len() > MAX_V3_REF_COLUMNS_PER_COL {
                return Err(corrupt("ref_columns exceeds MAX_V3_REF_COLUMNS_PER_COL"));
            }
            if col_ref_column_ids.len().saturating_add(cm.ref_columns.len())
                > MAX_V3_TOTAL_REF_COLUMNS
            {
                return Err(corrupt("total ref_columns exceeds CF4 cap"));
            }
            let mc_start = u32::try_from(mini_chunks.len())
                .map_err(|_| corrupt("mini_chunks pool overflow"))?;
            let mc_len = u32::try_from(cm.mini_chunks.len())
                .map_err(|_| corrupt("mini_chunks len overflow"))?;
            mini_chunks.extend_from_slice(&cm.mini_chunks);
            let rc_start = u32::try_from(col_ref_column_ids.len())
                .map_err(|_| corrupt("ref_columns pool overflow"))?;
            let rc_len = u32::try_from(cm.ref_columns.len())
                .map_err(|_| corrupt("ref_columns len overflow"))?;
            for r in &cm.ref_columns {
                col_ref_column_ids.push(str_tbl.intern(r)?);
            }
            let fsst_sym_table = arena.push(&cm.fsst_sym_table)?;
            let col_zstd_dict = arena.push(&cm.col_zstd_dict)?;

            let mut flags = 0u16;
            if cm.has_msg_eq_raw {
                flags |= COL_FLAG_MSG_EQ_RAW;
            }
            if cm.has_uid_eq_id {
                flags |= COL_FLAG_UID_EQ_ID;
            }
            if cm.has_time_eq_event_time {
                flags |= COL_FLAG_TIME_EQ_EVENT_TIME;
                any_v2710_feature = true;
            }
            if crate::storage::writer::column_uses_v2710_features(cm) {
                any_v2710_feature = true;
            }
            if cm.is_polymorphic {
                flags |= COL_FLAG_POLYMORPHIC;
            }
            if cm.is_super_chunked {
                flags |= COL_FLAG_SUPER_CHUNKED;
            }
            if !cm.mini_chunks.is_empty() {
                flags |= COL_FLAG_MINI_CHUNKS;
            }
            if !fsst_sym_table.is_empty() {
                flags |= COL_FLAG_FSST_SYM_TABLE;
            }
            if !col_zstd_dict.is_empty() {
                flags |= COL_FLAG_COL_ZSTD_DICT;
            }
            if cm.xxh3_64.is_some() {
                flags |= COL_FLAG_XXH3_64;
            }
            if cm.min_u64.is_some() {
                flags |= COL_FLAG_MIN_U64;
            }
            if cm.max_u64.is_some() {
                flags |= COL_FLAG_MAX_U64;
            }
            if cm.small_int_mask.is_some() {
                flags |= COL_FLAG_SMALL_INT_MASK;
            }
            if cm.null_count.is_some() {
                flags |= COL_FLAG_NULL_COUNT;
            }
            if !cm.ref_columns.is_empty() {
                flags |= COL_FLAG_REF_COLUMNS;
            }

            Ok(V3ColumnChunk {
                codec: cm.codec,
                dtype: cm.dtype,
                offset: cm.offset,
                len: cm.len,
                uncompressed_len: cm.uncompressed_len,
                flags,
                mini_chunks: FlatSpan {
                    start: mc_start,
                    len: mc_len,
                },
                fsst_sym_table,
                col_zstd_dict,
                xxh3_64: cm.xxh3_64,
                min_u64: cm.min_u64,
                max_u64: cm.max_u64,
                small_int_mask: cm.small_int_mask,
                null_count: cm.null_count,
                ref_columns: FlatSpan {
                    start: rc_start,
                    len: rc_len,
                },
            })
        };

        for s in &footer.stripes {
            if s.columns.len() > MAX_V3_COLS_PER_STRIPE {
                return Err(corrupt("stripe columns exceeds MAX_V3_COLS_PER_STRIPE"));
            }
            if s.arrays.len() > MAX_V3_ARRAYS_PER_STRIPE {
                return Err(corrupt("stripe arrays exceeds MAX_V3_ARRAYS_PER_STRIPE"));
            }
            if s.mini_blocks.len() > MAX_V3_MINI_BLOCKS_PER_STRIPE {
                return Err(corrupt(
                    "stripe mini_blocks exceeds MAX_V3_MINI_BLOCKS_PER_STRIPE",
                ));
            }
            if s.super_blocks.len() > MAX_V3_SUPER_BLOCKS_PER_STRIPE {
                return Err(corrupt(
                    "stripe super_blocks exceeds MAX_V3_SUPER_BLOCKS_PER_STRIPE",
                ));
            }
            if s.source_type_ids.len() > MAX_V3_SOURCE_TYPES {
                return Err(corrupt(
                    "stripe source_type_ids exceeds MAX_V3_SOURCE_TYPES",
                ));
            }
            if s.id_ranges.len() > MAX_V3_ID_RANGES_PER_BLOCK {
                return Err(corrupt(
                    "stripe id_ranges exceeds MAX_V3_ID_RANGES_PER_BLOCK",
                ));
            }

            let stid_start = u32::try_from(stripe_source_type_ids.len())
                .map_err(|_| corrupt("stripe_source_type_ids pool overflow"))?;
            stripe_source_type_ids.extend_from_slice(&s.source_type_ids);
            let stid_span = FlatSpan {
                start: stid_start,
                len: s.source_type_ids.len() as u32,
            };

            if id_ranges.len().saturating_add(s.id_ranges.len()) > MAX_V3_TOTAL_ID_RANGES {
                return Err(corrupt("total id_ranges exceeds CF4 cap"));
            }
            let ir_start = u32::try_from(id_ranges.len())
                .map_err(|_| corrupt("id_ranges pool overflow"))?;
            id_ranges.extend_from_slice(&s.id_ranges);
            let ir_span = FlatSpan {
                start: ir_start,
                len: s.id_ranges.len() as u32,
            };

            total_mini_blocks = total_mini_blocks
                .checked_add(s.mini_blocks.len())
                .ok_or_else(|| corrupt("total mini_blocks overflow"))?;
            if total_mini_blocks > MAX_V3_TOTAL_MINI_BLOCKS {
                return Err(corrupt(format!(
                    "cumulative mini_blocks {total_mini_blocks} exceeds cap {MAX_V3_TOTAL_MINI_BLOCKS}"
                )));
            }
            let mb_start = u32::try_from(mini_blocks.len())
                .map_err(|_| corrupt("mini_blocks pool overflow"))?;
            for mb in &s.mini_blocks {
                if mb.id_ranges.len() > MAX_V3_ID_RANGES_PER_BLOCK {
                    return Err(corrupt("mini_block id_ranges exceeds cap"));
                }
                if id_ranges.len().saturating_add(mb.id_ranges.len()) > MAX_V3_TOTAL_ID_RANGES {
                    return Err(corrupt("total id_ranges exceeds CF4 cap"));
                }
                let mb_ir_start = u32::try_from(id_ranges.len())
                    .map_err(|_| corrupt("id_ranges pool overflow"))?;
                id_ranges.extend_from_slice(&mb.id_ranges);
                let mb_blob = arena.push(&mb.id_filter_bytes)?;
                mini_blocks.push(V3MiniBlockEntry {
                    row_start: mb.row_start,
                    row_count: mb.row_count,
                    data_offset: mb.data_offset,
                    data_len: mb.data_len,
                    id_ranges: FlatSpan {
                        start: mb_ir_start,
                        len: mb.id_ranges.len() as u32,
                    },
                    id_filter_blob: mb_blob,
                });
            }
            let mb_span = FlatSpan {
                start: mb_start,
                len: s.mini_blocks.len() as u32,
            };

            total_super_blocks = total_super_blocks
                .checked_add(s.super_blocks.len())
                .ok_or_else(|| corrupt("total super_blocks overflow"))?;
            if total_super_blocks > MAX_V3_TOTAL_SUPER_BLOCKS {
                return Err(corrupt(format!(
                    "cumulative super_blocks {total_super_blocks} exceeds cap {MAX_V3_TOTAL_SUPER_BLOCKS}"
                )));
            }
            let sb_start = u32::try_from(super_blocks.len())
                .map_err(|_| corrupt("super_blocks pool overflow"))?;
            super_blocks.extend_from_slice(&s.super_blocks);
            let sb_span = FlatSpan {
                start: sb_start,
                len: s.super_blocks.len() as u32,
            };

            let col_start = u32::try_from(stripe_columns.len())
                .map_err(|_| corrupt("stripe_columns pool overflow"))?;
            total_columns = total_columns
                .checked_add(s.columns.len())
                .ok_or_else(|| corrupt("total columns overflow"))?;
            if total_columns > MAX_V3_TOTAL_COLUMNS {
                return Err(corrupt(format!(
                    "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
                )));
            }
            for (name, cm) in &s.columns {
                let name_id = str_tbl.intern(name)?;
                let chunk = pack_col(
                    cm,
                    &mut str_tbl,
                    &mut arena,
                    &mut mini_chunks,
                    &mut col_ref_column_ids,
                )?;
                stripe_columns.push(V3NamedColumn { name_id, chunk });
            }
            let col_span = FlatSpan {
                start: col_start,
                len: s.columns.len() as u32,
            };

            total_arrays = total_arrays
                .checked_add(s.arrays.len())
                .ok_or_else(|| corrupt("total arrays overflow"))?;
            if total_arrays > MAX_V3_TOTAL_ARRAYS {
                return Err(corrupt(format!(
                    "cumulative arrays {total_arrays} exceeds cap {MAX_V3_TOTAL_ARRAYS}"
                )));
            }
            let arr_start = u32::try_from(stripe_arrays.len())
                .map_err(|_| corrupt("stripe_arrays pool overflow"))?;
            for (map_key, arr) in &s.arrays {
                if arr.level_offset_chunks.len() > MAX_V3_ARRAY_LEVELS {
                    return Err(corrupt("array nesting depth exceeds MAX_V3_ARRAY_LEVELS"));
                }
                if arr.columns.len() > MAX_V3_COLS_PER_STRIPE {
                    return Err(corrupt("array columns exceeds MAX_V3_COLS_PER_STRIPE"));
                }
                let map_key_id = str_tbl.intern(map_key)?;
                let array_path_id = str_tbl.intern(&arr.array_path)?;

                let lvl_start = u32::try_from(array_level_chunks.len())
                    .map_err(|_| corrupt("array_level_chunks pool overflow"))?;
                for lvl in &arr.level_offset_chunks {
                    array_level_chunks.push(pack_col(
                        lvl,
                        &mut str_tbl,
                        &mut arena,
                        &mut mini_chunks,
                        &mut col_ref_column_ids,
                    )?);
                }
                let lvl_span = FlatSpan {
                    start: lvl_start,
                    len: arr.level_offset_chunks.len() as u32,
                };

                let leaf_start = u32::try_from(array_leaf_columns.len())
                    .map_err(|_| corrupt("array_leaf_columns pool overflow"))?;
                total_columns = total_columns
                    .checked_add(arr.columns.len())
                    .ok_or_else(|| corrupt("total columns overflow"))?;
                if total_columns > MAX_V3_TOTAL_COLUMNS {
                    return Err(corrupt(format!(
                        "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
                    )));
                }
                for (child_name, cm) in &arr.columns {
                    let child_id = str_tbl.intern(child_name)?;
                    let chunk = pack_col(
                        cm,
                        &mut str_tbl,
                        &mut arena,
                        &mut mini_chunks,
                        &mut col_ref_column_ids,
                    )?;
                    array_leaf_columns.push(V3NamedColumn {
                        name_id: child_id,
                        chunk,
                    });
                }
                let leaf_span = FlatSpan {
                    start: leaf_start,
                    len: arr.columns.len() as u32,
                };

                stripe_arrays.push(V3ArrayEntry {
                    map_key_id,
                    array_path_id,
                    level_chunks: lvl_span,
                    leaf_columns: leaf_span,
                });
            }
            let arr_span = FlatSpan {
                start: arr_start,
                len: s.arrays.len() as u32,
            };

            let s_id_blob = arena.push(&s.id_filter_bytes)?;

            stripes.push(V3StripeEntry {
                stripe_idx: s.stripe_idx,
                row_start: s.row_start,
                row_count: s.row_count,
                min_event_time_ms: s.min_event_time_ms,
                max_event_time_ms: s.max_event_time_ms,
                source_type_ids: stid_span,
                data_offset: s.data_offset,
                data_len: s.data_len,
                compact_offset: s.compact_offset,
                compact_len: s.compact_len,
                zstd_dict_offset: s.zstd_dict_offset,
                zstd_dict_len: s.zstd_dict_len,
                zstd_dict_uncomp_len: s.zstd_dict_uncomp_len,
                mini_blocks: mb_span,
                super_blocks: sb_span,
                id_ranges: ir_span,
                id_filter_blob: s_id_blob,
                columns: col_span,
                arrays: arr_span,
                filter_offset: s.filter_offset,
                filter_len: s.filter_len,
                xxh3_64: s.xxh3_64,
                filter_xxh3_64: s.filter_xxh3_64,
            });
        }

        let (writer_revision, base_min_reader_revision) =
            if footer.format_version != SEGMENT_FORMAT_VERSION_V3 {
                // Preserve v2.7.10+ reader floor when converting a v2 footer (`min_reader_revision >= 4`,
                // e.g. `has_time_eq_event_time` or `skip_uid_filter_tokens`) into a v3 SEG3 directory!
                let mapped_min = if footer.min_reader_revision
                    >= crate::storage::SEGMENT_MIN_READER_REVISION_TIME_ELISION
                {
                    SEG3_MIN_READER_REVISION_TIME_ELISION
                } else {
                    SEG3_MIN_READER_REVISION
                };
                (SEG3_WRITER_REVISION, mapped_min)
            } else {
                (
                    if footer.writer_revision == 0 {
                        SEG3_WRITER_REVISION
                    } else {
                        footer.writer_revision
                    },
                    if footer.min_reader_revision == 0 {
                        SEG3_MIN_READER_REVISION
                    } else {
                        footer.min_reader_revision
                    },
                )
            };
        let min_reader_revision = if any_v2710_feature {
            base_min_reader_revision.max(SEG3_MIN_READER_REVISION_TIME_ELISION)
        } else {
            base_min_reader_revision
        };

        Ok(Self {
            format_version: SEGMENT_FORMAT_VERSION_V3,
            writer_revision,
            min_reader_revision,
            ocsf_version: footer.ocsf_version,
            class_uid: footer.class_uid,
            trigram_index_version: footer.trigram_index_version,
            seg_raw_filter_offset: footer.seg_raw_filter_offset,
            seg_raw_filter_len: footer.seg_raw_filter_len,
            seg_raw_filter_xxh3_64: footer.seg_raw_filter_xxh3_64,
            id_filter_blob,
            strings: str_tbl.finish(),
            blob_arena: arena.finish(),
            meta,
            source_type_ranges,
            all_scalar_column_ids,
            all_array_path_ids,
            shredded_unmapped_path_ids,
            raw_ocsf_chunks: footer.raw_ocsf_chunks.clone(),
            stripe_checksums_xxh3: footer.stripe_checksums_xxh3.clone(),
            parser_revisions,
            stripes,
            stripe_columns,
            stripe_arrays,
            array_level_chunks,
            array_leaf_columns,
            mini_chunks,
            mini_blocks,
            super_blocks,
            stripe_source_type_ids,
            id_ranges,
            col_ref_column_ids,
        })
    }

    /// Look up an interned string by ID.
    #[inline]
    pub fn string(&self, id: u32) -> Option<&str> {
        self.strings.get(id as usize).map(String::as_str)
    }

    /// Resolve a `BlobRef` inside this directory's contiguous binary blob arena.
    #[inline]
    pub fn blob(&self, r: BlobRef) -> Result<&[u8]> {
        resolve_blob(&self.blob_arena, r)
    }

    /// Estimate the heap memory footprint of this compact interned/flat directory.
    pub fn estimated_heap_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>();
        bytes = bytes.saturating_add(self.strings.capacity().saturating_mul(std::mem::size_of::<String>()));
        for s in &self.strings {
            bytes = bytes.saturating_add(s.capacity());
        }
        bytes = bytes
            .saturating_add(self.blob_arena.capacity())
            .saturating_add(self.meta.source_type_ids.capacity().saturating_mul(2))
            .saturating_add(
                self.meta
                    .section_bytes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u32, u64)>()),
            )
            .saturating_add(
                self.meta
                    .enrichment_provenance
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u32, u32, u32, i64)>()),
            )
            .saturating_add(
                self.meta
                    .source_type_counts
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u16, u64)>()),
            )
            .saturating_add(
                self.meta
                    .source_type_names
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u16, u32)>()),
            )
            .saturating_add(
                self.source_type_ranges
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3SourceTypeRange>()),
            )
            .saturating_add(self.all_scalar_column_ids.capacity().saturating_mul(4))
            .saturating_add(self.all_array_path_ids.capacity().saturating_mul(4))
            .saturating_add(self.shredded_unmapped_path_ids.capacity().saturating_mul(4))
            .saturating_add(
                self.raw_ocsf_chunks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<RawOcsfChunkMeta>()),
            )
            .saturating_add(self.stripe_checksums_xxh3.capacity().saturating_mul(8))
            .saturating_add(
                self.parser_revisions
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u16, u32)>()),
            )
            .saturating_add(
                self.stripes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3StripeEntry>()),
            )
            .saturating_add(
                self.stripe_columns
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3NamedColumn>()),
            )
            .saturating_add(
                self.stripe_arrays
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3ArrayEntry>()),
            )
            .saturating_add(
                self.array_level_chunks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3ColumnChunk>()),
            )
            .saturating_add(
                self.array_leaf_columns
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3NamedColumn>()),
            )
            .saturating_add(
                self.mini_chunks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<MiniChunkMeta>()),
            )
            .saturating_add(
                self.mini_blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<V3MiniBlockEntry>()),
            )
            .saturating_add(
                self.super_blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SuperBlockDir>()),
            )
            .saturating_add(self.stripe_source_type_ids.capacity().saturating_mul(2))
            .saturating_add(
                self.id_ranges
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>()),
            )
            .saturating_add(self.col_ref_column_ids.capacity().saturating_mul(4));
        bytes
    }

    /// Serialize this directory into the deterministic `SEG3` binary envelope (60-byte header +
    /// out-of-line binary blob arena + compressed v3 binary footer body).
    pub fn encode_envelope(&self, zstd_level: i32) -> Result<Vec<u8>> {
        let body_uncomp = self.encode_body()?;
        if body_uncomp.len() > MAX_V3_FOOTER_UNCOMPRESSED_BYTES {
            return Err(corrupt(format!(
                "v3 footer body uncompressed size {} exceeds cap {MAX_V3_FOOTER_UNCOMPRESSED_BYTES}",
                body_uncomp.len()
            )));
        }
        if self.blob_arena.len() > MAX_V3_BLOB_ARENA_BYTES {
            return Err(corrupt(format!(
                "v3 blob arena size {} exceeds cap {MAX_V3_BLOB_ARENA_BYTES}",
                self.blob_arena.len()
            )));
        }

        let mut flags: u32 = 0;

        // Out-of-line binary blob arena: Zstd-compress ONLY when it genuinely shrinks the wire size
        // (avoids wasting CPU decompressing high-entropy BinaryFuse arenas on every cold open!).
        let arena_stored: Cow<'_, [u8]> = if self.blob_arena.len() >= 128 {
            let comp = zstd::bulk::compress(&self.blob_arena, zstd_level)?;
            if comp.len().saturating_add(16) < self.blob_arena.len() {
                flags |= SEG3_FLAG_BLOB_ARENA_ZSTD;
                Cow::Owned(comp)
            } else {
                Cow::Borrowed(self.blob_arena.as_slice())
            }
        } else {
            Cow::Borrowed(self.blob_arena.as_slice())
        };

        // v3 binary footer body: Zstd-compress when it shrinks the wire size.
        let body_stored: Cow<'_, [u8]> = if body_uncomp.len() >= 64 {
            let comp = zstd::bulk::compress(&body_uncomp, zstd_level)?;
            if comp.len() < body_uncomp.len() {
                flags |= SEG3_FLAG_FOOTER_BODY_ZSTD;
                Cow::Owned(comp)
            } else {
                Cow::Borrowed(body_uncomp.as_slice())
            }
        } else {
            Cow::Borrowed(body_uncomp.as_slice())
        };

        let total_len = SEG3_HEADER_LEN
            .checked_add(arena_stored.len())
            .and_then(|n| n.checked_add(body_stored.len()))
            .ok_or_else(|| corrupt("v3 envelope length overflow"))?;
        if total_len > MAX_DECOMPRESSED_CHUNK_BYTES {
            return Err(corrupt(format!(
                "v3 footer envelope size {total_len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            )));
        }

        let arena_stored_len = u32::try_from(arena_stored.len())
            .map_err(|_| corrupt("blob_arena_stored_len overflows u32"))?;
        let arena_uncomp_len = u32::try_from(self.blob_arena.len())
            .map_err(|_| corrupt("blob_arena_uncompressed_len overflows u32"))?;
        let arena_xxh3 = xxh3_64_with_seed(&arena_stored, SEG3_SEED_ARENA);

        let body_stored_len = u32::try_from(body_stored.len())
            .map_err(|_| corrupt("footer_body_stored_len overflows u32"))?;
        let body_uncomp_len = u32::try_from(body_uncomp.len())
            .map_err(|_| corrupt("footer_body_uncompressed_len overflows u32"))?;
        let body_xxh3 = xxh3_64_with_seed(&body_stored, SEG3_SEED_BODY);

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&SEG3_FOOTER_MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.extend_from_slice(&self.min_reader_revision.to_le_bytes());
        out.extend_from_slice(&self.writer_revision.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&arena_stored_len.to_le_bytes());
        out.extend_from_slice(&arena_uncomp_len.to_le_bytes());
        out.extend_from_slice(&arena_xxh3.to_le_bytes());
        out.extend_from_slice(&body_stored_len.to_le_bytes());
        out.extend_from_slice(&body_uncomp_len.to_le_bytes());
        out.extend_from_slice(&body_xxh3.to_le_bytes());
        debug_assert_eq!(out.len(), 52);
        let header_xxh3 = xxh3_64_with_seed(&out[..52], SEG3_SEED_HEADER);
        out.extend_from_slice(&header_xxh3.to_le_bytes());
        debug_assert_eq!(out.len(), SEG3_HEADER_LEN);

        // Out-of-line Binary Blob Arena immediately precedes the v3 binary footer body.
        out.extend_from_slice(&arena_stored);
        out.extend_from_slice(&body_stored);
        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }

    fn encode_body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(4_096);

        // 1. Interned String Table
        let total_str_bytes: usize = self.strings.iter().map(String::len).sum();
        let num_strings_u32 = u32::try_from(self.strings.len())
            .map_err(|_| corrupt("string table count overflows u32"))?;
        let total_str_bytes_u32 = u32::try_from(total_str_bytes)
            .map_err(|_| corrupt("string table total bytes overflows u32"))?;
        out.extend_from_slice(&num_strings_u32.to_le_bytes());
        out.extend_from_slice(&total_str_bytes_u32.to_le_bytes());
        for s in &self.strings {
            let slen = u32::try_from(s.len())
                .map_err(|_| corrupt("single string len overflows u32"))?;
            write_varint_u32(slen, &mut out);
            out.extend_from_slice(s.as_bytes());
        }

        // 2. Top-level SegmentFooter fields
        out.extend_from_slice(&encode_ocsf_version(self.ocsf_version).to_le_bytes());
        out.extend_from_slice(&self.class_uid.to_le_bytes());
        out.push(self.trigram_index_version);
        let mut top_flags = 0u8;
        if self.seg_raw_filter_xxh3_64.is_some() {
            top_flags |= TOP_FLAG_SEG_RAW_FILTER_XXH3;
        }
        if !self.id_filter_blob.is_empty() {
            top_flags |= TOP_FLAG_ID_FILTER_BLOB;
        }
        out.push(top_flags);
        out.extend_from_slice(&self.seg_raw_filter_offset.to_le_bytes());
        out.extend_from_slice(&self.seg_raw_filter_len.to_le_bytes());
        if let Some(h) = self.seg_raw_filter_xxh3_64 {
            out.extend_from_slice(&h.to_le_bytes());
        }
        if !self.id_filter_blob.is_empty() {
            write_blob_ref(self.id_filter_blob, &mut out);
        }

        // SegmentMeta
        write_varint_u32(self.meta.segment_id, &mut out);
        write_varint_u32(self.meta.path, &mut out);
        write_varint_u32(self.meta.tenant_id, &mut out);
        out.extend_from_slice(&self.meta.class_uid.to_le_bytes());
        out.extend_from_slice(&encode_ocsf_version(self.meta.ocsf_version).to_le_bytes());
        out.extend_from_slice(&self.meta.min_event_time_ms.to_le_bytes());
        out.extend_from_slice(&self.meta.max_event_time_ms.to_le_bytes());
        out.extend_from_slice(&self.meta.row_count.to_le_bytes());
        out.extend_from_slice(&self.meta.stripe_count.to_le_bytes());
        out.extend_from_slice(&self.meta.raw_wire_bytes.to_le_bytes());
        out.extend_from_slice(&self.meta.segment_file_bytes.to_le_bytes());

        write_varint_u32(self.meta.source_type_ids.len() as u32, &mut out);
        for &stid in &self.meta.source_type_ids {
            out.extend_from_slice(&stid.to_le_bytes());
        }
        write_varint_u32(self.meta.section_bytes.len() as u32, &mut out);
        for &(key_id, val) in &self.meta.section_bytes {
            write_varint_u32(key_id, &mut out);
            out.extend_from_slice(&val.to_le_bytes());
        }
        write_varint_u32(self.meta.enrichment_provenance.len() as u32, &mut out);
        for &(feed_id, sha_id, rev_id, ts) in &self.meta.enrichment_provenance {
            write_varint_u32(feed_id, &mut out);
            write_varint_u32(sha_id, &mut out);
            write_varint_u32(rev_id, &mut out);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        write_varint_u32(self.meta.source_type_counts.len() as u32, &mut out);
        for &(stid, cnt) in &self.meta.source_type_counts {
            out.extend_from_slice(&stid.to_le_bytes());
            out.extend_from_slice(&cnt.to_le_bytes());
        }
        write_varint_u32(self.meta.source_type_names.len() as u32, &mut out);
        for &(stid, name_id) in &self.meta.source_type_names {
            out.extend_from_slice(&stid.to_le_bytes());
            write_varint_u32(name_id, &mut out);
        }

        // source_type_ranges
        write_varint_u32(self.source_type_ranges.len() as u32, &mut out);
        for r in &self.source_type_ranges {
            out.extend_from_slice(&r.source_type_id.to_le_bytes());
            write_varint_u32(r.source_type_id_str, &mut out);
            write_varint_u32(r.row_start, &mut out);
            write_varint_u32(r.row_end, &mut out);
        }

        // String-ID lists
        write_varint_u32(self.all_scalar_column_ids.len() as u32, &mut out);
        for &id in &self.all_scalar_column_ids {
            write_varint_u32(id, &mut out);
        }
        write_varint_u32(self.all_array_path_ids.len() as u32, &mut out);
        for &id in &self.all_array_path_ids {
            write_varint_u32(id, &mut out);
        }
        write_varint_u32(self.shredded_unmapped_path_ids.len() as u32, &mut out);
        for &id in &self.shredded_unmapped_path_ids {
            write_varint_u32(id, &mut out);
        }

        // raw_ocsf_chunks
        write_varint_u32(self.raw_ocsf_chunks.len() as u32, &mut out);
        for rc in &self.raw_ocsf_chunks {
            out.extend_from_slice(&rc.chunk_idx.to_le_bytes());
            out.extend_from_slice(&rc.min_id);
            out.extend_from_slice(&rc.max_id);
            out.extend_from_slice(&rc.file_offset.to_le_bytes());
            out.extend_from_slice(&rc.compressed_len.to_le_bytes());
            out.extend_from_slice(&rc.uncompressed_len.to_le_bytes());
            out.extend_from_slice(&rc.row_count.to_le_bytes());
        }

        // stripe_checksums_xxh3
        write_varint_u32(self.stripe_checksums_xxh3.len() as u32, &mut out);
        for &h in &self.stripe_checksums_xxh3 {
            out.extend_from_slice(&h.to_le_bytes());
        }

        // parser_revisions
        write_varint_u32(self.parser_revisions.len() as u32, &mut out);
        for &(stid, rev_id) in &self.parser_revisions {
            out.extend_from_slice(&stid.to_le_bytes());
            write_varint_u32(rev_id, &mut out);
        }

        // 3. Stripes
        write_varint_u32(self.stripes.len() as u32, &mut out);
        for s in &self.stripes {
            let has_zstd_dict = s.zstd_dict_offset != 0
                || s.zstd_dict_len != 0
                || s.zstd_dict_uncomp_len != 0;
            let has_super_blocks = s.super_blocks.len > 0;
            let mut s_flags = 0u8;
            if s.xxh3_64.is_some() {
                s_flags |= STRIPE_FLAG_XXH3_64;
            }
            if s.filter_xxh3_64.is_some() {
                s_flags |= STRIPE_FLAG_FILTER_XXH3_64;
            }
            if !s.id_filter_blob.is_empty() {
                s_flags |= STRIPE_FLAG_ID_FILTER_BLOB;
            }
            if has_zstd_dict {
                s_flags |= STRIPE_FLAG_ZSTD_DICT;
            }
            if has_super_blocks {
                s_flags |= STRIPE_FLAG_SUPER_BLOCKS;
            }
            out.push(s_flags);
            write_varint_u32(s.stripe_idx, &mut out);
            write_varint_u32(s.row_start, &mut out);
            write_varint_u32(s.row_count, &mut out);
            out.extend_from_slice(&s.min_event_time_ms.to_le_bytes());
            out.extend_from_slice(&s.max_event_time_ms.to_le_bytes());
            out.extend_from_slice(&s.data_offset.to_le_bytes());
            write_varint_u32(s.data_len, &mut out);
            out.extend_from_slice(&s.compact_offset.to_le_bytes());
            write_varint_u32(s.compact_len, &mut out);
            if has_zstd_dict {
                out.extend_from_slice(&s.zstd_dict_offset.to_le_bytes());
                write_varint_u32(s.zstd_dict_len, &mut out);
                write_varint_u32(s.zstd_dict_uncomp_len, &mut out);
            }
            out.extend_from_slice(&s.filter_offset.to_le_bytes());
            write_varint_u32(s.filter_len, &mut out);
            if let Some(h) = s.xxh3_64 {
                out.extend_from_slice(&h.to_le_bytes());
            }
            if let Some(h) = s.filter_xxh3_64 {
                out.extend_from_slice(&h.to_le_bytes());
            }
            if !s.id_filter_blob.is_empty() {
                write_blob_ref(s.id_filter_blob, &mut out);
            }

            let stids = s
                .source_type_ids
                .slice(&self.stripe_source_type_ids, "stripe.source_type_ids")?;
            write_varint_u32(stids.len() as u32, &mut out);
            for &stid in stids {
                out.extend_from_slice(&stid.to_le_bytes());
            }

            let s_id_ranges = s.id_ranges.slice(&self.id_ranges, "stripe.id_ranges")?;
            write_id_ranges(s_id_ranges, &mut out);

            let mbs = s.mini_blocks.slice(&self.mini_blocks, "stripe.mini_blocks")?;
            write_varint_u32(mbs.len() as u32, &mut out);
            for mb in mbs {
                let mb_flags = if mb.id_filter_blob.is_empty() {
                    0u8
                } else {
                    MB_FLAG_ID_FILTER_BLOB
                };
                out.push(mb_flags);
                write_varint_u32(mb.row_start, &mut out);
                write_varint_u32(mb.row_count, &mut out);
                out.extend_from_slice(&mb.data_offset.to_le_bytes());
                write_varint_u32(mb.data_len, &mut out);
                let mb_ir = mb.id_ranges.slice(&self.id_ranges, "mini_block.id_ranges")?;
                write_id_ranges(mb_ir, &mut out);
                if !mb.id_filter_blob.is_empty() {
                    write_blob_ref(mb.id_filter_blob, &mut out);
                }
            }

            if has_super_blocks {
                let sbs = s
                    .super_blocks
                    .slice(&self.super_blocks, "stripe.super_blocks")?;
                write_varint_u32(sbs.len() as u32, &mut out);
                for sb in sbs {
                    write_varint_u32(sb.row_start, &mut out);
                    write_varint_u32(sb.row_count, &mut out);
                    out.extend_from_slice(&sb.data_offset.to_le_bytes());
                    write_varint_u32(sb.data_len, &mut out);
                }
            }

            let cols = s.columns.slice(&self.stripe_columns, "stripe.columns")?;
            write_varint_u32(cols.len() as u32, &mut out);
            for nc in cols {
                write_varint_u32(nc.name_id, &mut out);
                self.encode_col_chunk(&nc.chunk, &mut out)?;
            }

            let arrs = s.arrays.slice(&self.stripe_arrays, "stripe.arrays")?;
            write_varint_u32(arrs.len() as u32, &mut out);
            for arr in arrs {
                write_varint_u32(arr.map_key_id, &mut out);
                write_varint_u32(arr.array_path_id, &mut out);

                let lvls = arr
                    .level_chunks
                    .slice(&self.array_level_chunks, "array.level_chunks")?;
                write_varint_u32(lvls.len() as u32, &mut out);
                for lvl in lvls {
                    self.encode_col_chunk(lvl, &mut out)?;
                }

                let leaves = arr
                    .leaf_columns
                    .slice(&self.array_leaf_columns, "array.leaf_columns")?;
                write_varint_u32(leaves.len() as u32, &mut out);
                for leaf in leaves {
                    write_varint_u32(leaf.name_id, &mut out);
                    self.encode_col_chunk(&leaf.chunk, &mut out)?;
                }
            }
        }

        Ok(out)
    }

    fn encode_col_chunk(&self, c: &V3ColumnChunk, out: &mut Vec<u8>) -> Result<()> {
        let mut flags = c.flags
            & (COL_FLAG_MSG_EQ_RAW
                | COL_FLAG_UID_EQ_ID
                | COL_FLAG_TIME_EQ_EVENT_TIME
                | COL_FLAG_POLYMORPHIC
                | COL_FLAG_SUPER_CHUNKED);
        let mcs = if c.mini_chunks.len > 0 {
            flags |= COL_FLAG_MINI_CHUNKS;
            Some(c.mini_chunks.slice(&self.mini_chunks, "col.mini_chunks")?)
        } else {
            None
        };
        if !c.fsst_sym_table.is_empty() {
            flags |= COL_FLAG_FSST_SYM_TABLE;
        }
        if !c.col_zstd_dict.is_empty() {
            flags |= COL_FLAG_COL_ZSTD_DICT;
        }
        if c.xxh3_64.is_some() {
            flags |= COL_FLAG_XXH3_64;
        }
        if c.min_u64.is_some() {
            flags |= COL_FLAG_MIN_U64;
        }
        if c.max_u64.is_some() {
            flags |= COL_FLAG_MAX_U64;
        }
        if c.small_int_mask.is_some() {
            flags |= COL_FLAG_SMALL_INT_MASK;
        }
        if c.null_count.is_some() {
            flags |= COL_FLAG_NULL_COUNT;
        }
        let rcs = if c.ref_columns.len > 0 {
            flags |= COL_FLAG_REF_COLUMNS;
            Some(c.ref_columns.slice(&self.col_ref_column_ids, "col.ref_columns")?)
        } else {
            None
        };

        out.extend_from_slice(&flags.to_le_bytes());
        let packed = (encode_codec(c.codec) & 0x0F) | ((encode_dtype(c.dtype) & 0x0F) << 4);
        out.push(packed);
        write_varint_u64(c.offset, out);
        write_varint_u32(c.len, out);
        write_varint_u32(c.uncompressed_len, out);

        if let Some(mcs) = mcs {
            write_varint_u32(mcs.len() as u32, out);
            for mc in mcs {
                let mut cf = encode_codec(mc.codec) & 0x0F;
                if mc.uses_stripe_dict {
                    cf |= MC_FLAG_USES_STRIPE_DICT;
                }
                if mc.xxh3_64.is_some() {
                    cf |= MC_FLAG_XXH3_64;
                }
                out.push(cf);
                write_varint_u64(mc.offset, out);
                write_varint_u32(mc.len, out);
                write_varint_u32(mc.uncompressed_len, out);
                write_varint_u32(mc.row_count, out);
                if let Some(h) = mc.xxh3_64 {
                    out.extend_from_slice(&h.to_le_bytes());
                }
            }
        }
        if !c.fsst_sym_table.is_empty() {
            write_blob_ref(c.fsst_sym_table, out);
        }
        if !c.col_zstd_dict.is_empty() {
            write_blob_ref(c.col_zstd_dict, out);
        }
        if let Some(h) = c.xxh3_64 {
            out.extend_from_slice(&h.to_le_bytes());
        }
        if let Some(v) = c.min_u64 {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = c.max_u64 {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = c.small_int_mask {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(v) = c.null_count {
            write_varint_u32(v, out);
        }
        if let Some(rcs) = rcs {
            write_varint_u32(rcs.len() as u32, out);
            for &id in rcs {
                write_varint_u32(id, out);
            }
        }
        Ok(())
    }

    /// Hydrate a full [`SegmentFooter`] (including raw `id_filter_bytes`) from this compact
    /// directory, enforcing [`MAX_V3_HYDRATED_FOOTER_BYTES`] across all strings, blobs, and
    /// struct entries to prevent DAG-aliasing OOM amplification.
    pub fn to_segment_footer(&self) -> Result<SegmentFooter> {
        let mut budget = HydrationBudget::new(MAX_V3_HYDRATED_FOOTER_BYTES);
        budget.charge(std::mem::size_of::<SegmentFooter>(), "SegmentFooter")?;

        let hydrate_chunk =
            |c: &V3ColumnChunk, budget: &mut HydrationBudget| -> Result<ColumnChunkMeta> {
                let mcs = c.mini_chunks.slice(&self.mini_chunks, "col.mini_chunks")?;
                budget.charge_items(
                    mcs.len(),
                    std::mem::size_of::<MiniChunkMeta>(),
                    "col.mini_chunks",
                )?;
                let mut mini_chunks = Vec::with_capacity(mcs.len());
                mini_chunks.extend_from_slice(mcs);
                let fsst_sym_table =
                    budget.copy_bytes(self.blob(c.fsst_sym_table)?, "col.fsst_sym_table")?;
                let col_zstd_dict =
                    budget.copy_bytes(self.blob(c.col_zstd_dict)?, "col.col_zstd_dict")?;
                let rc_ids = c
                    .ref_columns
                    .slice(&self.col_ref_column_ids, "col.ref_columns")?;
                budget.charge_items(rc_ids.len(), std::mem::size_of::<String>(), "col.ref_columns")?;
                let mut ref_columns = Vec::with_capacity(rc_ids.len());
                for &id in rc_ids {
                    ref_columns.push(budget.clone_string(
                        resolve_string(&self.strings, id)?,
                        "col.ref_columns",
                    )?);
                }
                Ok(ColumnChunkMeta {
                    codec: c.codec,
                    dtype: c.dtype,
                    offset: c.offset,
                    len: c.len,
                    uncompressed_len: c.uncompressed_len,
                    has_msg_eq_raw: (c.flags & COL_FLAG_MSG_EQ_RAW) != 0,
                    has_uid_eq_id: (c.flags & COL_FLAG_UID_EQ_ID) != 0,
                    has_time_eq_event_time: (c.flags & COL_FLAG_TIME_EQ_EVENT_TIME) != 0,
                    is_polymorphic: (c.flags & COL_FLAG_POLYMORPHIC) != 0,
                    mini_chunks,
                    fsst_sym_table,
                    col_zstd_dict,
                    is_super_chunked: (c.flags & COL_FLAG_SUPER_CHUNKED) != 0,
                    xxh3_64: c.xxh3_64,
                    min_u64: c.min_u64,
                    max_u64: c.max_u64,
                    small_int_mask: c.small_int_mask,
                    null_count: c.null_count,
                    ref_columns,
                })
            };

        budget.charge_items(
            self.meta.section_bytes.len(),
            std::mem::size_of::<(String, u64)>() + 32,
            "meta.section_bytes",
        )?;
        let mut section_bytes = BTreeMap::new();
        for &(k_id, v) in &self.meta.section_bytes {
            let k = budget.clone_string(resolve_string(&self.strings, k_id)?, "meta.section_bytes")?;
            if section_bytes.insert(k, v).is_some() {
                return Err(corrupt("duplicate key in meta.section_bytes"));
            }
        }
        budget.charge_items(
            self.meta.enrichment_provenance.len(),
            std::mem::size_of::<EnrichmentProvenanceEntry>(),
            "meta.enrichment_provenance",
        )?;
        let mut enrichment_provenance = Vec::with_capacity(self.meta.enrichment_provenance.len());
        for &(feed_id, sha_id, rev_id, enriched_at_ms) in &self.meta.enrichment_provenance {
            enrichment_provenance.push(EnrichmentProvenanceEntry {
                feed_id: budget.clone_string(
                    resolve_string(&self.strings, feed_id)?,
                    "meta.enrichment_provenance.feed_id",
                )?,
                snapshot_sha256: budget.clone_string(
                    resolve_string(&self.strings, sha_id)?,
                    "meta.enrichment_provenance.snapshot_sha256",
                )?,
                revision: budget.clone_string(
                    resolve_string(&self.strings, rev_id)?,
                    "meta.enrichment_provenance.revision",
                )?,
                enriched_at_ms,
            });
        }
        budget.charge_items(
            self.meta.source_type_counts.len(),
            std::mem::size_of::<(u16, u64)>() + 32,
            "meta.source_type_counts",
        )?;
        let mut source_type_counts = BTreeMap::new();
        for &(stid, cnt) in &self.meta.source_type_counts {
            if source_type_counts.insert(stid, cnt).is_some() {
                return Err(corrupt("duplicate key in meta.source_type_counts"));
            }
        }
        budget.charge_items(
            self.meta.source_type_names.len(),
            std::mem::size_of::<(u16, String)>() + 32,
            "meta.source_type_names",
        )?;
        let mut source_type_names = BTreeMap::new();
        for &(stid, name_id) in &self.meta.source_type_names {
            let v = budget.clone_string(
                resolve_string(&self.strings, name_id)?,
                "meta.source_type_names",
            )?;
            if source_type_names.insert(stid, v).is_some() {
                return Err(corrupt("duplicate key in meta.source_type_names"));
            }
        }
        budget.charge_items(
            self.meta.source_type_ids.len(),
            std::mem::size_of::<u16>(),
            "meta.source_type_ids",
        )?;
        let meta = SegmentMeta {
            segment_id: budget.clone_string(
                resolve_string(&self.strings, self.meta.segment_id)?,
                "meta.segment_id",
            )?,
            path: budget.clone_string(resolve_string(&self.strings, self.meta.path)?, "meta.path")?,
            tenant_id: budget.clone_string(
                resolve_string(&self.strings, self.meta.tenant_id)?,
                "meta.tenant_id",
            )?,
            class_uid: self.meta.class_uid,
            ocsf_version: self.meta.ocsf_version,
            min_event_time_ms: self.meta.min_event_time_ms,
            max_event_time_ms: self.meta.max_event_time_ms,
            row_count: self.meta.row_count,
            stripe_count: self.meta.stripe_count,
            raw_wire_bytes: self.meta.raw_wire_bytes,
            segment_file_bytes: self.meta.segment_file_bytes,
            source_type_ids: self.meta.source_type_ids.clone(),
            section_bytes,
            enrichment_provenance,
            source_type_counts,
            source_type_names,
        };

        budget.charge_items(
            self.source_type_ranges.len(),
            std::mem::size_of::<SourceTypeRange>(),
            "source_type_ranges",
        )?;
        let mut source_type_ranges = Vec::with_capacity(self.source_type_ranges.len());
        for r in &self.source_type_ranges {
            source_type_ranges.push(SourceTypeRange {
                source_type_id: r.source_type_id,
                source_type: budget.clone_string(
                    resolve_string(&self.strings, r.source_type_id_str)?,
                    "source_type_ranges.source_type",
                )?,
                row_start: r.row_start,
                row_end: r.row_end,
            });
        }
        budget.charge_items(
            self.all_scalar_column_ids.len(),
            std::mem::size_of::<String>(),
            "all_scalar_columns",
        )?;
        let mut all_scalar_columns = Vec::with_capacity(self.all_scalar_column_ids.len());
        for &id in &self.all_scalar_column_ids {
            all_scalar_columns.push(budget.clone_string(
                resolve_string(&self.strings, id)?,
                "all_scalar_columns",
            )?);
        }
        budget.charge_items(
            self.all_array_path_ids.len(),
            std::mem::size_of::<String>(),
            "all_array_paths",
        )?;
        let mut all_array_paths = Vec::with_capacity(self.all_array_path_ids.len());
        for &id in &self.all_array_path_ids {
            all_array_paths.push(budget.clone_string(
                resolve_string(&self.strings, id)?,
                "all_array_paths",
            )?);
        }
        budget.charge_items(
            self.shredded_unmapped_path_ids.len(),
            std::mem::size_of::<String>(),
            "shredded_unmapped_paths",
        )?;
        let mut shredded_unmapped_paths = Vec::with_capacity(self.shredded_unmapped_path_ids.len());
        for &id in &self.shredded_unmapped_path_ids {
            shredded_unmapped_paths.push(budget.clone_string(
                resolve_string(&self.strings, id)?,
                "shredded_unmapped_paths",
            )?);
        }
        budget.charge_items(
            self.parser_revisions.len(),
            std::mem::size_of::<(u16, String)>() + 32,
            "parser_revisions",
        )?;
        let mut parser_revisions = BTreeMap::new();
        for &(stid, rev_id) in &self.parser_revisions {
            let v = budget.clone_string(
                resolve_string(&self.strings, rev_id)?,
                "parser_revisions",
            )?;
            if parser_revisions.insert(stid, v).is_some() {
                return Err(corrupt("duplicate key in parser_revisions"));
            }
        }

        budget.charge_items(
            self.raw_ocsf_chunks.len(),
            std::mem::size_of::<RawOcsfChunkMeta>(),
            "raw_ocsf_chunks",
        )?;
        budget.charge_items(
            self.stripe_checksums_xxh3.len(),
            std::mem::size_of::<u64>(),
            "stripe_checksums_xxh3",
        )?;
        let id_filter_bytes =
            budget.copy_bytes(self.blob(self.id_filter_blob)?, "id_filter_bytes")?;

        budget.charge_items(
            self.stripes.len(),
            std::mem::size_of::<StripeDirectory>(),
            "stripes",
        )?;
        let mut stripes = Vec::with_capacity(self.stripes.len());
        for s in &self.stripes {
            let mbs = s.mini_blocks.slice(&self.mini_blocks, "stripe.mini_blocks")?;
            budget.charge_items(
                mbs.len(),
                std::mem::size_of::<MiniBlockDir>(),
                "stripe.mini_blocks",
            )?;
            let mut mini_blocks = Vec::with_capacity(mbs.len());
            for mb in mbs {
                let mb_ir = mb
                    .id_ranges
                    .slice(&self.id_ranges, "mini_block.id_ranges")?;
                budget.charge_items(
                    mb_ir.len(),
                    std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>(),
                    "mini_block.id_ranges",
                )?;
                let mb_id_filter_bytes = budget.copy_bytes(
                    self.blob(mb.id_filter_blob)?,
                    "mini_block.id_filter_bytes",
                )?;
                mini_blocks.push(MiniBlockDir {
                    row_start: mb.row_start,
                    row_count: mb.row_count,
                    data_offset: mb.data_offset,
                    data_len: mb.data_len,
                    id_ranges: mb_ir.to_vec(),
                    id_filter_bytes: mb_id_filter_bytes,
                });
            }
            let cols = s.columns.slice(&self.stripe_columns, "stripe.columns")?;
            budget.charge_items(
                cols.len(),
                std::mem::size_of::<(String, ColumnChunkMeta)>() + 48,
                "stripe.columns",
            )?;
            let mut columns = BTreeMap::new();
            for nc in cols {
                let key = budget.clone_string(
                    resolve_string(&self.strings, nc.name_id)?,
                    "stripe.columns.key",
                )?;
                let cm = hydrate_chunk(&nc.chunk, &mut budget)?;
                if columns.insert(key, cm).is_some() {
                    return Err(corrupt("duplicate column key in stripe.columns"));
                }
            }
            let arrs = s.arrays.slice(&self.stripe_arrays, "stripe.arrays")?;
            budget.charge_items(
                arrs.len(),
                std::mem::size_of::<(String, ArrayDirectory)>() + 48,
                "stripe.arrays",
            )?;
            let mut arrays = BTreeMap::new();
            for arr in arrs {
                let map_key = budget.clone_string(
                    resolve_string(&self.strings, arr.map_key_id)?,
                    "stripe.arrays.key",
                )?;
                let array_path = budget.clone_string(
                    resolve_string(&self.strings, arr.array_path_id)?,
                    "stripe.arrays.array_path",
                )?;
                let lvls = arr
                    .level_chunks
                    .slice(&self.array_level_chunks, "array.level_chunks")?;
                budget.charge_items(
                    lvls.len(),
                    std::mem::size_of::<ColumnChunkMeta>(),
                    "array.level_offset_chunks",
                )?;
                let mut level_offset_chunks = Vec::with_capacity(lvls.len());
                for lvl in lvls {
                    level_offset_chunks.push(hydrate_chunk(lvl, &mut budget)?);
                }
                let leaves = arr
                    .leaf_columns
                    .slice(&self.array_leaf_columns, "array.leaf_columns")?;
                budget.charge_items(
                    leaves.len(),
                    std::mem::size_of::<(String, ColumnChunkMeta)>() + 48,
                    "array.columns",
                )?;
                let mut child_cols = BTreeMap::new();
                for leaf in leaves {
                    let ck = budget.clone_string(
                        resolve_string(&self.strings, leaf.name_id)?,
                        "array.columns.key",
                    )?;
                    let cm = hydrate_chunk(&leaf.chunk, &mut budget)?;
                    if child_cols.insert(ck, cm).is_some() {
                        return Err(corrupt("duplicate leaf column key in array.columns"));
                    }
                }
                if arrays
                    .insert(
                        map_key,
                        ArrayDirectory {
                            array_path,
                            level_offset_chunks,
                            columns: child_cols,
                        },
                    )
                    .is_some()
                {
                    return Err(corrupt("duplicate array key in stripe.arrays"));
                }
            }

            let stids = s
                .source_type_ids
                .slice(&self.stripe_source_type_ids, "stripe.source_type_ids")?;
            budget.charge_items(
                stids.len(),
                std::mem::size_of::<u16>(),
                "stripe.source_type_ids",
            )?;
            let sbs = s
                .super_blocks
                .slice(&self.super_blocks, "stripe.super_blocks")?;
            budget.charge_items(
                sbs.len(),
                std::mem::size_of::<SuperBlockDir>(),
                "stripe.super_blocks",
            )?;
            let irs = s.id_ranges.slice(&self.id_ranges, "stripe.id_ranges")?;
            budget.charge_items(
                irs.len(),
                std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>(),
                "stripe.id_ranges",
            )?;
            let s_id_filter_bytes = budget.copy_bytes(
                self.blob(s.id_filter_blob)?,
                "stripe.id_filter_bytes",
            )?;

            stripes.push(StripeDirectory {
                stripe_idx: s.stripe_idx,
                row_start: s.row_start,
                row_count: s.row_count,
                min_event_time_ms: s.min_event_time_ms,
                max_event_time_ms: s.max_event_time_ms,
                source_type_ids: stids.to_vec(),
                data_offset: s.data_offset,
                data_len: s.data_len,
                compact_offset: s.compact_offset,
                compact_len: s.compact_len,
                zstd_dict_offset: s.zstd_dict_offset,
                zstd_dict_len: s.zstd_dict_len,
                zstd_dict_uncomp_len: s.zstd_dict_uncomp_len,
                mini_blocks,
                super_blocks: sbs.to_vec(),
                id_ranges: irs.to_vec(),
                id_filter_bytes: s_id_filter_bytes,
                columns,
                arrays,
                filter_offset: s.filter_offset,
                filter_len: s.filter_len,
                xxh3_64: s.xxh3_64,
                filter_xxh3_64: s.filter_xxh3_64,
            });
        }

        Ok(SegmentFooter {
            format_version: self.format_version,
            meta,
            ocsf_version: self.ocsf_version,
            class_uid: self.class_uid,
            source_type_ranges,
            stripes,
            all_scalar_columns,
            all_array_paths,
            shredded_unmapped_paths,
            raw_ocsf_chunks: self.raw_ocsf_chunks.clone(),
            id_filter_bytes,
            seg_raw_filter_offset: self.seg_raw_filter_offset,
            seg_raw_filter_len: self.seg_raw_filter_len,
            seg_raw_filter_xxh3_64: self.seg_raw_filter_xxh3_64,
            trigram_index_version: self.trigram_index_version,
            stripe_checksums_xxh3: self.stripe_checksums_xxh3.clone(),
            parser_revisions,
            writer_revision: self.writer_revision,
            min_reader_revision: self.min_reader_revision,
            footer_xxh3: None,
        })
    }
}

fn write_id_ranges(ranges: &[(u16, u32, u32, [u8; 16], [u8; 16])], out: &mut Vec<u8>) {
    write_varint_u32(ranges.len() as u32, out);
    for &(stid, r0, r1, min_id, max_id) in ranges {
        out.extend_from_slice(&stid.to_le_bytes());
        write_varint_u32(r0, out);
        write_varint_u32(r1, out);
        out.extend_from_slice(&min_id);
        out.extend_from_slice(&max_id);
    }
}

/// Encode a [`SegmentFooter`] into the self-contained `.seg` v3 binary envelope (60-byte `SEG3`
/// header + out-of-line binary blob arena + compressed binary footer body).
pub fn encode_v3_footer(footer: &SegmentFooter, zstd_level: i32) -> Result<Vec<u8>> {
    let dir = SegV3Directory::from_footer(footer)?;
    dir.encode_envelope(zstd_level)
}

// =============================================================================
// Envelope Verification & Decoding (Shared Header/Checksum Gate + Strict CF4)
// =============================================================================

struct VerifiedEnvelope<'a> {
    header: Seg3Header,
    arena: Cow<'a, [u8]>,
    body: Cow<'a, [u8]>,
}

/// Parse and verify the 60-byte `SEG3` header, check format/revision compatibility, verify
/// `xxh3_64` checksums BEFORE any decompression, and return validated `(header, arena, body)`.
fn parse_and_verify_envelope<'a>(envelope: &'a [u8]) -> Result<VerifiedEnvelope<'a>> {
    if envelope.len() < SEG3_HEADER_LEN {
        return Err(corrupt(format!(
            "truncated SEG3 header: got {} bytes, need at least {SEG3_HEADER_LEN}",
            envelope.len()
        )));
    }
    if envelope[0..4] != SEG3_FOOTER_MAGIC {
        return Err(corrupt(format!(
            "invalid SEG3 magic: expected {:?}, got {:?}",
            SEG3_FOOTER_MAGIC,
            &envelope[0..4]
        )));
    }

    let format_version = u32::from_le_bytes([envelope[4], envelope[5], envelope[6], envelope[7]]);
    let min_reader_revision =
        u32::from_le_bytes([envelope[8], envelope[9], envelope[10], envelope[11]]);
    let writer_revision =
        u32::from_le_bytes([envelope[12], envelope[13], envelope[14], envelope[15]]);
    let flags = u32::from_le_bytes([envelope[16], envelope[17], envelope[18], envelope[19]]);
    let blob_arena_stored_len =
        u32::from_le_bytes([envelope[20], envelope[21], envelope[22], envelope[23]]);
    let blob_arena_uncompressed_len =
        u32::from_le_bytes([envelope[24], envelope[25], envelope[26], envelope[27]]);
    let blob_arena_xxh3_64 = u64::from_le_bytes([
        envelope[28],
        envelope[29],
        envelope[30],
        envelope[31],
        envelope[32],
        envelope[33],
        envelope[34],
        envelope[35],
    ]);
    let footer_body_stored_len =
        u32::from_le_bytes([envelope[36], envelope[37], envelope[38], envelope[39]]);
    let footer_body_uncompressed_len =
        u32::from_le_bytes([envelope[40], envelope[41], envelope[42], envelope[43]]);
    let footer_body_xxh3_64 = u64::from_le_bytes([
        envelope[44],
        envelope[45],
        envelope[46],
        envelope[47],
        envelope[48],
        envelope[49],
        envelope[50],
        envelope[51],
    ]);
    let header_xxh3_64 = u64::from_le_bytes([
        envelope[52],
        envelope[53],
        envelope[54],
        envelope[55],
        envelope[56],
        envelope[57],
        envelope[58],
        envelope[59],
    ]);

    // 1. Verify header integrity FIRST so single-bit flips in `format_version` or lengths
    //    never masquerade as `NewerFormat`.
    let actual_header_xxh3 = xxh3_64_with_seed(&envelope[0..52], SEG3_SEED_HEADER);
    if actual_header_xxh3 != header_xxh3_64 {
        return Err(corrupt(format!(
            "SEG3 header xxh3_64 mismatch: expected {header_xxh3_64:#018x}, actual {actual_header_xxh3:#018x}"
        )));
    }

    // 2. Enforce format_version and min_reader_revision compatibility (R2 E3-2).
    if format_version > SEGMENT_FORMAT_VERSION_V3 {
        return Err(StorageError::NewerFormat {
            kind: "segment",
            found: format_version,
            min_reader: format_version,
            supported: SEGMENT_FORMAT_VERSION_V3,
        });
    }
    if format_version != SEGMENT_FORMAT_VERSION_V3 {
        return Err(StorageError::UnsupportedVersion(format_version));
    }
    if min_reader_revision > SEG3_READER_REVISION {
        return Err(StorageError::NewerFormat {
            kind: "segment v3 footer revision",
            found: min_reader_revision,
            min_reader: min_reader_revision,
            supported: SEG3_READER_REVISION,
        });
    }
    if (flags & !SEG3_KNOWN_FLAGS_MASK) != 0 {
        return Err(corrupt(format!("unknown SEG3 envelope flags {flags:#010x}")));
    }

    // 3. Validate exact envelope bounds and CF4 uncompressed caps BEFORE any allocation/decompression.
    if (blob_arena_uncompressed_len as usize) > MAX_V3_BLOB_ARENA_BYTES {
        return Err(corrupt(format!(
            "blob_arena_uncompressed_len {blob_arena_uncompressed_len} exceeds cap {MAX_V3_BLOB_ARENA_BYTES}"
        )));
    }
    if (footer_body_uncompressed_len as usize) > MAX_V3_FOOTER_UNCOMPRESSED_BYTES {
        return Err(corrupt(format!(
            "footer_body_uncompressed_len {footer_body_uncompressed_len} exceeds cap {MAX_V3_FOOTER_UNCOMPRESSED_BYTES}"
        )));
    }
    let arena_end = SEG3_HEADER_LEN
        .checked_add(blob_arena_stored_len as usize)
        .ok_or_else(|| corrupt("blob arena end offset overflow"))?;
    let body_end = arena_end
        .checked_add(footer_body_stored_len as usize)
        .ok_or_else(|| corrupt("footer body end offset overflow"))?;
    if body_end != envelope.len() {
        return Err(corrupt(format!(
            "SEG3 envelope length mismatch: header declares {body_end} bytes, buffer has {}",
            envelope.len()
        )));
    }

    let arena_stored = &envelope[SEG3_HEADER_LEN..arena_end];
    let body_stored = &envelope[arena_end..body_end];

    // 4. Verify blob arena & footer body xxh3_64 checksums BEFORE decompression!
    let actual_arena_xxh3 = xxh3_64_with_seed(arena_stored, SEG3_SEED_ARENA);
    if actual_arena_xxh3 != blob_arena_xxh3_64 {
        return Err(corrupt(format!(
            "SEG3 blob arena xxh3_64 mismatch: expected {blob_arena_xxh3_64:#018x}, actual {actual_arena_xxh3:#018x}"
        )));
    }
    let actual_body_xxh3 = xxh3_64_with_seed(body_stored, SEG3_SEED_BODY);
    if actual_body_xxh3 != footer_body_xxh3_64 {
        return Err(corrupt(format!(
            "SEG3 footer body xxh3_64 mismatch: expected {footer_body_xxh3_64:#018x}, actual {actual_body_xxh3:#018x}"
        )));
    }

    // 5. Decompress blob arena via incremental streaming Zstd (never eagerly pre-allocating
    //    `declared_uncomp_len` before libzstd validates the frame!) or zero-copy borrow when raw.
    let arena: Cow<'a, [u8]> = if (flags & SEG3_FLAG_BLOB_ARENA_ZSTD) != 0 {
        if arena_stored.is_empty() {
            return Err(corrupt("SEG3 blob arena Zstd flag set on empty payload"));
        }
        let decomp =
            zstd_decode_stream_bounded(arena_stored, blob_arena_uncompressed_len as usize)
                .map_err(|e| match e {
                    StorageError::Corrupt { .. } => e,
                    other => corrupt(format!("SEG3 blob arena Zstd decode failed: {other}")),
                })?;
        if decomp.len() != blob_arena_uncompressed_len as usize {
            return Err(corrupt(format!(
                "SEG3 blob arena decompressed len {} != declared {blob_arena_uncompressed_len}",
                decomp.len()
            )));
        }
        Cow::Owned(decomp)
    } else {
        if blob_arena_stored_len != blob_arena_uncompressed_len {
            return Err(corrupt(format!(
                "uncompressed blob arena stored_len {blob_arena_stored_len} != uncompressed_len {blob_arena_uncompressed_len}"
            )));
        }
        Cow::Borrowed(arena_stored)
    };

    // 6. Decompress footer body via incremental streaming Zstd (or zero-copy borrow when raw).
    let body: Cow<'a, [u8]> = if (flags & SEG3_FLAG_FOOTER_BODY_ZSTD) != 0 {
        if body_stored.is_empty() {
            return Err(corrupt("SEG3 footer body Zstd flag set on empty payload"));
        }
        let decomp =
            zstd_decode_stream_bounded(body_stored, footer_body_uncompressed_len as usize)
                .map_err(|e| match e {
                    StorageError::Corrupt { .. } => e,
                    other => corrupt(format!("SEG3 footer body Zstd decode failed: {other}")),
                })?;
        if decomp.len() != footer_body_uncompressed_len as usize {
            return Err(corrupt(format!(
                "SEG3 footer body decompressed len {} != declared {footer_body_uncompressed_len}",
                decomp.len()
            )));
        }
        Cow::Owned(decomp)
    } else {
        if footer_body_stored_len != footer_body_uncompressed_len {
            return Err(corrupt(format!(
                "uncompressed footer body stored_len {footer_body_stored_len} != uncompressed_len {footer_body_uncompressed_len}"
            )));
        }
        Cow::Borrowed(body_stored)
    };

    Ok(VerifiedEnvelope {
        header: Seg3Header {
            format_version,
            min_reader_revision,
            writer_revision,
            flags,
            blob_arena_stored_len,
            blob_arena_uncompressed_len,
            blob_arena_xxh3_64,
            footer_body_stored_len,
            footer_body_uncompressed_len,
            footer_body_xxh3_64,
            header_xxh3_64,
        },
        arena,
        body,
    })
}

/// Inspect the verified 60-byte `SEG3` header without decoding the full footer body.
pub fn parse_v3_header(envelope: &[u8]) -> Result<Seg3Header> {
    Ok(parse_and_verify_envelope(envelope)?.header)
}

fn read_string_table(cur: &mut ByteCursor<'_>) -> Result<Vec<String>> {
    let raw_count = cur.read_u32()? as usize;
    let declared_total_bytes = cur.read_u32()? as usize;
    let count = cur.validate_count("string_table", raw_count, MAX_V3_STRINGS, 1)?;
    if declared_total_bytes > MAX_V3_STRING_BYTES {
        return Err(corrupt(format!(
            "string_table total bytes {declared_total_bytes} exceeds cap {MAX_V3_STRING_BYTES}"
        )));
    }
    if declared_total_bytes > cur.remaining() {
        return Err(corrupt(format!(
            "string_table total bytes {declared_total_bytes} exceeds remaining {} bytes",
            cur.remaining()
        )));
    }
    let mut strings = Vec::with_capacity(count);
    let mut actual_total_bytes: usize = 0;
    for _ in 0..count {
        let slen = cur.read_varint_u32()? as usize;
        if slen > MAX_V3_SINGLE_STRING_BYTES {
            return Err(corrupt(format!(
                "string_table entry length {slen} exceeds cap {MAX_V3_SINGLE_STRING_BYTES}"
            )));
        }
        actual_total_bytes = actual_total_bytes
            .checked_add(slen)
            .ok_or_else(|| corrupt("string_table cumulative length overflow"))?;
        if actual_total_bytes > declared_total_bytes {
            return Err(corrupt(format!(
                "string_table cumulative bytes {actual_total_bytes} exceeds declared {declared_total_bytes}"
            )));
        }
        let raw = cur.read_slice(slen)?;
        let s = std::str::from_utf8(raw)
            .map_err(|e| corrupt(format!("invalid UTF-8 in v3 string table: {e}")))?;
        strings.push(clone_exact_string(s));
    }
    if actual_total_bytes != declared_total_bytes {
        return Err(corrupt(format!(
            "string_table decoded {actual_total_bytes} bytes != declared {declared_total_bytes}"
        )));
    }
    Ok(strings)
}

fn read_id_ranges_vec(
    cur: &mut ByteCursor<'_>,
    total_id_ranges: &mut usize,
    budget: Option<&mut HydrationBudget>,
) -> Result<Vec<(u16, u32, u32, [u8; 16], [u8; 16])>> {
    let count = cur.read_checked_count(
        "id_ranges",
        MAX_V3_ID_RANGES_PER_BLOCK,
        MIN_BYTES_ID_RANGE,
    )?;
    let next_total = total_id_ranges
        .checked_add(count)
        .ok_or_else(|| corrupt("total id_ranges overflow"))?;
    if next_total > MAX_V3_TOTAL_ID_RANGES {
        return Err(corrupt(format!(
            "cumulative id_ranges {next_total} exceeds cap {MAX_V3_TOTAL_ID_RANGES}"
        )));
    }
    if let Some(b) = budget {
        b.charge_items(
            count,
            std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>(),
            "id_ranges",
        )?;
    }
    *total_id_ranges = next_total;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let stid = cur.read_u16()?;
        let r0 = cur.read_varint_u32()?;
        let r1 = cur.read_varint_u32()?;
        let min_id = cur.read_fixed::<16>()?;
        let max_id = cur.read_fixed::<16>()?;
        out.push((stid, r0, r1, min_id, max_id));
    }
    Ok(out)
}

fn read_raw_ocsf_chunks(
    cur: &mut ByteCursor<'_>,
    budget: Option<&mut HydrationBudget>,
) -> Result<Vec<RawOcsfChunkMeta>> {
    let count = cur.read_checked_count(
        "raw_ocsf_chunks",
        MAX_V3_RAW_OCSF_CHUNKS,
        MIN_BYTES_RAW_OCSF_CHUNK,
    )?;
    if let Some(b) = budget {
        b.charge_items(count, std::mem::size_of::<RawOcsfChunkMeta>(), "raw_ocsf_chunks")?;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(RawOcsfChunkMeta {
            chunk_idx: cur.read_u32()?,
            min_id: cur.read_fixed::<16>()?,
            max_id: cur.read_fixed::<16>()?,
            file_offset: cur.read_u64()?,
            compressed_len: cur.read_u32()?,
            uncompressed_len: cur.read_u32()?,
            row_count: cur.read_u32()?,
        });
    }
    Ok(out)
}

fn read_mini_chunk(cur: &mut ByteCursor<'_>, strict_rev1: bool) -> Result<MiniChunkMeta> {
    let cf = cur.read_u8()?;
    if strict_rev1 && (cf & MC_FLAGS_RESERVED_MASK) != 0 {
        return Err(corrupt(format!("unknown MiniChunkMeta flags {cf:#04x}")));
    }
    let codec = decode_codec(cf & 0x0F)?;
    let uses_stripe_dict = (cf & MC_FLAG_USES_STRIPE_DICT) != 0;
    let has_xxh3 = (cf & MC_FLAG_XXH3_64) != 0;
    let offset = cur.read_varint_u64()?;
    let len = cur.read_varint_u32()?;
    let uncompressed_len = cur.read_varint_u32()?;
    let row_count = cur.read_varint_u32()?;
    let xxh3_64 = if has_xxh3 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    Ok(MiniChunkMeta {
        codec,
        offset,
        len,
        uncompressed_len,
        row_count,
        uses_stripe_dict,
        xxh3_64,
    })
}

fn read_column_chunk_hydrated(
    cur: &mut ByteCursor<'_>,
    strings: &[String],
    arena: &[u8],
    strict_rev1: bool,
    total_mini_chunks: &mut usize,
    total_ref_columns: &mut usize,
    budget: &mut HydrationBudget,
) -> Result<ColumnChunkMeta> {
    let flags = cur.read_u16()?;
    if strict_rev1 && (flags & !COL_FLAGS_KNOWN_MASK) != 0 {
        return Err(corrupt(format!(
            "unknown ColumnChunkMeta flags {flags:#06x}"
        )));
    }
    let packed = cur.read_u8()?;
    let codec = decode_codec(packed & 0x0F)?;
    let dtype = decode_dtype(packed >> 4)?;
    let offset = cur.read_varint_u64()?;
    let len = cur.read_varint_u32()?;
    let uncompressed_len = cur.read_varint_u32()?;

    let mini_chunks = if (flags & COL_FLAG_MINI_CHUNKS) != 0 {
        let mc_cnt = cur.read_checked_count(
            "mini_chunks",
            MAX_V3_MINI_CHUNKS_PER_COL,
            MIN_BYTES_MINI_CHUNK,
        )?;
        let next_total = total_mini_chunks
            .checked_add(mc_cnt)
            .ok_or_else(|| corrupt("total mini_chunks overflow"))?;
        if next_total > MAX_V3_TOTAL_MINI_CHUNKS {
            return Err(corrupt(format!(
                "cumulative mini_chunks {next_total} exceeds cap {MAX_V3_TOTAL_MINI_CHUNKS}"
            )));
        }
        budget.charge_items(mc_cnt, std::mem::size_of::<MiniChunkMeta>(), "col.mini_chunks")?;
        *total_mini_chunks = next_total;
        let mut mcs = Vec::with_capacity(mc_cnt);
        for _ in 0..mc_cnt {
            mcs.push(read_mini_chunk(cur, strict_rev1)?);
        }
        mcs
    } else {
        Vec::new()
    };

    let fsst_sym_table = if (flags & COL_FLAG_FSST_SYM_TABLE) != 0 {
        let r = cur.read_blob_ref()?;
        budget.copy_bytes(resolve_blob(arena, r)?, "col.fsst_sym_table")?
    } else {
        Vec::new()
    };
    let col_zstd_dict = if (flags & COL_FLAG_COL_ZSTD_DICT) != 0 {
        let r = cur.read_blob_ref()?;
        budget.copy_bytes(resolve_blob(arena, r)?, "col.col_zstd_dict")?
    } else {
        Vec::new()
    };
    let xxh3_64 = if (flags & COL_FLAG_XXH3_64) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    let min_u64 = if (flags & COL_FLAG_MIN_U64) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    let max_u64 = if (flags & COL_FLAG_MAX_U64) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    let small_int_mask = if (flags & COL_FLAG_SMALL_INT_MASK) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    let null_count = if (flags & COL_FLAG_NULL_COUNT) != 0 {
        Some(cur.read_varint_u32()?)
    } else {
        None
    };
    let ref_columns = if (flags & COL_FLAG_REF_COLUMNS) != 0 {
        let rc_cnt = cur.read_checked_count(
            "ref_columns",
            MAX_V3_REF_COLUMNS_PER_COL,
            MIN_BYTES_REF_COL,
        )?;
        let next_total = total_ref_columns
            .checked_add(rc_cnt)
            .ok_or_else(|| corrupt("total ref_columns overflow"))?;
        if next_total > MAX_V3_TOTAL_REF_COLUMNS {
            return Err(corrupt(format!(
                "cumulative ref_columns {next_total} exceeds cap {MAX_V3_TOTAL_REF_COLUMNS}"
            )));
        }
        budget.charge_items(rc_cnt, std::mem::size_of::<String>(), "col.ref_columns")?;
        *total_ref_columns = next_total;
        let mut rcs = Vec::with_capacity(rc_cnt);
        for _ in 0..rc_cnt {
            let sid = cur.read_varint_u32()?;
            rcs.push(budget.clone_string(resolve_string(strings, sid)?, "col.ref_columns")?);
        }
        rcs
    } else {
        Vec::new()
    };

    Ok(ColumnChunkMeta {
        codec,
        dtype,
        offset,
        len,
        uncompressed_len,
        has_msg_eq_raw: (flags & COL_FLAG_MSG_EQ_RAW) != 0,
        has_uid_eq_id: (flags & COL_FLAG_UID_EQ_ID) != 0,
        has_time_eq_event_time: (flags & COL_FLAG_TIME_EQ_EVENT_TIME) != 0,
        is_polymorphic: (flags & COL_FLAG_POLYMORPHIC) != 0,
        mini_chunks,
        fsst_sym_table,
        col_zstd_dict,
        is_super_chunked: (flags & COL_FLAG_SUPER_CHUNKED) != 0,
        xxh3_64,
        min_u64,
        max_u64,
        small_int_mask,
        null_count,
        ref_columns,
    })
}

/// Decode a `.seg` v3 binary envelope directly into the compact interned/flat [`SegV3Directory`]
/// (zero `BTreeMap` allocations, single contiguous `blob_arena`, strict CF4 bounds).
pub fn decode_v3_directory(envelope: &[u8]) -> Result<SegV3Directory> {
    let verified = parse_and_verify_envelope(envelope)?;
    let header = verified.header;
    let strict_rev1 = header.writer_revision <= SEG3_WRITER_REVISION;
    let arena = verified.arena.into_owned();
    let mut cur = ByteCursor::new(&verified.body);

    let strings = read_string_table(&mut cur)?;
    let check_str = |id: u32| -> Result<u32> {
        let _ = resolve_string(&strings, id)?;
        Ok(id)
    };
    let check_blob = |r: BlobRef| -> Result<BlobRef> {
        let _ = resolve_blob(&arena, r)?;
        Ok(r)
    };

    let ocsf_version = decode_ocsf_version(cur.read_u16()?)?;
    let class_uid = cur.read_u32()?;
    let trigram_index_version = cur.read_u8()?;
    let top_flags = cur.read_u8()?;
    if strict_rev1 && (top_flags & !TOP_FLAGS_KNOWN_MASK) != 0 {
        return Err(corrupt(format!("unknown top_flags {top_flags:#04x}")));
    }
    let seg_raw_filter_offset = cur.read_u64()?;
    let seg_raw_filter_len = cur.read_u32()?;
    let seg_raw_filter_xxh3_64 = if (top_flags & TOP_FLAG_SEG_RAW_FILTER_XXH3) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };
    let id_filter_blob = if (top_flags & TOP_FLAG_ID_FILTER_BLOB) != 0 {
        check_blob(cur.read_blob_ref()?)?
    } else {
        BlobRef::EMPTY
    };

    // SegmentMeta
    let seg_id = check_str(cur.read_varint_u32()?)?;
    let path_id = check_str(cur.read_varint_u32()?)?;
    let tenant_id = check_str(cur.read_varint_u32()?)?;
    let meta_class_uid = cur.read_u32()?;
    let meta_ocsf_version = decode_ocsf_version(cur.read_u16()?)?;
    let min_event_time_ms = cur.read_i64()?;
    let max_event_time_ms = cur.read_i64()?;
    let row_count = cur.read_u64()?;
    let stripe_count = cur.read_u32()?;
    let raw_wire_bytes = cur.read_u64()?;
    let segment_file_bytes = cur.read_u64()?;

    let stid_cnt = cur.read_checked_count(
        "meta.source_type_ids",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_ID,
    )?;
    let mut source_type_ids = Vec::with_capacity(stid_cnt);
    for _ in 0..stid_cnt {
        source_type_ids.push(cur.read_u16()?);
    }

    let sec_cnt = cur.read_checked_count(
        "meta.section_bytes",
        MAX_V3_SECTION_ENTRIES,
        MIN_BYTES_SECTION_ENTRY,
    )?;
    let mut section_bytes = Vec::with_capacity(sec_cnt);
    {
        let mut seen_sec_keys = HashSet::with_capacity(sec_cnt);
        for _ in 0..sec_cnt {
            let k = check_str(cur.read_varint_u32()?)?;
            if !seen_sec_keys.insert(resolve_string(&strings, k)?) {
                return Err(corrupt("duplicate key in meta.section_bytes"));
            }
            let v = cur.read_u64()?;
            section_bytes.push((k, v));
        }
    }

    let ep_cnt = cur.read_checked_count(
        "meta.enrichment_provenance",
        MAX_V3_ENRICHMENT_ENTRIES,
        MIN_BYTES_ENRICHMENT_ENTRY,
    )?;
    let mut enrichment_provenance = Vec::with_capacity(ep_cnt);
    for _ in 0..ep_cnt {
        let feed_id = check_str(cur.read_varint_u32()?)?;
        let sha_id = check_str(cur.read_varint_u32()?)?;
        let rev_id = check_str(cur.read_varint_u32()?)?;
        let ts = cur.read_i64()?;
        enrichment_provenance.push((feed_id, sha_id, rev_id, ts));
    }

    let stc_cnt = cur.read_checked_count(
        "meta.source_type_counts",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_COUNT,
    )?;
    let mut source_type_counts = Vec::with_capacity(stc_cnt);
    let mut seen_stc = HashSet::with_capacity(stc_cnt);
    for _ in 0..stc_cnt {
        let stid = cur.read_u16()?;
        if !seen_stc.insert(stid) {
            return Err(corrupt("duplicate key in meta.source_type_counts"));
        }
        source_type_counts.push((stid, cur.read_u64()?));
    }

    let stn_cnt = cur.read_checked_count(
        "meta.source_type_names",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_NAME,
    )?;
    let mut source_type_names = Vec::with_capacity(stn_cnt);
    let mut seen_stn = HashSet::with_capacity(stn_cnt);
    for _ in 0..stn_cnt {
        let stid = cur.read_u16()?;
        let name_id = check_str(cur.read_varint_u32()?)?;
        if !seen_stn.insert(stid) {
            return Err(corrupt("duplicate key in meta.source_type_names"));
        }
        source_type_names.push((stid, name_id));
    }

    let meta = V3SegmentMeta {
        segment_id: seg_id,
        path: path_id,
        tenant_id,
        class_uid: meta_class_uid,
        ocsf_version: meta_ocsf_version,
        min_event_time_ms,
        max_event_time_ms,
        row_count,
        stripe_count,
        raw_wire_bytes,
        segment_file_bytes,
        source_type_ids,
        section_bytes,
        enrichment_provenance,
        source_type_counts,
        source_type_names,
    };

    let str_range_cnt = cur.read_checked_count(
        "source_type_ranges",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_RANGE,
    )?;
    let mut source_type_ranges = Vec::with_capacity(str_range_cnt);
    for _ in 0..str_range_cnt {
        let source_type_id = cur.read_u16()?;
        let source_type_id_str = check_str(cur.read_varint_u32()?)?;
        let row_start = cur.read_varint_u32()?;
        let row_end = cur.read_varint_u32()?;
        source_type_ranges.push(V3SourceTypeRange {
            source_type_id,
            source_type_id_str,
            row_start,
            row_end,
        });
    }

    let sc_cnt = cur.read_checked_count("all_scalar_columns", MAX_V3_STRINGS, 1)?;
    let mut all_scalar_column_ids = Vec::with_capacity(sc_cnt);
    for _ in 0..sc_cnt {
        all_scalar_column_ids.push(check_str(cur.read_varint_u32()?)?);
    }
    let ap_cnt = cur.read_checked_count("all_array_paths", MAX_V3_STRINGS, 1)?;
    let mut all_array_path_ids = Vec::with_capacity(ap_cnt);
    for _ in 0..ap_cnt {
        all_array_path_ids.push(check_str(cur.read_varint_u32()?)?);
    }
    let su_cnt = cur.read_checked_count("shredded_unmapped_paths", MAX_V3_STRINGS, 1)?;
    let mut shredded_unmapped_path_ids = Vec::with_capacity(su_cnt);
    for _ in 0..su_cnt {
        shredded_unmapped_path_ids.push(check_str(cur.read_varint_u32()?)?);
    }

    let raw_ocsf_chunks = read_raw_ocsf_chunks(&mut cur, None)?;

    let sck_cnt = cur.read_checked_count("stripe_checksums_xxh3", MAX_V3_STRIPES, 8)?;
    let mut stripe_checksums_xxh3 = Vec::with_capacity(sck_cnt);
    for _ in 0..sck_cnt {
        stripe_checksums_xxh3.push(cur.read_u64()?);
    }

    let prev_cnt = cur.read_checked_count(
        "parser_revisions",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_PARSER_REV,
    )?;
    let mut parser_revisions = Vec::with_capacity(prev_cnt);
    let mut seen_prev = HashSet::with_capacity(prev_cnt);
    for _ in 0..prev_cnt {
        let stid = cur.read_u16()?;
        let rev_id = check_str(cur.read_varint_u32()?)?;
        if !seen_prev.insert(stid) {
            return Err(corrupt("duplicate key in parser_revisions"));
        }
        parser_revisions.push((stid, rev_id));
    }

    // Stripes & flat pools
    let n_stripes = cur.read_checked_count("stripes", MAX_V3_STRIPES, MIN_BYTES_STRIPE)?;
    let mut stripes = Vec::with_capacity(n_stripes);
    let mut stripe_columns = Vec::new();
    let mut stripe_arrays = Vec::new();
    let mut array_level_chunks = Vec::new();
    let mut array_leaf_columns = Vec::new();
    let mut mini_chunks = Vec::new();
    let mut mini_blocks = Vec::new();
    let mut super_blocks = Vec::new();
    let mut stripe_source_type_ids = Vec::new();
    let mut id_ranges = Vec::new();
    let mut col_ref_column_ids = Vec::new();
    let mut total_id_ranges = 0usize;
    let mut total_columns = 0usize;
    let mut total_mini_blocks = 0usize;
    let mut total_super_blocks = 0usize;
    let mut total_arrays = 0usize;

    let read_flat_chunk =
        |cur: &mut ByteCursor<'_>,
         mini_chunks: &mut Vec<MiniChunkMeta>,
         col_ref_column_ids: &mut Vec<u32>|
         -> Result<V3ColumnChunk> {
            let flags = cur.read_u16()?;
            if strict_rev1 && (flags & !COL_FLAGS_KNOWN_MASK) != 0 {
                return Err(corrupt(format!(
                    "unknown ColumnChunkMeta flags {flags:#06x}"
                )));
            }
            let packed = cur.read_u8()?;
            let codec = decode_codec(packed & 0x0F)?;
            let dtype = decode_dtype(packed >> 4)?;
            let offset = cur.read_varint_u64()?;
            let len = cur.read_varint_u32()?;
            let uncompressed_len = cur.read_varint_u32()?;

            let mc_span = if (flags & COL_FLAG_MINI_CHUNKS) != 0 {
                let mc_cnt = cur.read_checked_count(
                    "mini_chunks",
                    MAX_V3_MINI_CHUNKS_PER_COL,
                    MIN_BYTES_MINI_CHUNK,
                )?;
                let next_total = mini_chunks
                    .len()
                    .checked_add(mc_cnt)
                    .ok_or_else(|| corrupt("total mini_chunks overflow"))?;
                if next_total > MAX_V3_TOTAL_MINI_CHUNKS {
                    return Err(corrupt("total mini_chunks exceeds CF4 cap"));
                }
                let start = mini_chunks.len() as u32;
                mini_chunks.reserve(mc_cnt);
                for _ in 0..mc_cnt {
                    mini_chunks.push(read_mini_chunk(cur, strict_rev1)?);
                }
                FlatSpan {
                    start,
                    len: mc_cnt as u32,
                }
            } else {
                FlatSpan::default()
            };

            let fsst_sym_table = if (flags & COL_FLAG_FSST_SYM_TABLE) != 0 {
                check_blob(cur.read_blob_ref()?)?
            } else {
                BlobRef::EMPTY
            };
            let col_zstd_dict = if (flags & COL_FLAG_COL_ZSTD_DICT) != 0 {
                check_blob(cur.read_blob_ref()?)?
            } else {
                BlobRef::EMPTY
            };
            let xxh3_64 = if (flags & COL_FLAG_XXH3_64) != 0 {
                Some(cur.read_u64()?)
            } else {
                None
            };
            let min_u64 = if (flags & COL_FLAG_MIN_U64) != 0 {
                Some(cur.read_u64()?)
            } else {
                None
            };
            let max_u64 = if (flags & COL_FLAG_MAX_U64) != 0 {
                Some(cur.read_u64()?)
            } else {
                None
            };
            let small_int_mask = if (flags & COL_FLAG_SMALL_INT_MASK) != 0 {
                Some(cur.read_u64()?)
            } else {
                None
            };
            let null_count = if (flags & COL_FLAG_NULL_COUNT) != 0 {
                Some(cur.read_varint_u32()?)
            } else {
                None
            };
            let ref_columns = if (flags & COL_FLAG_REF_COLUMNS) != 0 {
                let rc_cnt = cur.read_checked_count(
                    "ref_columns",
                    MAX_V3_REF_COLUMNS_PER_COL,
                    MIN_BYTES_REF_COL,
                )?;
                let next_total = col_ref_column_ids
                    .len()
                    .checked_add(rc_cnt)
                    .ok_or_else(|| corrupt("total ref_columns overflow"))?;
                if next_total > MAX_V3_TOTAL_REF_COLUMNS {
                    return Err(corrupt("total ref_columns exceeds CF4 cap"));
                }
                let start = col_ref_column_ids.len() as u32;
                col_ref_column_ids.reserve(rc_cnt);
                for _ in 0..rc_cnt {
                    col_ref_column_ids.push(check_str(cur.read_varint_u32()?)?);
                }
                FlatSpan {
                    start,
                    len: rc_cnt as u32,
                }
            } else {
                FlatSpan::default()
            };

            Ok(V3ColumnChunk {
                codec,
                dtype,
                offset,
                len,
                uncompressed_len,
                flags,
                mini_chunks: mc_span,
                fsst_sym_table,
                col_zstd_dict,
                xxh3_64,
                min_u64,
                max_u64,
                small_int_mask,
                null_count,
                ref_columns,
            })
        };

    for _ in 0..n_stripes {
        let s_flags = cur.read_u8()?;
        if strict_rev1 && (s_flags & !STRIPE_FLAGS_KNOWN_MASK) != 0 {
            return Err(corrupt(format!("unknown stripe flags {s_flags:#04x}")));
        }
        let stripe_idx = cur.read_varint_u32()?;
        let row_start = cur.read_varint_u32()?;
        let row_count = cur.read_varint_u32()?;
        let s_min_ts = cur.read_i64()?;
        let s_max_ts = cur.read_i64()?;
        let data_offset = cur.read_u64()?;
        let data_len = cur.read_varint_u32()?;
        let compact_offset = cur.read_u64()?;
        let compact_len = cur.read_varint_u32()?;
        let (zstd_dict_offset, zstd_dict_len, zstd_dict_uncomp_len) =
            if (s_flags & STRIPE_FLAG_ZSTD_DICT) != 0 {
                (cur.read_u64()?, cur.read_varint_u32()?, cur.read_varint_u32()?)
            } else {
                (0, 0, 0)
            };
        let filter_offset = cur.read_u64()?;
        let filter_len = cur.read_varint_u32()?;
        let xxh3_64 = if (s_flags & STRIPE_FLAG_XXH3_64) != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let filter_xxh3_64 = if (s_flags & STRIPE_FLAG_FILTER_XXH3_64) != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let s_id_blob = if (s_flags & STRIPE_FLAG_ID_FILTER_BLOB) != 0 {
            check_blob(cur.read_blob_ref()?)?
        } else {
            BlobRef::EMPTY
        };

        let s_stid_cnt = cur.read_checked_count(
            "stripe.source_type_ids",
            MAX_V3_SOURCE_TYPES,
            MIN_BYTES_SOURCE_TYPE_ID,
        )?;
        let stid_start = stripe_source_type_ids.len() as u32;
        stripe_source_type_ids.reserve(s_stid_cnt);
        for _ in 0..s_stid_cnt {
            stripe_source_type_ids.push(cur.read_u16()?);
        }

        let s_ir = read_id_ranges_vec(&mut cur, &mut total_id_ranges, None)?;
        let ir_start = id_ranges.len() as u32;
        let ir_len = s_ir.len() as u32;
        id_ranges.extend(s_ir);

        let mb_cnt = cur.read_checked_count(
            "stripe.mini_blocks",
            MAX_V3_MINI_BLOCKS_PER_STRIPE,
            MIN_BYTES_MINI_BLOCK,
        )?;
        total_mini_blocks = total_mini_blocks
            .checked_add(mb_cnt)
            .ok_or_else(|| corrupt("total mini_blocks overflow"))?;
        if total_mini_blocks > MAX_V3_TOTAL_MINI_BLOCKS {
            return Err(corrupt(format!(
                "cumulative mini_blocks {total_mini_blocks} exceeds cap {MAX_V3_TOTAL_MINI_BLOCKS}"
            )));
        }
        let mb_start = mini_blocks.len() as u32;
        mini_blocks.reserve(mb_cnt);
        for _ in 0..mb_cnt {
            let mb_flags = cur.read_u8()?;
            if strict_rev1 && (mb_flags & !MB_FLAGS_KNOWN_MASK) != 0 {
                return Err(corrupt(format!("unknown mini_block flags {mb_flags:#04x}")));
            }
            let mb_row_start = cur.read_varint_u32()?;
            let mb_row_count = cur.read_varint_u32()?;
            let mb_data_offset = cur.read_u64()?;
            let mb_data_len = cur.read_varint_u32()?;
            let mb_ir = read_id_ranges_vec(&mut cur, &mut total_id_ranges, None)?;
            let mb_ir_start = id_ranges.len() as u32;
            let mb_ir_len = mb_ir.len() as u32;
            id_ranges.extend(mb_ir);
            let mb_blob = if (mb_flags & MB_FLAG_ID_FILTER_BLOB) != 0 {
                check_blob(cur.read_blob_ref()?)?
            } else {
                BlobRef::EMPTY
            };
            mini_blocks.push(V3MiniBlockEntry {
                row_start: mb_row_start,
                row_count: mb_row_count,
                data_offset: mb_data_offset,
                data_len: mb_data_len,
                id_ranges: FlatSpan {
                    start: mb_ir_start,
                    len: mb_ir_len,
                },
                id_filter_blob: mb_blob,
            });
        }

        let sb_span = if (s_flags & STRIPE_FLAG_SUPER_BLOCKS) != 0 {
            let sb_cnt = cur.read_checked_count(
                "stripe.super_blocks",
                MAX_V3_SUPER_BLOCKS_PER_STRIPE,
                MIN_BYTES_SUPER_BLOCK,
            )?;
            total_super_blocks = total_super_blocks
                .checked_add(sb_cnt)
                .ok_or_else(|| corrupt("total super_blocks overflow"))?;
            if total_super_blocks > MAX_V3_TOTAL_SUPER_BLOCKS {
                return Err(corrupt(format!(
                    "cumulative super_blocks {total_super_blocks} exceeds cap {MAX_V3_TOTAL_SUPER_BLOCKS}"
                )));
            }
            let sb_start = super_blocks.len() as u32;
            super_blocks.reserve(sb_cnt);
            for _ in 0..sb_cnt {
                super_blocks.push(SuperBlockDir {
                    row_start: cur.read_varint_u32()?,
                    row_count: cur.read_varint_u32()?,
                    data_offset: cur.read_u64()?,
                    data_len: cur.read_varint_u32()?,
                });
            }
            FlatSpan {
                start: sb_start,
                len: sb_cnt as u32,
            }
        } else {
            FlatSpan::default()
        };

        let col_cnt = cur.read_checked_count(
            "stripe.columns",
            MAX_V3_COLS_PER_STRIPE,
            MIN_BYTES_NAMED_COL,
        )?;
        total_columns = total_columns
            .checked_add(col_cnt)
            .ok_or_else(|| corrupt("total columns overflow"))?;
        if total_columns > MAX_V3_TOTAL_COLUMNS {
            return Err(corrupt(format!(
                "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
            )));
        }
        let col_start = stripe_columns.len() as u32;
        stripe_columns.reserve(col_cnt);
        {
            let mut seen_cols = HashSet::with_capacity(col_cnt);
            for _ in 0..col_cnt {
                let name_id = check_str(cur.read_varint_u32()?)?;
                if !seen_cols.insert(resolve_string(&strings, name_id)?) {
                    return Err(corrupt("duplicate column key in stripe.columns"));
                }
                let chunk = read_flat_chunk(&mut cur, &mut mini_chunks, &mut col_ref_column_ids)?;
                stripe_columns.push(V3NamedColumn { name_id, chunk });
            }
        }

        let arr_cnt = cur.read_checked_count(
            "stripe.arrays",
            MAX_V3_ARRAYS_PER_STRIPE,
            MIN_BYTES_ARRAY_DIR,
        )?;
        total_arrays = total_arrays
            .checked_add(arr_cnt)
            .ok_or_else(|| corrupt("total arrays overflow"))?;
        if total_arrays > MAX_V3_TOTAL_ARRAYS {
            return Err(corrupt(format!(
                "cumulative arrays {total_arrays} exceeds cap {MAX_V3_TOTAL_ARRAYS}"
            )));
        }
        let arr_start = stripe_arrays.len() as u32;
        stripe_arrays.reserve(arr_cnt);
        {
            let mut seen_arrays = HashSet::with_capacity(arr_cnt);
            for _ in 0..arr_cnt {
                let map_key_id = check_str(cur.read_varint_u32()?)?;
                if !seen_arrays.insert(resolve_string(&strings, map_key_id)?) {
                    return Err(corrupt("duplicate array key in stripe.arrays"));
                }
                let array_path_id = check_str(cur.read_varint_u32()?)?;

                let lvl_cnt = cur.read_checked_count(
                    "array.level_offset_chunks",
                    MAX_V3_ARRAY_LEVELS,
                    MIN_BYTES_COL_CHUNK,
                )?;
                let lvl_start = array_level_chunks.len() as u32;
                array_level_chunks.reserve(lvl_cnt);
                for _ in 0..lvl_cnt {
                    array_level_chunks.push(read_flat_chunk(
                        &mut cur,
                        &mut mini_chunks,
                        &mut col_ref_column_ids,
                    )?);
                }

                let leaf_cnt = cur.read_checked_count(
                    "array.columns",
                    MAX_V3_COLS_PER_STRIPE,
                    MIN_BYTES_NAMED_COL,
                )?;
                total_columns = total_columns
                    .checked_add(leaf_cnt)
                    .ok_or_else(|| corrupt("total columns overflow"))?;
                if total_columns > MAX_V3_TOTAL_COLUMNS {
                    return Err(corrupt(format!(
                        "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
                    )));
                }
                let leaf_start = array_leaf_columns.len() as u32;
                array_leaf_columns.reserve(leaf_cnt);
                let mut seen_leaves = HashSet::with_capacity(leaf_cnt);
                for _ in 0..leaf_cnt {
                    let child_id = check_str(cur.read_varint_u32()?)?;
                    if !seen_leaves.insert(resolve_string(&strings, child_id)?) {
                        return Err(corrupt("duplicate leaf column key in array.columns"));
                    }
                    let chunk =
                        read_flat_chunk(&mut cur, &mut mini_chunks, &mut col_ref_column_ids)?;
                    array_leaf_columns.push(V3NamedColumn {
                        name_id: child_id,
                        chunk,
                    });
                }

                stripe_arrays.push(V3ArrayEntry {
                    map_key_id,
                    array_path_id,
                    level_chunks: FlatSpan {
                        start: lvl_start,
                        len: lvl_cnt as u32,
                    },
                    leaf_columns: FlatSpan {
                        start: leaf_start,
                        len: leaf_cnt as u32,
                    },
                });
            }
        }

        stripes.push(V3StripeEntry {
            stripe_idx,
            row_start,
            row_count,
            min_event_time_ms: s_min_ts,
            max_event_time_ms: s_max_ts,
            source_type_ids: FlatSpan {
                start: stid_start,
                len: s_stid_cnt as u32,
            },
            data_offset,
            data_len,
            compact_offset,
            compact_len,
            zstd_dict_offset,
            zstd_dict_len,
            zstd_dict_uncomp_len,
            mini_blocks: FlatSpan {
                start: mb_start,
                len: mb_cnt as u32,
            },
            super_blocks: sb_span,
            id_ranges: FlatSpan {
                start: ir_start,
                len: ir_len,
            },
            id_filter_blob: s_id_blob,
            columns: FlatSpan {
                start: col_start,
                len: col_cnt as u32,
            },
            arrays: FlatSpan {
                start: arr_start,
                len: arr_cnt as u32,
            },
            filter_offset,
            filter_len,
            xxh3_64,
            filter_xxh3_64,
        });
    }

    if strict_rev1 && cur.remaining() != 0 {
        return Err(corrupt(format!(
            "SEG3 footer body has {} unexpected trailing bytes",
            cur.remaining()
        )));
    }

    Ok(SegV3Directory {
        format_version: header.format_version,
        writer_revision: header.writer_revision,
        min_reader_revision: header.min_reader_revision,
        ocsf_version,
        class_uid,
        trigram_index_version,
        seg_raw_filter_offset,
        seg_raw_filter_len,
        seg_raw_filter_xxh3_64,
        id_filter_blob,
        strings,
        blob_arena: arena,
        meta,
        source_type_ranges,
        all_scalar_column_ids,
        all_array_path_ids,
        shredded_unmapped_path_ids,
        raw_ocsf_chunks,
        stripe_checksums_xxh3,
        parser_revisions,
        stripes,
        stripe_columns,
        stripe_arrays,
        array_level_chunks,
        array_leaf_columns,
        mini_chunks,
        mini_blocks,
        super_blocks,
        stripe_source_type_ids,
        id_ranges,
        col_ref_column_ids,
    })
}

/// Decode a `.seg` v3 binary envelope into a full [`SegmentFooter`] (including raw
/// `id_filter_bytes`). Primarily for standalone round-trip testing and offline inspection.
pub fn decode_v3_footer(envelope: &[u8]) -> Result<SegmentFooter> {
    decode_v3_inner(envelope, false).map(|d| d.footer)
}

/// Fast single-pass `.seg` v3 decoder for `SegmentReader::open_header` / `open_source`:
/// parses all `FuseFilter`s directly from out-of-line binary blob-arena slices (leaving
/// `id_filter_bytes` empty with 0 intermediate copies!) and allocates exact-sized collections.
pub(crate) fn decode_v3_for_reader(envelope: &[u8]) -> Result<DecodedV3ReaderFooter> {
    decode_v3_inner(envelope, true)
}

fn decode_v3_inner(
    envelope: &[u8],
    parse_id_filters_direct: bool,
) -> Result<DecodedV3ReaderFooter> {
    let verified = parse_and_verify_envelope(envelope)?;
    let header = verified.header;
    let strict_rev1 = header.writer_revision <= SEG3_WRITER_REVISION;
    let arena = verified.arena.as_ref();
    let mut cur = ByteCursor::new(&verified.body);
    let mut budget = HydrationBudget::new(MAX_V3_HYDRATED_FOOTER_BYTES);
    budget.charge(std::mem::size_of::<SegmentFooter>(), "SegmentFooter")?;

    let strings = read_string_table(&mut cur)?;

    let ocsf_version = decode_ocsf_version(cur.read_u16()?)?;
    let class_uid = cur.read_u32()?;
    let trigram_index_version = cur.read_u8()?;
    let top_flags = cur.read_u8()?;
    if strict_rev1 && (top_flags & !TOP_FLAGS_KNOWN_MASK) != 0 {
        return Err(corrupt(format!("unknown top_flags {top_flags:#04x}")));
    }
    let seg_raw_filter_offset = cur.read_u64()?;
    let seg_raw_filter_len = cur.read_u32()?;
    let seg_raw_filter_xxh3_64 = if (top_flags & TOP_FLAG_SEG_RAW_FILTER_XXH3) != 0 {
        Some(cur.read_u64()?)
    } else {
        None
    };

    let (id_filter_bytes, id_filter) = if (top_flags & TOP_FLAG_ID_FILTER_BLOB) != 0 {
        let b_ref = cur.read_blob_ref()?;
        let raw = resolve_blob(arena, b_ref)?;
        if raw.is_empty() {
            (Vec::new(), None)
        } else if parse_id_filters_direct {
            budget.charge(raw.len(), "id_filter")?;
            (Vec::new(), Some(FuseFilter::from_bytes(raw)?))
        } else {
            (budget.copy_bytes(raw, "id_filter_bytes")?, None)
        }
    } else {
        (Vec::new(), None)
    };

    // SegmentMeta
    let seg_id = budget.clone_string(
        resolve_string(&strings, cur.read_varint_u32()?)?,
        "meta.segment_id",
    )?;
    let path = budget.clone_string(
        resolve_string(&strings, cur.read_varint_u32()?)?,
        "meta.path",
    )?;
    let tenant_id = budget.clone_string(
        resolve_string(&strings, cur.read_varint_u32()?)?,
        "meta.tenant_id",
    )?;
    let meta_class_uid = cur.read_u32()?;
    let meta_ocsf_version = decode_ocsf_version(cur.read_u16()?)?;
    let min_event_time_ms = cur.read_i64()?;
    let max_event_time_ms = cur.read_i64()?;
    let row_count = cur.read_u64()?;
    let stripe_count = cur.read_u32()?;
    let raw_wire_bytes = cur.read_u64()?;
    let segment_file_bytes = cur.read_u64()?;

    let stid_cnt = cur.read_checked_count(
        "meta.source_type_ids",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_ID,
    )?;
    budget.charge_items(stid_cnt, std::mem::size_of::<u16>(), "meta.source_type_ids")?;
    let mut source_type_ids = Vec::with_capacity(stid_cnt);
    for _ in 0..stid_cnt {
        source_type_ids.push(cur.read_u16()?);
    }

    let sec_cnt = cur.read_checked_count(
        "meta.section_bytes",
        MAX_V3_SECTION_ENTRIES,
        MIN_BYTES_SECTION_ENTRY,
    )?;
    budget.charge_items(
        sec_cnt,
        std::mem::size_of::<(String, u64)>() + 32,
        "meta.section_bytes",
    )?;
    let mut section_bytes = BTreeMap::new();
    for _ in 0..sec_cnt {
        let k = budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "meta.section_bytes",
        )?;
        let v = cur.read_u64()?;
        if section_bytes.insert(k, v).is_some() {
            return Err(corrupt("duplicate key in meta.section_bytes"));
        }
    }

    let ep_cnt = cur.read_checked_count(
        "meta.enrichment_provenance",
        MAX_V3_ENRICHMENT_ENTRIES,
        MIN_BYTES_ENRICHMENT_ENTRY,
    )?;
    budget.charge_items(
        ep_cnt,
        std::mem::size_of::<EnrichmentProvenanceEntry>(),
        "meta.enrichment_provenance",
    )?;
    let mut enrichment_provenance = Vec::with_capacity(ep_cnt);
    for _ in 0..ep_cnt {
        enrichment_provenance.push(EnrichmentProvenanceEntry {
            feed_id: budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "meta.enrichment_provenance.feed_id",
            )?,
            snapshot_sha256: budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "meta.enrichment_provenance.snapshot_sha256",
            )?,
            revision: budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "meta.enrichment_provenance.revision",
            )?,
            enriched_at_ms: cur.read_i64()?,
        });
    }

    let stc_cnt = cur.read_checked_count(
        "meta.source_type_counts",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_COUNT,
    )?;
    budget.charge_items(
        stc_cnt,
        std::mem::size_of::<(u16, u64)>() + 32,
        "meta.source_type_counts",
    )?;
    let mut source_type_counts = BTreeMap::new();
    for _ in 0..stc_cnt {
        let k = cur.read_u16()?;
        let v = cur.read_u64()?;
        if source_type_counts.insert(k, v).is_some() {
            return Err(corrupt("duplicate key in meta.source_type_counts"));
        }
    }

    let stn_cnt = cur.read_checked_count(
        "meta.source_type_names",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_NAME,
    )?;
    budget.charge_items(
        stn_cnt,
        std::mem::size_of::<(u16, String)>() + 32,
        "meta.source_type_names",
    )?;
    let mut source_type_names = BTreeMap::new();
    for _ in 0..stn_cnt {
        let k = cur.read_u16()?;
        let v = budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "meta.source_type_names",
        )?;
        if source_type_names.insert(k, v).is_some() {
            return Err(corrupt("duplicate key in meta.source_type_names"));
        }
    }

    let meta = SegmentMeta {
        segment_id: seg_id,
        path,
        tenant_id,
        class_uid: meta_class_uid,
        ocsf_version: meta_ocsf_version,
        min_event_time_ms,
        max_event_time_ms,
        row_count,
        stripe_count,
        raw_wire_bytes,
        segment_file_bytes,
        source_type_ids,
        section_bytes,
        enrichment_provenance,
        source_type_counts,
        source_type_names,
    };

    let str_range_cnt = cur.read_checked_count(
        "source_type_ranges",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_SOURCE_TYPE_RANGE,
    )?;
    budget.charge_items(
        str_range_cnt,
        std::mem::size_of::<SourceTypeRange>(),
        "source_type_ranges",
    )?;
    let mut source_type_ranges = Vec::with_capacity(str_range_cnt);
    for _ in 0..str_range_cnt {
        source_type_ranges.push(SourceTypeRange {
            source_type_id: cur.read_u16()?,
            source_type: budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "source_type_ranges.source_type",
            )?,
            row_start: cur.read_varint_u32()?,
            row_end: cur.read_varint_u32()?,
        });
    }

    let sc_cnt = cur.read_checked_count("all_scalar_columns", MAX_V3_STRINGS, 1)?;
    budget.charge_items(sc_cnt, std::mem::size_of::<String>(), "all_scalar_columns")?;
    let mut all_scalar_columns = Vec::with_capacity(sc_cnt);
    for _ in 0..sc_cnt {
        all_scalar_columns.push(budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "all_scalar_columns",
        )?);
    }

    let ap_cnt = cur.read_checked_count("all_array_paths", MAX_V3_STRINGS, 1)?;
    budget.charge_items(ap_cnt, std::mem::size_of::<String>(), "all_array_paths")?;
    let mut all_array_paths = Vec::with_capacity(ap_cnt);
    for _ in 0..ap_cnt {
        all_array_paths.push(budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "all_array_paths",
        )?);
    }

    let su_cnt = cur.read_checked_count("shredded_unmapped_paths", MAX_V3_STRINGS, 1)?;
    budget.charge_items(
        su_cnt,
        std::mem::size_of::<String>(),
        "shredded_unmapped_paths",
    )?;
    let mut shredded_unmapped_paths = Vec::with_capacity(su_cnt);
    for _ in 0..su_cnt {
        shredded_unmapped_paths.push(budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "shredded_unmapped_paths",
        )?);
    }

    let raw_ocsf_chunks = read_raw_ocsf_chunks(&mut cur, Some(&mut budget))?;

    let sck_cnt = cur.read_checked_count("stripe_checksums_xxh3", MAX_V3_STRIPES, 8)?;
    budget.charge_items(
        sck_cnt,
        std::mem::size_of::<u64>(),
        "stripe_checksums_xxh3",
    )?;
    let mut stripe_checksums_xxh3 = Vec::with_capacity(sck_cnt);
    for _ in 0..sck_cnt {
        stripe_checksums_xxh3.push(cur.read_u64()?);
    }

    let prev_cnt = cur.read_checked_count(
        "parser_revisions",
        MAX_V3_SOURCE_TYPES,
        MIN_BYTES_PARSER_REV,
    )?;
    budget.charge_items(
        prev_cnt,
        std::mem::size_of::<(u16, String)>() + 32,
        "parser_revisions",
    )?;
    let mut parser_revisions = BTreeMap::new();
    for _ in 0..prev_cnt {
        let k = cur.read_u16()?;
        let v = budget.clone_string(
            resolve_string(&strings, cur.read_varint_u32()?)?,
            "parser_revisions",
        )?;
        if parser_revisions.insert(k, v).is_some() {
            return Err(corrupt("duplicate key in parser_revisions"));
        }
    }

    // Stripes
    let n_stripes = cur.read_checked_count("stripes", MAX_V3_STRIPES, MIN_BYTES_STRIPE)?;
    budget.charge_items(n_stripes, std::mem::size_of::<StripeDirectory>(), "stripes")?;
    if parse_id_filters_direct {
        budget.charge_items(
            n_stripes,
            std::mem::size_of::<Option<FuseFilter>>()
                + std::mem::size_of::<Vec<Option<FuseFilter>>>(),
            "stripe_id_filters",
        )?;
    }
    let mut stripes = Vec::with_capacity(n_stripes);
    let mut stripe_id_filters = Vec::with_capacity(if parse_id_filters_direct { n_stripes } else { 0 });
    let mut mb_id_filters = Vec::with_capacity(if parse_id_filters_direct { n_stripes } else { 0 });
    let mut total_columns = 0usize;
    let mut total_mini_chunks = 0usize;
    let mut total_id_ranges = 0usize;
    let mut total_mini_blocks = 0usize;
    let mut total_super_blocks = 0usize;
    let mut total_arrays = 0usize;
    let mut total_ref_columns = 0usize;

    for _ in 0..n_stripes {
        let s_flags = cur.read_u8()?;
        if strict_rev1 && (s_flags & !STRIPE_FLAGS_KNOWN_MASK) != 0 {
            return Err(corrupt(format!("unknown stripe flags {s_flags:#04x}")));
        }
        let stripe_idx = cur.read_varint_u32()?;
        let row_start = cur.read_varint_u32()?;
        let row_count = cur.read_varint_u32()?;
        let s_min_ts = cur.read_i64()?;
        let s_max_ts = cur.read_i64()?;
        let data_offset = cur.read_u64()?;
        let data_len = cur.read_varint_u32()?;
        let compact_offset = cur.read_u64()?;
        let compact_len = cur.read_varint_u32()?;
        let (zstd_dict_offset, zstd_dict_len, zstd_dict_uncomp_len) =
            if (s_flags & STRIPE_FLAG_ZSTD_DICT) != 0 {
                (cur.read_u64()?, cur.read_varint_u32()?, cur.read_varint_u32()?)
            } else {
                (0, 0, 0)
            };
        let filter_offset = cur.read_u64()?;
        let filter_len = cur.read_varint_u32()?;
        let xxh3_64 = if (s_flags & STRIPE_FLAG_XXH3_64) != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let filter_xxh3_64 = if (s_flags & STRIPE_FLAG_FILTER_XXH3_64) != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let s_id_filter_bytes = if (s_flags & STRIPE_FLAG_ID_FILTER_BLOB) != 0 {
            let b_ref = cur.read_blob_ref()?;
            let raw = resolve_blob(arena, b_ref)?;
            if raw.is_empty() {
                if parse_id_filters_direct {
                    stripe_id_filters.push(None);
                }
                Vec::new()
            } else if parse_id_filters_direct {
                budget.charge(raw.len(), "stripe.id_filter")?;
                stripe_id_filters.push(Some(FuseFilter::from_bytes(raw)?));
                Vec::new()
            } else {
                budget.copy_bytes(raw, "stripe.id_filter_bytes")?
            }
        } else {
            if parse_id_filters_direct {
                stripe_id_filters.push(None);
            }
            Vec::new()
        };

        let s_stid_cnt = cur.read_checked_count(
            "stripe.source_type_ids",
            MAX_V3_SOURCE_TYPES,
            MIN_BYTES_SOURCE_TYPE_ID,
        )?;
        budget.charge_items(
            s_stid_cnt,
            std::mem::size_of::<u16>(),
            "stripe.source_type_ids",
        )?;
        let mut s_source_type_ids = Vec::with_capacity(s_stid_cnt);
        for _ in 0..s_stid_cnt {
            s_source_type_ids.push(cur.read_u16()?);
        }

        let s_id_ranges = read_id_ranges_vec(&mut cur, &mut total_id_ranges, Some(&mut budget))?;

        let mb_cnt = cur.read_checked_count(
            "stripe.mini_blocks",
            MAX_V3_MINI_BLOCKS_PER_STRIPE,
            MIN_BYTES_MINI_BLOCK,
        )?;
        total_mini_blocks = total_mini_blocks
            .checked_add(mb_cnt)
            .ok_or_else(|| corrupt("total mini_blocks overflow"))?;
        if total_mini_blocks > MAX_V3_TOTAL_MINI_BLOCKS {
            return Err(corrupt(format!(
                "cumulative mini_blocks {total_mini_blocks} exceeds cap {MAX_V3_TOTAL_MINI_BLOCKS}"
            )));
        }
        budget.charge_items(mb_cnt, std::mem::size_of::<MiniBlockDir>(), "stripe.mini_blocks")?;
        if parse_id_filters_direct {
            budget.charge_items(
                mb_cnt,
                std::mem::size_of::<Option<FuseFilter>>(),
                "mb_id_filters",
            )?;
        }
        let mut mini_blocks = Vec::with_capacity(mb_cnt);
        let mut per_mb_filters = Vec::with_capacity(if parse_id_filters_direct { mb_cnt } else { 0 });
        for _ in 0..mb_cnt {
            let mb_flags = cur.read_u8()?;
            if strict_rev1 && (mb_flags & !MB_FLAGS_KNOWN_MASK) != 0 {
                return Err(corrupt(format!("unknown mini_block flags {mb_flags:#04x}")));
            }
            let mb_row_start = cur.read_varint_u32()?;
            let mb_row_count = cur.read_varint_u32()?;
            let mb_data_offset = cur.read_u64()?;
            let mb_data_len = cur.read_varint_u32()?;
            let mb_id_ranges =
                read_id_ranges_vec(&mut cur, &mut total_id_ranges, Some(&mut budget))?;
            let mb_id_filter_bytes = if (mb_flags & MB_FLAG_ID_FILTER_BLOB) != 0 {
                let b_ref = cur.read_blob_ref()?;
                let raw = resolve_blob(arena, b_ref)?;
                if raw.is_empty() {
                    if parse_id_filters_direct {
                        per_mb_filters.push(None);
                    }
                    Vec::new()
                } else if parse_id_filters_direct {
                    budget.charge(raw.len(), "mini_block.id_filter")?;
                    per_mb_filters.push(Some(FuseFilter::from_bytes(raw)?));
                    Vec::new()
                } else {
                    budget.copy_bytes(raw, "mini_block.id_filter_bytes")?
                }
            } else {
                if parse_id_filters_direct {
                    per_mb_filters.push(None);
                }
                Vec::new()
            };
            mini_blocks.push(MiniBlockDir {
                row_start: mb_row_start,
                row_count: mb_row_count,
                data_offset: mb_data_offset,
                data_len: mb_data_len,
                id_ranges: mb_id_ranges,
                id_filter_bytes: mb_id_filter_bytes,
            });
        }
        if parse_id_filters_direct {
            mb_id_filters.push(per_mb_filters);
        }

        let super_blocks = if (s_flags & STRIPE_FLAG_SUPER_BLOCKS) != 0 {
            let sb_cnt = cur.read_checked_count(
                "stripe.super_blocks",
                MAX_V3_SUPER_BLOCKS_PER_STRIPE,
                MIN_BYTES_SUPER_BLOCK,
            )?;
            total_super_blocks = total_super_blocks
                .checked_add(sb_cnt)
                .ok_or_else(|| corrupt("total super_blocks overflow"))?;
            if total_super_blocks > MAX_V3_TOTAL_SUPER_BLOCKS {
                return Err(corrupt(format!(
                    "cumulative super_blocks {total_super_blocks} exceeds cap {MAX_V3_TOTAL_SUPER_BLOCKS}"
                )));
            }
            budget.charge_items(
                sb_cnt,
                std::mem::size_of::<SuperBlockDir>(),
                "stripe.super_blocks",
            )?;
            let mut sbs = Vec::with_capacity(sb_cnt);
            for _ in 0..sb_cnt {
                sbs.push(SuperBlockDir {
                    row_start: cur.read_varint_u32()?,
                    row_count: cur.read_varint_u32()?,
                    data_offset: cur.read_u64()?,
                    data_len: cur.read_varint_u32()?,
                });
            }
            sbs
        } else {
            Vec::new()
        };

        let col_cnt = cur.read_checked_count(
            "stripe.columns",
            MAX_V3_COLS_PER_STRIPE,
            MIN_BYTES_NAMED_COL,
        )?;
        total_columns = total_columns
            .checked_add(col_cnt)
            .ok_or_else(|| corrupt("total columns overflow"))?;
        if total_columns > MAX_V3_TOTAL_COLUMNS {
            return Err(corrupt(format!(
                "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
            )));
        }
        budget.charge_items(
            col_cnt,
            std::mem::size_of::<(String, ColumnChunkMeta)>() + 48,
            "stripe.columns",
        )?;
        let mut columns = BTreeMap::new();
        for _ in 0..col_cnt {
            let key = budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "stripe.columns.key",
            )?;
            let cm = read_column_chunk_hydrated(
                &mut cur,
                &strings,
                arena,
                strict_rev1,
                &mut total_mini_chunks,
                &mut total_ref_columns,
                &mut budget,
            )?;
            if columns.insert(key, cm).is_some() {
                return Err(corrupt("duplicate column key in stripe.columns"));
            }
        }

        let arr_cnt = cur.read_checked_count(
            "stripe.arrays",
            MAX_V3_ARRAYS_PER_STRIPE,
            MIN_BYTES_ARRAY_DIR,
        )?;
        total_arrays = total_arrays
            .checked_add(arr_cnt)
            .ok_or_else(|| corrupt("total arrays overflow"))?;
        if total_arrays > MAX_V3_TOTAL_ARRAYS {
            return Err(corrupt(format!(
                "cumulative arrays {total_arrays} exceeds cap {MAX_V3_TOTAL_ARRAYS}"
            )));
        }
        budget.charge_items(
            arr_cnt,
            std::mem::size_of::<(String, ArrayDirectory)>() + 48,
            "stripe.arrays",
        )?;
        let mut arrays = BTreeMap::new();
        for _ in 0..arr_cnt {
            let map_key = budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "stripe.arrays.key",
            )?;
            let array_path = budget.clone_string(
                resolve_string(&strings, cur.read_varint_u32()?)?,
                "stripe.arrays.array_path",
            )?;

            let lvl_cnt = cur.read_checked_count(
                "array.level_offset_chunks",
                MAX_V3_ARRAY_LEVELS,
                MIN_BYTES_COL_CHUNK,
            )?;
            budget.charge_items(
                lvl_cnt,
                std::mem::size_of::<ColumnChunkMeta>(),
                "array.level_offset_chunks",
            )?;
            let mut level_offset_chunks = Vec::with_capacity(lvl_cnt);
            for _ in 0..lvl_cnt {
                level_offset_chunks.push(read_column_chunk_hydrated(
                    &mut cur,
                    &strings,
                    arena,
                    strict_rev1,
                    &mut total_mini_chunks,
                    &mut total_ref_columns,
                    &mut budget,
                )?);
            }

            let leaf_cnt = cur.read_checked_count(
                "array.columns",
                MAX_V3_COLS_PER_STRIPE,
                MIN_BYTES_NAMED_COL,
            )?;
            total_columns = total_columns
                .checked_add(leaf_cnt)
                .ok_or_else(|| corrupt("total columns overflow"))?;
            if total_columns > MAX_V3_TOTAL_COLUMNS {
                return Err(corrupt(format!(
                    "cumulative columns {total_columns} exceeds cap {MAX_V3_TOTAL_COLUMNS}"
                )));
            }
            budget.charge_items(
                leaf_cnt,
                std::mem::size_of::<(String, ColumnChunkMeta)>() + 48,
                "array.columns",
            )?;
            let mut child_cols = BTreeMap::new();
            for _ in 0..leaf_cnt {
                let ck = budget.clone_string(
                    resolve_string(&strings, cur.read_varint_u32()?)?,
                    "array.columns.key",
                )?;
                let cm = read_column_chunk_hydrated(
                    &mut cur,
                    &strings,
                    arena,
                    strict_rev1,
                    &mut total_mini_chunks,
                    &mut total_ref_columns,
                    &mut budget,
                )?;
                if child_cols.insert(ck, cm).is_some() {
                    return Err(corrupt("duplicate leaf column key in array.columns"));
                }
            }

            if arrays
                .insert(
                    map_key,
                    ArrayDirectory {
                        array_path,
                        level_offset_chunks,
                        columns: child_cols,
                    },
                )
                .is_some()
            {
                return Err(corrupt("duplicate array key in stripe.arrays"));
            }
        }

        stripes.push(StripeDirectory {
            stripe_idx,
            row_start,
            row_count,
            min_event_time_ms: s_min_ts,
            max_event_time_ms: s_max_ts,
            source_type_ids: s_source_type_ids,
            data_offset,
            data_len,
            compact_offset,
            compact_len,
            zstd_dict_offset,
            zstd_dict_len,
            zstd_dict_uncomp_len,
            mini_blocks,
            super_blocks,
            id_ranges: s_id_ranges,
            id_filter_bytes: s_id_filter_bytes,
            columns,
            arrays,
            filter_offset,
            filter_len,
            xxh3_64,
            filter_xxh3_64,
        });
    }

    if strict_rev1 && cur.remaining() != 0 {
        return Err(corrupt(format!(
            "SEG3 footer body has {} unexpected trailing bytes",
            cur.remaining()
        )));
    }

    Ok(DecodedV3ReaderFooter {
        footer: SegmentFooter {
            format_version: header.format_version,
            meta,
            ocsf_version,
            class_uid,
            source_type_ranges,
            stripes,
            all_scalar_columns,
            all_array_paths,
            shredded_unmapped_paths,
            raw_ocsf_chunks,
            id_filter_bytes,
            seg_raw_filter_offset,
            seg_raw_filter_len,
            seg_raw_filter_xxh3_64,
            trigram_index_version,
            stripe_checksums_xxh3,
            parser_revisions,
            writer_revision: header.writer_revision,
            min_reader_revision: header.min_reader_revision,
            footer_xxh3: None,
        },
        id_filter,
        stripe_id_filters,
        mb_id_filters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::writer::encode_i64_ordered;

    /// Build a synthetic `SEG3` envelope with valid header/arena/body `xxh3_64` checksums
    /// for negative CF4 corrupt-input testing.
    fn wrap_synthetic_v3_envelope(
        format_version: u32,
        min_reader_revision: u32,
        writer_revision: u32,
        flags: u32,
        arena_stored: &[u8],
        arena_uncomp_len: u32,
        body_stored: &[u8],
        body_uncomp_len: u32,
    ) -> Vec<u8> {
        let arena_xxh3 = xxh3_64_with_seed(arena_stored, SEG3_SEED_ARENA);
        let body_xxh3 = xxh3_64_with_seed(body_stored, SEG3_SEED_BODY);
        let mut out = Vec::with_capacity(SEG3_HEADER_LEN + arena_stored.len() + body_stored.len());
        out.extend_from_slice(&SEG3_FOOTER_MAGIC);
        out.extend_from_slice(&format_version.to_le_bytes());
        out.extend_from_slice(&min_reader_revision.to_le_bytes());
        out.extend_from_slice(&writer_revision.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(arena_stored.len() as u32).to_le_bytes());
        out.extend_from_slice(&arena_uncomp_len.to_le_bytes());
        out.extend_from_slice(&arena_xxh3.to_le_bytes());
        out.extend_from_slice(&(body_stored.len() as u32).to_le_bytes());
        out.extend_from_slice(&body_uncomp_len.to_le_bytes());
        out.extend_from_slice(&body_xxh3.to_le_bytes());
        let header_xxh3 = xxh3_64_with_seed(&out[..52], SEG3_SEED_HEADER);
        out.extend_from_slice(&header_xxh3.to_le_bytes());
        out.extend_from_slice(arena_stored);
        out.extend_from_slice(body_stored);
        out
    }

    fn build_rich_synthetic_footer(num_stripes: usize) -> SegmentFooter {
        let mut section_bytes = BTreeMap::new();
        section_bytes.insert("preamble".into(), 12);
        section_bytes.insert("typed_cols".into(), 48_000);
        section_bytes.insert("hunt_strings_fsst".into(), 96_000);
        section_bytes.insert("bulk_text".into(), 128_000);
        section_bytes.insert("filters".into(), 18_000);
        section_bytes.insert("footer_trailer".into(), 4_096);

        let mut source_type_counts = BTreeMap::new();
        source_type_counts.insert(1, (num_stripes as u64) * 512);
        source_type_counts.insert(2, (num_stripes as u64) * 512);

        let mut source_type_names = BTreeMap::new();
        source_type_names.insert(1, "windows_sysmon".into());
        source_type_names.insert(2, "crowdstrike_fdr".into());

        let mut parser_revisions = BTreeMap::new();
        parser_revisions.insert(1, "v3:a1b2c3d4".into());
        parser_revisions.insert(2, "builtin:9f8e7d6c".into());

        // Simulated FSST symbol table + column Zstd dict + BinaryFuse blobs.
        let fake_fsst: Vec<u8> = (0..1_536u32).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let fake_col_dict: Vec<u8> = (0..2_048u32).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
        let seg_id_filter = FuseFilter::build((0..4_096u64).collect()).to_bytes();

        let mut stripes = Vec::with_capacity(num_stripes);
        let mut stripe_checksums = Vec::with_capacity(num_stripes);
        for s_idx in 0..num_stripes {
            let mut columns = BTreeMap::new();
            columns.insert(
                "process.cmd_line".into(),
                ColumnChunkMeta {
                    codec: ColumnCodec::FsstZstd,
                    dtype: ColumnDtype::String,
                    offset: 1000 + (s_idx as u64) * 50_000,
                    len: 12_345,
                    uncompressed_len: 44_000,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: (0..4)
                        .map(|m| MiniChunkMeta {
                            codec: ColumnCodec::FsstZstd,
                            offset: 1000 + (s_idx as u64) * 50_000 + (m as u64) * 3000,
                            len: 3000,
                            uncompressed_len: 11_000,
                            row_count: 256,
                            uses_stripe_dict: m % 2 == 1,
                            xxh3_64: Some(0xABCD_0000 + (s_idx as u64) * 16 + m as u64),
                        })
                        .collect(),
                    fsst_sym_table: fake_fsst.clone(),
                    col_zstd_dict: fake_col_dict.clone(),
                    is_super_chunked: false,
                    xxh3_64: None,
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                },
            );
            columns.insert(
                "status_id".into(),
                ColumnChunkMeta {
                    codec: ColumnCodec::ZstdBinary,
                    dtype: ColumnDtype::Int64,
                    offset: 20_000 + (s_idx as u64) * 50_000,
                    len: 220,
                    uncompressed_len: 1024,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: Some(0x1111_2222_3333_4444 ^ (s_idx as u64)),
                    min_u64: Some(encode_i64_ordered(1)),
                    max_u64: Some(encode_i64_ordered(2)),
                    small_int_mask: Some((1u64 << 1) | (1u64 << 2)),
                    null_count: Some(0),
                    ref_columns: Vec::new(),
                },
            );
            columns.insert(
                "message".into(),
                ColumnChunkMeta {
                    codec: ColumnCodec::ClpZstd,
                    dtype: ColumnDtype::String,
                    offset: 21_000 + (s_idx as u64) * 50_000,
                    len: 800,
                    uncompressed_len: 8000,
                    has_msg_eq_raw: true,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: true,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: true,
                    xxh3_64: Some(0x5555_6666_7777_8888),
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                },
            );
            columns.insert(
                "metadata.uid".into(),
                ColumnChunkMeta {
                    codec: ColumnCodec::ZstdStrings,
                    dtype: ColumnDtype::String,
                    offset: 22_000 + (s_idx as u64) * 50_000,
                    len: 64,
                    uncompressed_len: 128,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: true,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: Some(0x9999_AAAA),
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                },
            );

            let mut arr_cols = BTreeMap::new();
            arr_cols.insert(
                "value".into(),
                ColumnChunkMeta {
                    codec: ColumnCodec::HexZstd,
                    dtype: ColumnDtype::String,
                    offset: 25_000 + (s_idx as u64) * 50_000,
                    len: 1024,
                    uncompressed_len: 4096,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: Some(0xCAFE_BABE),
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                },
            );
            let mut arrays = BTreeMap::new();
            arrays.insert(
                "process.file.hashes".into(),
                ArrayDirectory {
                    array_path: "process.file.hashes".into(),
                    level_offset_chunks: vec![ColumnChunkMeta {
                        codec: ColumnCodec::ZstdBinary,
                        dtype: ColumnDtype::UInt64,
                        offset: 24_000 + (s_idx as u64) * 50_000,
                        len: 180,
                        uncompressed_len: 1024,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: false,
                        mini_chunks: Vec::new(),
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: false,
                        xxh3_64: Some(0xDEAD_BEEF),
                        min_u64: None,
                        max_u64: None,
                        small_int_mask: None,
                        null_count: None,
                        ref_columns: Vec::new(),
                    }],
                    columns: arr_cols,
                },
            );

            let mb_bloom = FuseFilter::build((0..256u64).map(|k| k + (s_idx as u64) * 1000).collect()).to_bytes();
            let stripe_bloom = FuseFilter::build_16((0..1024u64).map(|k| k + (s_idx as u64) * 1000).collect()).to_bytes();
            let mut min_id = [0u8; 16];
            min_id[0] = s_idx as u8;
            let mut max_id = [0xFFu8; 16];
            max_id[0] = s_idx as u8;
            let s_xxh3 = 0x1000_0000_0000_0000u64 + s_idx as u64;
            stripe_checksums.push(s_xxh3);

            stripes.push(StripeDirectory {
                stripe_idx: s_idx as u32,
                row_start: (s_idx as u32) * 1024,
                row_count: 1024,
                min_event_time_ms: 1_770_000_000_000 + (s_idx as i64) * 10_000,
                max_event_time_ms: 1_770_000_009_999 + (s_idx as i64) * 10_000,
                source_type_ids: vec![1, 2],
                data_offset: 12 + (s_idx as u64) * 50_000,
                data_len: 48_000,
                compact_offset: 100 + (s_idx as u64) * 50_000,
                compact_len: 4_000,
                zstd_dict_offset: 5_000 + (s_idx as u64) * 50_000,
                zstd_dict_len: 512,
                zstd_dict_uncomp_len: 2048,
                mini_blocks: vec![MiniBlockDir {
                    row_start: 0,
                    row_count: 256,
                    data_offset: 10_000 + (s_idx as u64) * 50_000,
                    data_len: 8_000,
                    id_ranges: vec![(1, 0, 128, min_id, max_id), (2, 128, 256, min_id, max_id)],
                    id_filter_bytes: mb_bloom,
                }],
                super_blocks: vec![SuperBlockDir {
                    row_start: 0,
                    row_count: 1024,
                    data_offset: 30_000 + (s_idx as u64) * 50_000,
                    data_len: 16_000,
                }],
                id_ranges: vec![(1, 0, 512, min_id, max_id), (2, 512, 1024, min_id, max_id)],
                id_filter_bytes: stripe_bloom,
                columns,
                arrays,
                filter_offset: 900_000 + (s_idx as u64) * 4_000,
                filter_len: 3_500,
                xxh3_64: Some(s_xxh3),
                filter_xxh3_64: Some(0x2000_0000_0000_0000u64 + s_idx as u64),
            });
        }

        SegmentFooter {
            format_version: SEGMENT_FORMAT_VERSION_V3,
            meta: SegmentMeta {
                segment_id: "seg-v3-synthetic-001".into(),
                path: "s3://bucket/tenant/seg-v3-synthetic-001.seg".into(),
                tenant_id: "tenant-alpha".into(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: 1_770_000_000_000,
                max_event_time_ms: 1_770_000_099_999,
                row_count: (num_stripes as u64) * 1024,
                stripe_count: num_stripes as u32,
                raw_wire_bytes: (num_stripes as u64) * 512_000,
                segment_file_bytes: 1_234_567,
                source_type_ids: vec![1, 2],
                section_bytes,
                enrichment_provenance: vec![EnrichmentProvenanceEntry {
                    feed_id: "ipinfo_lite".into(),
                    snapshot_sha256: "a".repeat(64),
                    revision: "2026-12-01".into(),
                    enriched_at_ms: 1_770_000_000_000,
                }],
                source_type_counts,
                source_type_names,
            },
            ocsf_version: OcsfVersion::V1_10,
            class_uid: 1007,
            source_type_ranges: vec![
                SourceTypeRange {
                    source_type_id: 1,
                    source_type: "windows_sysmon".into(),
                    row_start: 0,
                    row_end: (num_stripes as u32) * 512,
                },
                SourceTypeRange {
                    source_type_id: 2,
                    source_type: "crowdstrike_fdr".into(),
                    row_start: (num_stripes as u32) * 512,
                    row_end: (num_stripes as u32) * 1024,
                },
            ],
            stripes,
            all_scalar_columns: vec![
                "message".into(),
                "metadata.uid".into(),
                "process.cmd_line".into(),
                "status_id".into(),
            ],
            all_array_paths: vec!["process.file.hashes".into()],
            shredded_unmapped_paths: vec!["unmapped.vendor_tag".into()],
            raw_ocsf_chunks: vec![RawOcsfChunkMeta {
                chunk_idx: 0,
                min_id: [1u8; 16],
                max_id: [2u8; 16],
                file_offset: 777,
                compressed_len: 100,
                uncompressed_len: 300,
                row_count: 16,
            }],
            id_filter_bytes: seg_id_filter,
            seg_raw_filter_offset: 980_000,
            seg_raw_filter_len: 6_400,
            seg_raw_filter_xxh3_64: Some(0xFEED_FACE_1234_5678),
            trigram_index_version: 2,
            stripe_checksums_xxh3: stripe_checksums,
            parser_revisions,
            writer_revision: SEG3_WRITER_REVISION,
            min_reader_revision: SEG3_MIN_READER_REVISION,
            footer_xxh3: None,
        }
    }

    #[test]
    fn t3_1_seg_v3_footer_and_directory_exact_roundtrip_and_size_reduction() {
        let orig = build_rich_synthetic_footer(8);
        let env1 = encode_v3_footer(&orig, 6).unwrap();
        let env2 = encode_v3_footer(&orig, 6).unwrap();
        assert_eq!(env1, env2, "v3 binary encoding must be 100% deterministic");
        assert!(env1.starts_with(&SEG3_FOOTER_MAGIC));

        let hdr = parse_v3_header(&env1).unwrap();
        assert_eq!(hdr.format_version, SEGMENT_FORMAT_VERSION_V3);
        assert_eq!(hdr.min_reader_revision, SEG3_MIN_READER_REVISION);
        assert_eq!(hdr.writer_revision, SEG3_WRITER_REVISION);
        assert!(
            hdr.blob_arena_uncompressed_len > 0,
            "FSST/dict/bloom blobs must reside in the out-of-line binary blob arena"
        );

        // 1. Standalone full `decode_v3_footer` parity (comparing serialized canonical JSON).
        let decoded = decode_v3_footer(&env1).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::to_value(&orig).unwrap(),
            "decoded v3 SegmentFooter must match original 1:1 on every single field"
        );

        // 2. Compact interned/flat `SegV3Directory` parity + RAM savings proof.
        let dir = decode_v3_directory(&env1).unwrap();
        let hydrated_from_dir = dir.to_segment_footer().unwrap();
        assert_eq!(
            serde_json::to_value(&hydrated_from_dir).unwrap(),
            serde_json::to_value(&orig).unwrap(),
            "SegV3Directory -> to_segment_footer must match original 1:1"
        );
        // Blob deduplication check: all 8 stripes shared identical `fake_fsst` (1536B) and
        // `fake_col_dict` (2048B), so they must be stored ONCE in the blob arena!
        let naive_blob_sum: usize = orig.id_filter_bytes.len()
            + orig
                .stripes
                .iter()
                .map(|s| {
                    s.id_filter_bytes.len()
                        + s.mini_blocks.iter().map(|m| m.id_filter_bytes.len()).sum::<usize>()
                        + s.columns
                            .values()
                            .map(|c| c.fsst_sym_table.len() + c.col_zstd_dict.len())
                            .sum::<usize>()
                })
                .sum::<usize>();
        assert!(
            dir.blob_arena.len() < naive_blob_sum,
            "blob arena ({} B) should deduplicate identical blobs vs naive ({naive_blob_sum} B)",
            dir.blob_arena.len()
        );

        // 3. Direct reader decode (`decode_v3_for_reader`) frees `id_filter_bytes` while hydrating live `FuseFilter`s.
        let for_reader = decode_v3_for_reader(&env1).unwrap();
        assert!(for_reader.id_filter.is_some());
        assert!(for_reader.footer.id_filter_bytes.is_empty());
        assert_eq!(for_reader.stripe_id_filters.len(), 8);
        assert!(for_reader.stripe_id_filters.iter().all(Option::is_some));
        assert!(for_reader.footer.stripes.iter().all(|s| s.id_filter_bytes.is_empty()));
        assert!(for_reader.mb_id_filters.iter().all(|v| v.len() == 1 && v[0].is_some()));

        // 4. Compare wire size against v2 Zstd-compressed JSON footer!
        let v2_json = serde_json::to_vec(&orig).unwrap();
        let v2_comp = zstd::bulk::compress(&v2_json, 6).unwrap();
        assert!(
            env1.len() < v2_comp.len(),
            "v3 envelope ({} B) must be significantly smaller than v2 compressed JSON ({} B)",
            env1.len(),
            v2_comp.len()
        );
    }

    #[test]
    fn t3_1_cf4_corrupt_v3_inputs_fail_closed_zero_panics_zero_oom() {
        let orig = build_rich_synthetic_footer(2);
        let valid_env = encode_v3_footer(&orig, 6).unwrap();

        // 1. Truncated headers / envelopes (every prefix length).
        for trunc in [0usize, 1, 3, 4, 12, 30, 59, valid_env.len() - 1] {
            let res = decode_v3_footer(&valid_env[..trunc]);
            assert!(res.is_err(), "truncated length {trunc} must fail cleanly");
            let res_dir = decode_v3_directory(&valid_env[..trunc]);
            assert!(res_dir.is_err(), "truncated dir length {trunc} must fail cleanly");
        }

        // 2. Single-bit flip in header, blob arena, AND footer body must fail checksum!
        let hdr = parse_v3_header(&valid_env).unwrap();
        let flip_positions = [
            4usize,                                                // format_version inside header
            24,                                                    // arena_uncomp_len inside header
            55,                                                    // header_xxh3_64 itself
            SEG3_HEADER_LEN,                                       // first byte of blob arena
            SEG3_HEADER_LEN + (hdr.blob_arena_stored_len as usize), // first byte of footer body
            valid_env.len() - 1,                                   // last byte of footer body
        ];
        for pos in flip_positions {
            let mut mutated = valid_env.clone();
            mutated[pos] ^= 0x01;
            let err = decode_v3_footer(&mutated).unwrap_err();
            assert!(
                matches!(err, StorageError::Corrupt { .. }),
                "bit flip at {pos} must return Corrupt, got {err:?}"
            );
        }

        // 3. Future `format_version = 99` and future `min_reader_revision = 99` return `NewerFormat`.
        let future_ver = wrap_synthetic_v3_envelope(99, 1, 1, 0, &[], 0, &[], 0);
        assert!(matches!(
            decode_v3_footer(&future_ver),
            Err(StorageError::NewerFormat { found: 99, .. })
        ));
        let future_rev = wrap_synthetic_v3_envelope(3, 99, 99, 0, &[], 0, &[], 0);
        assert!(matches!(
            decode_v3_footer(&future_rev),
            Err(StorageError::NewerFormat { found: 99, .. })
        ));

        // 4. `u32::MAX` string-table count -> rejected BEFORE `Vec::with_capacity` (0 OOM)!
        let mut bad_strings = Vec::new();
        bad_strings.extend_from_slice(&u32::MAX.to_le_bytes()); // num_strings = u32::MAX
        bad_strings.extend_from_slice(&0u32.to_le_bytes()); // total_string_bytes = 0
        let env_bad_str = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            0,
            &[],
            0,
            &bad_strings,
            bad_strings.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_bad_str),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_directory(&env_bad_str),
            Err(StorageError::Corrupt { .. })
        ));

        // 5. `u32::MAX` blob-arena uncompressed size -> rejected BEFORE decompression!
        let env_huge_arena = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            SEG3_FLAG_BLOB_ARENA_ZSTD,
            &[1, 2, 3],
            u32::MAX,
            &[],
            0,
        );
        assert!(matches!(
            decode_v3_footer(&env_huge_arena),
            Err(StorageError::Corrupt { .. })
        ));

        // 6. `u32::MAX` footer-body uncompressed size -> rejected BEFORE decompression!
        let env_huge_body = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            SEG3_FLAG_FOOTER_BODY_ZSTD,
            &[],
            0,
            &[1, 2, 3],
            u32::MAX,
        );
        assert!(matches!(
            decode_v3_footer(&env_huge_body),
            Err(StorageError::Corrupt { .. })
        ));

        // 7. Out-of-bounds BlobRef `(offset, len)` inside a valid body!
        let mut dir = SegV3Directory::from_footer(&orig).unwrap();
        dir.id_filter_blob = BlobRef {
            offset: (dir.blob_arena.len() as u32).saturating_add(10),
            len: 32,
        };
        let bad_blob_env = dir.encode_envelope(1).unwrap();
        assert!(matches!(
            decode_v3_footer(&bad_blob_env),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_directory(&bad_blob_env),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_for_reader(&bad_blob_env),
            Err(StorageError::Corrupt { .. })
        ));

        // 8. Overflowing BlobRef `(u32::MAX, 100)` -> checked_add catches cleanly!
        let mut dir_ovf = SegV3Directory::from_footer(&orig).unwrap();
        dir_ovf.id_filter_blob = BlobRef {
            offset: u32::MAX,
            len: 100,
        };
        let bad_ovf_env = dir_ovf.encode_envelope(1).unwrap();
        assert!(matches!(
            decode_v3_footer(&bad_ovf_env),
            Err(StorageError::Corrupt { .. })
        ));

        // 9. `u32::MAX` stripes / columns count in raw body -> rejected BEFORE allocation!
        let mut bad_stripes_body = Vec::new();
        // Minimal valid string table with 1 empty string "" (id 0).
        bad_stripes_body.extend_from_slice(&1u32.to_le_bytes()); // num_strings = 1
        bad_stripes_body.extend_from_slice(&0u32.to_le_bytes()); // total_bytes = 0
        bad_stripes_body.push(0); // string 0 len = 0
        // Top-level fields
        bad_stripes_body.extend_from_slice(&110u16.to_le_bytes()); // V1_10
        bad_stripes_body.extend_from_slice(&1007u32.to_le_bytes()); // class_uid
        bad_stripes_body.push(2); // trigram_index_version
        bad_stripes_body.push(0); // top_flags
        bad_stripes_body.extend_from_slice(&0u64.to_le_bytes()); // seg_raw_filter_offset
        bad_stripes_body.extend_from_slice(&0u32.to_le_bytes()); // seg_raw_filter_len
        // SegmentMeta
        bad_stripes_body.extend_from_slice(&[0, 0, 0]); // seg_id, path, tenant_id = str 0
        bad_stripes_body.extend_from_slice(&1007u32.to_le_bytes());
        bad_stripes_body.extend_from_slice(&110u16.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0i64.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0i64.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0u64.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0u32.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0u64.to_le_bytes());
        bad_stripes_body.extend_from_slice(&0u64.to_le_bytes());
        // 5 empty meta vecs + source_type_ranges + 3 col lists + raw_ocsf + stripe_checksums + parser_revs = 12 zero counts
        bad_stripes_body.extend_from_slice(&[0u8; 12]);
        // Now write stripes count = u32::MAX as varint!
        write_varint_u32(u32::MAX, &mut bad_stripes_body);
        let env_bad_stripes = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            0,
            &[],
            0,
            &bad_stripes_body,
            bad_stripes_body.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_bad_stripes),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_directory(&env_bad_stripes),
            Err(StorageError::Corrupt { .. })
        ));

        // 10. `u32::MAX` column count inside stripe 0 -> rejected BEFORE allocation!
        let mut bad_cols_body = bad_stripes_body.clone();
        bad_cols_body.truncate(bad_cols_body.len() - 5); // remove u32::MAX varint
        write_varint_u32(1, &mut bad_cols_body); // 1 stripe
        bad_cols_body.push(0); // s_flags
        bad_cols_body.extend_from_slice(&[0, 0, 1]); // stripe_idx=0, row_start=0, row_count=1
        bad_cols_body.extend_from_slice(&0i64.to_le_bytes()); // min_ts
        bad_cols_body.extend_from_slice(&0i64.to_le_bytes()); // max_ts
        bad_cols_body.extend_from_slice(&12u64.to_le_bytes()); // data_offset
        bad_cols_body.push(0); // data_len
        bad_cols_body.extend_from_slice(&12u64.to_le_bytes()); // compact_offset
        bad_cols_body.push(0); // compact_len
        bad_cols_body.extend_from_slice(&12u64.to_le_bytes()); // filter_offset
        bad_cols_body.push(0); // filter_len
        bad_cols_body.extend_from_slice(&[0, 0, 0]); // source_type_ids=0, id_ranges=0, mini_blocks=0
        write_varint_u32(u32::MAX, &mut bad_cols_body); // columns = u32::MAX!
        let env_bad_cols = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            0,
            &[],
            0,
            &bad_cols_body,
            bad_cols_body.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_bad_cols),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_directory(&env_bad_cols),
            Err(StorageError::Corrupt { .. })
        ));

        // 11. Invalid UTF-8 in string table -> Corrupt.
        let mut bad_utf8_body = Vec::new();
        bad_utf8_body.extend_from_slice(&1u32.to_le_bytes()); // num_strings = 1
        bad_utf8_body.extend_from_slice(&2u32.to_le_bytes()); // total_bytes = 2
        bad_utf8_body.push(2); // len = 2
        bad_utf8_body.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8
        let env_bad_utf8 = wrap_synthetic_v3_envelope(
            3,
            1,
            1,
            0,
            &[],
            0,
            &bad_utf8_body,
            bad_utf8_body.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_bad_utf8),
            Err(StorageError::Corrupt { .. })
        ));

        // 12. Non-zero offset with len=0 BlobRef, OOB BlobRef, and out-of-bounds FlatSpan -> Corrupt.
        assert!(resolve_blob(&[1, 2, 3, 4], BlobRef { offset: 2, len: 0 }).is_err());
        assert!(resolve_blob(&[1, 2, 3, 4], BlobRef { offset: 3, len: 2 }).is_err());
        assert!(resolve_blob(&[1, 2, 3, 4], BlobRef { offset: u32::MAX, len: 1 }).is_err());
        assert!(resolve_blob(&[1, 2, 3, 4], BlobRef::EMPTY).unwrap().is_empty());
        let mut dir_bad_span = SegV3Directory::from_footer(&orig).unwrap();
        dir_bad_span.stripes[0].columns = FlatSpan {
            start: u32::MAX,
            len: 4,
        };
        assert!(matches!(
            dir_bad_span.to_segment_footer(),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            dir_bad_span.encode_envelope(1),
            Err(StorageError::Corrupt { .. })
        ));

        // 13. Trailing unexpected bytes in known-rev body -> Corrupt; in future rev (`SEG3_READER_REVISION + 1`)
        // with `min_reader_rev=1` -> accepted!
        let valid_dir = SegV3Directory::from_footer(&orig).unwrap();
        let mut body_with_extra = valid_dir.encode_body().unwrap();
        body_with_extra.extend_from_slice(b"future_optional_tlv");
        let env_known_trailing = wrap_synthetic_v3_envelope(
            3,
            1,
            SEG3_READER_REVISION,
            0,
            &valid_dir.blob_arena,
            valid_dir.blob_arena.len() as u32,
            &body_with_extra,
            body_with_extra.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_known_trailing),
            Err(StorageError::Corrupt { .. })
        ));
        let future_rev = SEG3_READER_REVISION + 1;
        let env_future_additive = wrap_synthetic_v3_envelope(
            3,
            1,
            future_rev,
            0,
            &valid_dir.blob_arena,
            valid_dir.blob_arena.len() as u32,
            &body_with_extra,
            body_with_extra.len() as u32,
        );
        let decoded_future = decode_v3_footer(&env_future_additive).unwrap();
        assert_eq!(decoded_future.writer_revision, future_rev);
        assert_eq!(decoded_future.stripes.len(), orig.stripes.len());

        // 14. Seeded deterministic fuzz over 200 random mutations of the valid v3 envelope -> 0 panics!
        let mut rng: u64 = 0x5EED_C0DE_1337_BEEF;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for iter in 0..200 {
            let mut fuzzed = valid_env.clone();
            let mode = next_u64() % 3;
            if mode == 0 {
                let idx = (next_u64() as usize) % fuzzed.len();
                let mask = ((next_u64() % 255) as u8).max(1);
                fuzzed[idx] ^= mask;
            } else if mode == 1 {
                let new_len = (next_u64() as usize) % fuzzed.len();
                fuzzed.truncate(new_len);
            } else {
                // Corrupt a random byte inside the raw uncompressed body and re-sign envelope
                // so we fuzz the inner binary parser directly too!
                let mut raw_body = valid_dir.encode_body().unwrap();
                let idx = (next_u64() as usize) % raw_body.len();
                raw_body[idx] ^= ((next_u64() % 255) as u8).max(1);
                fuzzed = wrap_synthetic_v3_envelope(
                    3,
                    1,
                    1,
                    0,
                    &valid_dir.blob_arena,
                    valid_dir.blob_arena.len() as u32,
                    &raw_body,
                    raw_body.len() as u32,
                );
            }
            let _ = decode_v3_footer(&fuzzed);
            let _ = decode_v3_directory(&fuzzed);
            let _ = decode_v3_for_reader(&fuzzed);
            if mode != 2 {
                assert!(
                    decode_v3_footer(&fuzzed).is_err(),
                    "fuzz iter {iter} (mode {mode}) must be rejected"
                );
            }
        }
    }

    #[test]
    fn t3_1_seg_v3_flat_directory_ram_vs_hydrated_footer() {
        // 16 stripes x 25 columns -> prove interned flat `SegV3Directory` metadata (excluding shared
        // blob arena bytes) uses dramatically less heap than hydrated `BTreeMap<String, ColumnChunkMeta>`.
        let mut footer = build_rich_synthetic_footer(16);
        // Add 24 more typical OCSF columns across all 16 stripes to simulate a production schema.
        let extra_cols = [
            "actor.user.name",
            "actor.user.uid",
            "actor.process.name",
            "actor.process.pid",
            "device.hostname",
            "device.ip",
            "device.os.name",
            "src_endpoint.ip",
            "src_endpoint.port",
            "src_endpoint.hostname",
            "dst_endpoint.ip",
            "dst_endpoint.port",
            "dst_endpoint.hostname",
            "process.name",
            "process.pid",
            "process.file.path",
            "process.parent_process.name",
            "process.parent_process.pid",
            "category_uid",
            "activity_id",
            "type_uid",
            "severity_id",
            "disposition_id",
            "metadata.log_source",
        ];
        for s in &mut footer.stripes {
            for (ci, col) in extra_cols.iter().enumerate() {
                s.columns.insert(
                    (*col).to_string(),
                    ColumnChunkMeta {
                        codec: ColumnCodec::DictZstdStrings,
                        dtype: ColumnDtype::String,
                        offset: 50_000 + (ci as u64) * 512,
                        len: 256,
                        uncompressed_len: 1024,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: false,
                        mini_chunks: Vec::new(),
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: false,
                        xxh3_64: Some(ci as u64 + 1),
                        min_u64: None,
                        max_u64: None,
                        small_int_mask: None,
                        null_count: None,
                        ref_columns: Vec::new(),
                    },
                );
            }
        }
        let env = encode_v3_footer(&footer, 6).unwrap();
        let dir = decode_v3_directory(&env).unwrap();

        // Count string-table + directory overhead of hydrated `SegmentFooter` vs flat `SegV3Directory`.
        let mut hydrated_meta_bytes = std::mem::size_of::<SegmentFooter>();
        for s in &footer.stripes {
            hydrated_meta_bytes += std::mem::size_of::<StripeDirectory>();
            for (k, cm) in &s.columns {
                hydrated_meta_bytes += std::mem::size_of::<String>()
                    + k.capacity()
                    + std::mem::size_of::<ColumnChunkMeta>()
                    + 48 // BTreeMap node overhead
                    + cm.mini_chunks.capacity() * std::mem::size_of::<MiniChunkMeta>()
                    + cm.fsst_sym_table.capacity()
                    + cm.col_zstd_dict.capacity();
            }
            for (k, a) in &s.arrays {
                hydrated_meta_bytes += std::mem::size_of::<String>()
                    + k.capacity()
                    + a.array_path.capacity()
                    + a.level_offset_chunks.capacity() * std::mem::size_of::<ColumnChunkMeta>();
                for (ck, cm) in &a.columns {
                    hydrated_meta_bytes += std::mem::size_of::<String>()
                        + ck.capacity()
                        + std::mem::size_of::<ColumnChunkMeta>()
                        + 48
                        + cm.mini_chunks.capacity() * std::mem::size_of::<MiniChunkMeta>();
                }
            }
        }
        let dir_meta_bytes = dir.estimated_heap_bytes().saturating_sub(dir.blob_arena.len());
        assert!(
            dir_meta_bytes * 2 < hydrated_meta_bytes,
            "compact flat SegV3Directory ({dir_meta_bytes} B excl. blob arena) must be < 50% of hydrated BTreeMap directory ({hydrated_meta_bytes} B)"
        );
    }

    #[test]
    fn t3_1_p0_1_blob_ref_string_id_aliasing_and_eager_zstd_fail_closed() {
        // 1a. Crafted `BlobRef` aliasing amplification via `fsst_sym_table` + `col_zstd_dict`:
        //     One 16 MiB zero blob in `blob_arena` (compresses to ~25 B) aliased across 64 columns
        //     × 2 blobs = 2 GiB hydrated -> MUST fail closed with `Corrupt` (0 OOM)!
        {
            let mut dir = SegV3Directory::from_footer(&build_rich_synthetic_footer(1)).unwrap();
            let blob_len = 16 * 1024 * 1024u32;
            dir.blob_arena = vec![0u8; blob_len as usize];
            dir.id_filter_blob = BlobRef::EMPTY;
            dir.stripes[0].id_filter_blob = BlobRef::EMPTY;
            for mb in &mut dir.mini_blocks {
                mb.id_filter_blob = BlobRef::EMPTY;
            }
            dir.stripe_columns.clear();
            let base_chunk = V3ColumnChunk {
                codec: ColumnCodec::FsstZstd,
                dtype: ColumnDtype::String,
                offset: 12,
                len: 16,
                uncompressed_len: 32,
                flags: 0,
                mini_chunks: FlatSpan::default(),
                fsst_sym_table: BlobRef {
                    offset: 0,
                    len: blob_len,
                },
                col_zstd_dict: BlobRef {
                    offset: 0,
                    len: blob_len,
                },
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: FlatSpan::default(),
            };
            for i in 0..64u32 {
                let name_id = dir.strings.len() as u32;
                dir.strings.push(format!("alias.col_{i}"));
                dir.stripe_columns.push(V3NamedColumn {
                    name_id,
                    chunk: base_chunk,
                });
            }
            dir.stripes[0].columns = FlatSpan { start: 0, len: 64 };
            let env = dir.encode_envelope(3).unwrap();
            assert!(
                env.len() < 4_096,
                "aliased 2 GiB bomb envelope should stay tiny on wire ({} B)",
                env.len()
            );

            assert!(matches!(
                decode_v3_footer(&env),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_for_reader(&env),
                Err(StorageError::Corrupt { .. })
            ));
            let compact_dir = decode_v3_directory(&env).unwrap();
            assert!(matches!(
                compact_dir.to_segment_footer(),
                Err(StorageError::Corrupt { .. })
            ));
        }

        // 1b. Crafted `BlobRef` aliasing via `mini_blocks` `FuseFilter` blobs (`decode_v3_for_reader`):
        //     One 1 MiB valid `FuseFilter::Small` blob aliased across 256 mini-blocks = 256 MiB > 128 MiB!
        {
            let mut dir = SegV3Directory::from_footer(&build_rich_synthetic_footer(1)).unwrap();
            let n_keys = 131_072u32; // 1 MiB of u64 keys
            let mut fuse_blob = Vec::with_capacity(5 + (n_keys as usize) * 8);
            fuse_blob.push(1u8); // TAG_SMALL
            fuse_blob.extend_from_slice(&n_keys.to_le_bytes());
            fuse_blob.resize(5 + (n_keys as usize) * 8, 0u8);
            assert!(
                FuseFilter::from_bytes(&fuse_blob).is_ok(),
                "synthetic TAG_SMALL filter must be valid"
            );
            let blob_len = fuse_blob.len() as u32;
            dir.blob_arena = fuse_blob;
            dir.id_filter_blob = BlobRef::EMPTY;
            dir.stripes[0].id_filter_blob = BlobRef::EMPTY;
            for nc in &mut dir.stripe_columns {
                nc.chunk.fsst_sym_table = BlobRef::EMPTY;
                nc.chunk.col_zstd_dict = BlobRef::EMPTY;
            }
            for nc in &mut dir.array_leaf_columns {
                nc.chunk.fsst_sym_table = BlobRef::EMPTY;
                nc.chunk.col_zstd_dict = BlobRef::EMPTY;
            }
            for lc in &mut dir.array_level_chunks {
                lc.fsst_sym_table = BlobRef::EMPTY;
                lc.col_zstd_dict = BlobRef::EMPTY;
            }
            dir.mini_blocks.clear();
            for i in 0..256u32 {
                dir.mini_blocks.push(V3MiniBlockEntry {
                    row_start: i,
                    row_count: 1,
                    data_offset: 12,
                    data_len: 8,
                    id_ranges: FlatSpan::default(),
                    id_filter_blob: BlobRef {
                        offset: 0,
                        len: blob_len,
                    },
                });
            }
            dir.stripes[0].mini_blocks = FlatSpan { start: 0, len: 256 };
            let env = dir.encode_envelope(3).unwrap();

            assert!(matches!(
                decode_v3_for_reader(&env),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_footer(&env),
                Err(StorageError::Corrupt { .. })
            ));
            let compact_dir = decode_v3_directory(&env).unwrap();
            assert!(matches!(
                compact_dir.to_segment_footer(),
                Err(StorageError::Corrupt { .. })
            ));
        }

        // 1c. Crafted `StringId` aliasing amplification:
        //     One max-allowed 64 KiB string repeated 2,500× in `all_scalar_columns` (~164 MiB > 128 MiB)!
        {
            let mut dir = SegV3Directory::from_footer(&build_rich_synthetic_footer(1)).unwrap();
            let big_str_id = dir.strings.len() as u32;
            dir.strings.push("a".repeat(MAX_V3_SINGLE_STRING_BYTES));
            dir.all_scalar_column_ids = vec![big_str_id; 2_500];
            let env = dir.encode_envelope(3).unwrap();

            assert!(matches!(
                decode_v3_footer(&env),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_for_reader(&env),
                Err(StorageError::Corrupt { .. })
            ));
            let compact_dir = decode_v3_directory(&env).unwrap();
            assert!(matches!(
                compact_dir.to_segment_footer(),
                Err(StorageError::Corrupt { .. })
            ));
        }

        // 1d. Oversized single string (> MAX_V3_SINGLE_STRING_BYTES) rejected on encode AND decode!
        {
            let mut bad_footer = build_rich_synthetic_footer(1);
            bad_footer.meta.segment_id = "s".repeat(MAX_V3_SINGLE_STRING_BYTES + 1);
            assert!(matches!(
                SegV3Directory::from_footer(&bad_footer),
                Err(StorageError::Corrupt { .. })
            ));

            let oversized_len = MAX_V3_SINGLE_STRING_BYTES + 1;
            let mut raw_body = Vec::with_capacity(16 + oversized_len);
            raw_body.extend_from_slice(&1u32.to_le_bytes());
            raw_body.extend_from_slice(&(oversized_len as u32).to_le_bytes());
            write_varint_u32(oversized_len as u32, &mut raw_body);
            raw_body.resize(raw_body.len() + oversized_len, b'z');
            let env = wrap_synthetic_v3_envelope(
                SEGMENT_FORMAT_VERSION_V3,
                SEG3_MIN_READER_REVISION,
                SEG3_WRITER_REVISION,
                0,
                &[],
                0,
                &raw_body,
                raw_body.len() as u32,
            );
            assert!(matches!(
                decode_v3_footer(&env),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_for_reader(&env),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_directory(&env),
                Err(StorageError::Corrupt { .. })
            ));
        }

        // 1e. 1-byte invalid Zstd payload (`&[0x00]`) with `declared_uncomp_len = 64 MiB` on BOTH
        //     blob arena AND footer body -> fails cleanly with `Corrupt` via streaming decode (0 64 MiB pre-alloc)!
        {
            let env_bad_arena = wrap_synthetic_v3_envelope(
                SEGMENT_FORMAT_VERSION_V3,
                SEG3_MIN_READER_REVISION,
                SEG3_WRITER_REVISION,
                SEG3_FLAG_BLOB_ARENA_ZSTD,
                &[0x00],
                MAX_V3_BLOB_ARENA_BYTES as u32,
                &[],
                0,
            );
            assert!(matches!(
                decode_v3_footer(&env_bad_arena),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_for_reader(&env_bad_arena),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_directory(&env_bad_arena),
                Err(StorageError::Corrupt { .. })
            ));

            let env_bad_body = wrap_synthetic_v3_envelope(
                SEGMENT_FORMAT_VERSION_V3,
                SEG3_MIN_READER_REVISION,
                SEG3_WRITER_REVISION,
                SEG3_FLAG_FOOTER_BODY_ZSTD,
                &[],
                0,
                &[0x00],
                MAX_V3_FOOTER_UNCOMPRESSED_BYTES as u32,
            );
            assert!(matches!(
                decode_v3_footer(&env_bad_body),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_for_reader(&env_bad_body),
                Err(StorageError::Corrupt { .. })
            ));
            assert!(matches!(
                decode_v3_directory(&env_bad_body),
                Err(StorageError::Corrupt { .. })
            ));
        }
    }

    #[test]
    fn t3_1_p2_1_revision_reset_duplicate_keys_and_synthesized_col_flags() {
        // 2a. Cross-format `writer_revision` bleed fix: converting a v2 `SegmentFooter`
        //     (`format_version = 2, writer_revision = SEGMENT_WRITER_REVISION = 3`) into v3 MUST
        //     reset `writer_revision = SEG3_WRITER_REVISION (1)` so strict rev-1 validation holds.
        let mut v2_footer = build_rich_synthetic_footer(1);
        v2_footer.format_version = crate::storage::SEGMENT_FORMAT_VERSION;
        v2_footer.writer_revision = crate::storage::SEGMENT_WRITER_REVISION;
        v2_footer.min_reader_revision = crate::storage::SEGMENT_MIN_READER_REVISION;
        let dir_from_v2 = SegV3Directory::from_footer(&v2_footer).unwrap();
        assert_eq!(dir_from_v2.format_version, SEGMENT_FORMAT_VERSION_V3);
        assert_eq!(dir_from_v2.writer_revision, SEG3_WRITER_REVISION);
        assert_eq!(dir_from_v2.min_reader_revision, SEG3_MIN_READER_REVISION);
        // Trailing bytes on a converted v2->v3 envelope must still fail strict rev-1 decode!
        let mut body_trailing = dir_from_v2.encode_body().unwrap();
        body_trailing.extend_from_slice(b"junk");
        let env_trailing = wrap_synthetic_v3_envelope(
            dir_from_v2.format_version,
            dir_from_v2.min_reader_revision,
            dir_from_v2.writer_revision,
            0,
            &dir_from_v2.blob_arena,
            dir_from_v2.blob_arena.len() as u32,
            &body_trailing,
            body_trailing.len() as u32,
        );
        assert!(matches!(
            decode_v3_footer(&env_trailing),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_v3_directory(&env_trailing),
            Err(StorageError::Corrupt { .. })
        ));

        // 2b. `decode_v3_directory` enforces duplicate-key rejection across all map sections
        //     (including distinct StringIds pointing to identical UTF-8 strings!).
        let base_dir = SegV3Directory::from_footer(&build_rich_synthetic_footer(1)).unwrap();
        let assert_both_reject_dup = |d: &SegV3Directory, label: &str| {
            let env = d.encode_envelope(1).unwrap();
            assert!(
                matches!(decode_v3_directory(&env), Err(StorageError::Corrupt { .. })),
                "decode_v3_directory must reject duplicate {label}"
            );
            assert!(
                matches!(decode_v3_footer(&env), Err(StorageError::Corrupt { .. })),
                "decode_v3_footer must reject duplicate {label}"
            );
            assert!(
                matches!(d.to_segment_footer(), Err(StorageError::Corrupt { .. })),
                "to_segment_footer must reject duplicate {label}"
            );
        };

        // Duplicate `meta.section_bytes` using a DISTINCT StringId with identical string text!
        {
            let mut d = base_dir.clone();
            let orig_id = d.meta.section_bytes[0].0;
            let dup_text = d.strings[orig_id as usize].clone();
            let dup_id = d.strings.len() as u32;
            d.strings.push(dup_text);
            d.meta.section_bytes.push((dup_id, 999));
            assert_both_reject_dup(&d, "meta.section_bytes");
        }
        // Duplicate `meta.source_type_counts`
        {
            let mut d = base_dir.clone();
            let dup = d.meta.source_type_counts[0];
            d.meta.source_type_counts.push(dup);
            assert_both_reject_dup(&d, "meta.source_type_counts");
        }
        // Duplicate `meta.source_type_names`
        {
            let mut d = base_dir.clone();
            let dup = d.meta.source_type_names[0];
            d.meta.source_type_names.push(dup);
            assert_both_reject_dup(&d, "meta.source_type_names");
        }
        // Duplicate `parser_revisions`
        {
            let mut d = base_dir.clone();
            let dup = d.parser_revisions[0];
            d.parser_revisions.push(dup);
            assert_both_reject_dup(&d, "parser_revisions");
        }
        // Duplicate `stripe.columns` (distinct StringId with identical text)
        {
            let mut d = base_dir.clone();
            let mut dup_col = d.stripe_columns[0];
            let dup_text = d.strings[dup_col.name_id as usize].clone();
            let dup_id = d.strings.len() as u32;
            d.strings.push(dup_text);
            dup_col.name_id = dup_id;
            d.stripe_columns.push(dup_col);
            d.stripes[0].columns.len += 1;
            assert_both_reject_dup(&d, "stripe.columns");
        }
        // Duplicate `stripe.arrays`
        {
            let mut d = base_dir.clone();
            let dup_arr = d.stripe_arrays[0];
            d.stripe_arrays.push(dup_arr);
            d.stripes[0].arrays.len += 1;
            assert_both_reject_dup(&d, "stripe.arrays");
        }
        // Duplicate `array.columns`
        {
            let mut d = base_dir.clone();
            let dup_leaf = d.array_leaf_columns[0];
            d.array_leaf_columns.push(dup_leaf);
            d.stripe_arrays[0].leaf_columns.len += 1;
            assert_both_reject_dup(&d, "array.columns");
        }

        // 2c. `encode_col_chunk` synthesizes optional-field presence bits from the actual fields
        //     even when a caller mutates `pub V3ColumnChunk` without updating `flags`.
        {
            let mut d = base_dir.clone();
            let target_name = d.strings[d.stripe_columns[0].name_id as usize].clone();
            // Case 1: wipe all optional presence bits in `flags` while populating optional fields.
            let c = &mut d.stripe_columns[0].chunk;
            c.flags = COL_FLAG_POLYMORPHIC;
            c.xxh3_64 = Some(0x1234_5678_9ABC_DEF0);
            c.min_u64 = Some(7);
            c.max_u64 = Some(99);
            c.small_int_mask = Some(0b1010);
            c.null_count = Some(3);
            let env = d.encode_envelope(1).unwrap();
            let dec = decode_v3_footer(&env).unwrap();
            let dec_col = &dec.stripes[0].columns[&target_name];
            assert!(dec_col.is_polymorphic);
            assert!(!dec_col.has_msg_eq_raw);
            assert_eq!(dec_col.xxh3_64, Some(0x1234_5678_9ABC_DEF0));
            assert_eq!(dec_col.min_u64, Some(7));
            assert_eq!(dec_col.max_u64, Some(99));
            assert_eq!(dec_col.small_int_mask, Some(0b1010));
            assert_eq!(dec_col.null_count, Some(3));

            // Case 2: set ALL optional presence bits in `flags` while clearing optional fields!
            let c2 = &mut d.stripe_columns[0].chunk;
            c2.flags = COL_FLAGS_KNOWN_MASK;
            c2.mini_chunks = FlatSpan::default();
            c2.fsst_sym_table = BlobRef::EMPTY;
            c2.col_zstd_dict = BlobRef::EMPTY;
            c2.xxh3_64 = None;
            c2.min_u64 = None;
            c2.max_u64 = None;
            c2.small_int_mask = None;
            c2.null_count = None;
            let env2 = d.encode_envelope(1).unwrap();
            let dec2 = decode_v3_footer(&env2).unwrap();
            let dec_col2 = &dec2.stripes[0].columns[&target_name];
            assert!(dec_col2.has_msg_eq_raw);
            assert!(dec_col2.has_uid_eq_id);
            assert!(dec_col2.has_time_eq_event_time);
            assert!(dec_col2.is_polymorphic);
            assert!(dec_col2.is_super_chunked);
            assert!(dec_col2.mini_chunks.is_empty());
            assert!(dec_col2.fsst_sym_table.is_empty());
            assert!(dec_col2.col_zstd_dict.is_empty());
            assert_eq!(dec_col2.xxh3_64, None);
            assert_eq!(dec_col2.min_u64, None);
            assert_eq!(dec_col2.max_u64, None);
            assert_eq!(dec_col2.small_int_mask, None);
            assert_eq!(dec_col2.null_count, None);
        }
    }
}
