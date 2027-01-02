// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scale-Ready Metadata & Filter Packfile (`magic = b"OCSFPK02"`, version 2):
//! - Packs N daily/weekly/monthly segments (optionally partitioned by `(day/week, class_uid)`)
//!   into 1 contiguous packfile with **THREE strictly separated filter byte regions**:
//!   1. `seg_summary_blob`: segment-level **`BinaryFuse16` (`<0.0015%` FP)** raw-token summaries
//!      (cutting 365d × 100 GB/d false positives from ~17,700 down to <70 stripes/year!).
//!   2. `raw_token_blob`: per-stripe `BinaryFuse8` raw-token filters ONLY.
//!   3. `trigram_blob`: per-stripe `BinaryFuse8` trigram filters ONLY (stored at EOF so token/IOC
//!      hunts read **EXACTLY `0 B`** of trigrams!).
//! - **Zero unbounded full-blob caching**: `PackfileReader` holds only the compact `PackfileHeader`
//!   and fetches targeted byte sub-ranges on demand!
//! - **Fail-closed RBAC**: enforces `rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)`
//!   at packfile, segment, stripe, and `UUIDv8` routing layers.
//! - **Bounded Zstd + Streaming SHA-256**: O(1) RAM checksum verification and anti-zip-bomb header cap.

use crate::storage::dremel::{
    format_ipv4_buf, ColumnDtype, ColumnValues, COL_JSON_META, JTYPE_JSON, JTYPE_STRING,
    UNMAPPED_TAIL_COLUMN,
};
use crate::storage::filter::{
    index_json_raw_keys_only, push_string_raw_keys, FuseFilter, FuseFilterRef, StripeFilters,
};
use crate::storage::reader::{ByteRangeReader, SegmentReader};
use crate::storage::writer::StripeDirectory;
use crate::storage::{
    hex_encode, sha256, verify_xxh3_checksum, zstd_decode_stream_bounded, Result, Sha256Hasher,
    StorageError, MAX_DECOMPRESSED_CHUNK_BYTES, PACKFILE_FORMAT_VERSION, PACKFILE_FORMAT_VERSION_V2,
    PACKFILE_MAGIC, PACKFILE_MIN_READER_VERSION,
};
use crate::types::{decode_uuidv8, OcsfVersion, RbacScope, SegmentMeta};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

/// v2 fixed 20-byte preamble: `[magic: 8B][format_version: u32][header_len: u32][seg_summary_len: u32]`.
const PACKFILE_PREAMBLE_LEN: usize = 20;
/// v3 fixed 44-byte preamble: the v2 fields, then `[min_reader_version: u32][header_xxh3: u64]
/// [checksum_table_len: u32][checksum_table_xxh3: u64]`. The checksum table (bincode
/// [`PackBlobChecksums`]) sits right after the compressed header. Every later version keeps
/// `min_reader_version` at bytes 20..24 so an older reader can explain why it refuses a file.
const PACKFILE_PREAMBLE_LEN_V3: usize = 44;

/// xxh3_64 of every filter blob, indexed like `PackfileHeader.segments[i].stripes[j]`
/// (round 3 #15). A blob is verified before it is decoded, so a corrupt byte is an error, not a
/// panic in the filter probe or a silently wrong prune.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PackBlobChecksums {
    seg_summary: Vec<u64>,
    raw_token: Vec<Vec<u64>>,
    trigram: Vec<Vec<u64>>,
}
/// Fixed 40-byte trailer: `[sha256: 32B][magic: 8B]`.
const PACKFILE_TRAILER_LEN: usize = 32 + 8;
/// Streaming chunk size for `verify_checksum()` (`256 KiB` -> O(1) RAM).
const CHECKSUM_STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Compact per-stripe filter directory inside an `OCSFPK02` Packfile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackStripeEntry {
    pub stripe_idx: u32,
    pub row_start: u32,
    pub row_count: u32,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub source_type_ids: Vec<u16>,
    /// Byte offset relative to `PackfileHeader.raw_token_blob_offset`.
    pub raw_token_filter_offset: u64,
    pub raw_token_filter_len: u32,
    /// Byte offset relative to `PackfileHeader.trigram_blob_offset`.
    pub trigram_filter_offset: u64,
    pub trigram_filter_len: u32,
}

/// Compact per-segment entry inside an `OCSFPK02` Packfile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSegmentEntry {
    pub meta: SegmentMeta,
    /// Byte offset of segment-level `BinaryFuse16` raw-token summary relative to
    /// `PackfileHeader.seg_summary_blob_offset` (`raw_token_summary_len == 0` if absent).
    #[serde(default)]
    pub raw_token_summary_offset: u64,
    #[serde(default)]
    pub raw_token_summary_len: u32,
    pub stripes: Vec<PackStripeEntry>,
}

/// Routing & filter directory header stored at the front of `OCSFPK02`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackfileHeader {
    pub format_version: u32,
    /// Partition key (e.g. `"2026-01"`, `"2026-W03"`, `"2026-01-15"`).
    pub month_key: String,
    pub tenant_id: String,
    /// Optional OCSF `class_uid` partition scope (for `(day/week, class_uid)` packfiles).
    #[serde(default)]
    pub class_uid_filter: Option<u32>,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub segments: Vec<PackSegmentEntry>,
    /// Region 1: segment-level `BinaryFuse16` (`<0.0015%` FP) raw-token summaries.
    pub seg_summary_blob_offset: u64,
    pub seg_summary_blob_len: u64,
    /// Region 2: per-stripe `BinaryFuse8` raw-token filters ONLY.
    pub raw_token_blob_offset: u64,
    pub raw_token_blob_len: u64,
    /// Region 3: per-stripe `BinaryFuse8` trigram filters ONLY (NEVER touched by token-only IOC hunts!).
    pub trigram_blob_offset: u64,
    pub trigram_blob_len: u64,
}

/// Filter pushdown query evaluated against a `PackfileReader` (zero segment I/O!).
#[derive(Debug, Clone, Default)]
pub struct PackfilePruneQuery {
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
    /// Empty or `None` = match all OCSF classes.
    pub class_uids: Option<Vec<u32>>,
    pub rbac: RbacScope,
    /// Required `splitByNonAlpha` tokens (AND-ed against segment `BinaryFuse16` + stripe `raw_token_filter`).
    pub required_tokens: Vec<String>,
    /// Required exact scalar string values (AND-ed against segment `BinaryFuse16` + stripe `raw_token_filter`).
    pub required_values: Vec<String>,
    /// Required `>= 3B` hunt-path substring/regex literals (AND-ed against `trigram_blob` ONLY when non-empty!).
    pub required_trigrams: Vec<String>,
}

/// Surviving stripe candidate returned by `PackfileReader::prune_stripes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateStripe {
    pub segment_idx: usize,
    pub segment_id: String,
    pub segment_path: String,
    pub class_uid: u32,
    pub ocsf_version: OcsfVersion,
    pub stripe_idx: u32,
    pub row_count: u32,
}

/// Builder that packs N `OCSF-Seg v1` segments into 1 contiguous `OCSFPK02` packfile
/// (monthly, weekly, daily, or `(day/week, class_uid)` partitioned).
pub struct PackfileBuilder {
    month_key: String,
    tenant_id: String,
    class_uid_filter: Option<u32>,
    segments: Vec<PackSegmentEntry>,
    seg_summary_blob: Vec<u8>,
    raw_token_blob: Vec<u8>,
    trigram_blob: Vec<u8>,
}

impl PackfileBuilder {
    /// Create a new packfile builder scoped to `(month_key, tenant_id)` (all classes).
    pub fn new(month_key: impl Into<String>, tenant_id: impl Into<String>) -> Self {
        Self::for_partition(month_key, tenant_id, None)
    }

    /// Create a packfile builder scoped to `(partition_key, tenant_id, class_uid_filter)` —
    /// supports daily, weekly, monthly, and `(day/week, class_uid)` packfiles!
    pub fn for_partition(
        partition_key: impl Into<String>,
        tenant_id: impl Into<String>,
        class_uid_filter: Option<u32>,
    ) -> Self {
        Self {
            month_key: partition_key.into(),
            tenant_id: tenant_id.into(),
            class_uid_filter,
            segments: Vec::new(),
            seg_summary_blob: Vec::new(),
            raw_token_blob: Vec::new(),
            trigram_blob: Vec::new(),
        }
    }

    /// Append a segment by reading its header, per-stripe dual `BinaryFuse8` filters, and
    /// building/reading its segment-level **`BinaryFuse16` (`<0.0015%` FP)** summary into
    /// separated `OCSFPK02` regions (keeping `.ocsf` cold segments free of duplicate `BinaryFuse16` bloat!).
    pub fn add_segment_reader(&mut self, seg_reader: &SegmentReader) -> Result<&mut Self> {
        let mut stripe_entries = Vec::with_capacity(seg_reader.stripe_count() as usize);
        let is_single_stripe = seg_reader.footer().stripes.len() == 1;
        let mut single_stripe_raw_filter: Option<Vec<u8>> = None;
        for s_dir in &seg_reader.footer().stripes {
            let raw_buf = seg_reader.read_stripe_filters_raw(s_dir.stripe_idx)?;
            let (raw_slice, tri_slice) = split_serialized_stripe_filters(&raw_buf)?;

            if is_single_stripe {
                single_stripe_raw_filter = Some(raw_slice.to_vec());
            }

            let raw_off = self.raw_token_blob.len() as u64;
            self.raw_token_blob.extend_from_slice(raw_slice);

            let tri_off = self.trigram_blob.len() as u64;
            self.trigram_blob.extend_from_slice(tri_slice);

            stripe_entries.push(PackStripeEntry {
                stripe_idx: s_dir.stripe_idx,
                row_start: s_dir.row_start,
                row_count: s_dir.row_count,
                min_event_time_ms: s_dir.min_event_time_ms,
                max_event_time_ms: s_dir.max_event_time_ms,
                source_type_ids: s_dir.source_type_ids.clone(),
                raw_token_filter_offset: raw_off,
                raw_token_filter_len: raw_slice.len() as u32,
                trigram_filter_offset: tri_off,
                trigram_filter_len: tri_slice.len() as u32,
            });
        }

        // Reuse the embedded segment-level `BinaryFuse16` summary on multi-stripe segments.
        // For single-stripe segments whose duplicate `seg_raw_filter` was elided
        // (`seg_raw_filter_len == 0`, NAN-6525 P0.2), reuse `stripes[0].raw_token_filter`
        // directly (decoded transparently by `FuseFilter::from_bytes` for both `BinaryFuse8` and
        // `BinaryFuse16`) without reading or reconstructing a single row from disk! Only fall back
        // to full-row `build_segment_raw_token_fuse16_from_reader` for legacy multi-stripe
        // segments that pre-date `seg_raw_filter`.
        let seg_summary_bytes =
            if let Some(embedded) = seg_reader.read_segment_raw_token_filter_raw()? {
                embedded
            } else if let Some(single_raw) = single_stripe_raw_filter {
                single_raw
            } else if seg_reader.footer().stripes.is_empty() {
                Vec::new()
            } else {
                build_segment_raw_token_fuse16_from_reader(seg_reader)?.to_bytes()
            };
        let (summary_off, summary_len) = if !seg_summary_bytes.is_empty() {
            let off = self.seg_summary_blob.len() as u64;
            self.seg_summary_blob.extend_from_slice(&seg_summary_bytes);
            (off, seg_summary_bytes.len() as u32)
        } else {
            (0u64, 0u32)
        };

        self.segments.push(PackSegmentEntry {
            meta: seg_reader.meta().clone(),
            raw_token_summary_offset: summary_off,
            raw_token_summary_len: summary_len,
            stripes: stripe_entries,
        });
        Ok(self)
    }

    /// Convenience helper to add a local segment file directly from disk.
    pub fn add_segment_from_path(&mut self, path: impl AsRef<Path>) -> Result<&mut Self> {
        let reader = SegmentReader::open_local(path)?;
        self.add_segment_reader(&reader)
    }

    /// Append a segment directly from already-in-memory `SegmentMeta` + `(StripeDirectory, StripeFilters)`.
    pub fn add_segment_with_filters(
        &mut self,
        meta: SegmentMeta,
        stripes: Vec<(StripeDirectory, StripeFilters)>,
    ) -> &mut Self {
        self.add_segment_with_filters_and_summary(meta, stripes, None)
    }

    /// Append a segment from in-memory metadata, per-stripe filters, and an optional segment-level
    /// `BinaryFuse16` summary filter.
    pub fn add_segment_with_filters_and_summary(
        &mut self,
        meta: SegmentMeta,
        stripes: Vec<(StripeDirectory, StripeFilters)>,
        seg_raw_summary: Option<&FuseFilter>,
    ) -> &mut Self {
        let (summary_off, summary_len) = if let Some(sf) = seg_raw_summary {
            let bytes = sf.to_bytes();
            let off = self.seg_summary_blob.len() as u64;
            self.seg_summary_blob.extend_from_slice(&bytes);
            (off, bytes.len() as u32)
        } else {
            (0u64, 0u32)
        };

        let mut stripe_entries = Vec::with_capacity(stripes.len());
        for (s_dir, filters) in stripes {
            let raw_bytes = filters.raw_token_filter.to_bytes();
            let tri_bytes = filters.trigram_filter.to_bytes();

            let raw_off = self.raw_token_blob.len() as u64;
            self.raw_token_blob.extend_from_slice(&raw_bytes);

            let tri_off = self.trigram_blob.len() as u64;
            self.trigram_blob.extend_from_slice(&tri_bytes);

            stripe_entries.push(PackStripeEntry {
                stripe_idx: s_dir.stripe_idx,
                row_start: s_dir.row_start,
                row_count: s_dir.row_count,
                min_event_time_ms: s_dir.min_event_time_ms,
                max_event_time_ms: s_dir.max_event_time_ms,
                source_type_ids: s_dir.source_type_ids,
                raw_token_filter_offset: raw_off,
                raw_token_filter_len: raw_bytes.len() as u32,
                trigram_filter_offset: tri_off,
                trigram_filter_len: tri_bytes.len() as u32,
            });
        }
        self.segments.push(PackSegmentEntry {
            meta,
            raw_token_summary_offset: summary_off,
            raw_token_summary_len: summary_len,
            stripes: stripe_entries,
        });
        self
    }

    /// Serialize the complete `OCSFPK02` packfile into bytes with strictly separated filter regions:
    /// `[preamble(20B)][header_zstd][seg_summary_blob][raw_token_blob][trigram_blob][trailer(40B)]`.
    pub fn build_bytes(&self) -> Result<Vec<u8>> {
        self.build_bytes_as(PACKFILE_FORMAT_VERSION)
    }

    /// `build_bytes` in an explicit supported format (v2 only to test that old files still read).
    fn build_bytes_as(&self, version: u32) -> Result<Vec<u8>> {
        let v3 = version == PACKFILE_FORMAT_VERSION;
        let mut min_ts = i64::MAX;
        let mut max_ts = i64::MIN;
        for seg in &self.segments {
            min_ts = min_ts.min(seg.meta.min_event_time_ms);
            max_ts = max_ts.max(seg.meta.max_event_time_ms);
        }
        if self.segments.is_empty() {
            min_ts = 0;
            max_ts = 0;
        }

        let summary_len = self.seg_summary_blob.len() as u64;
        let raw_len = self.raw_token_blob.len() as u64;
        let tri_len = self.trigram_blob.len() as u64;

        let mut header = PackfileHeader {
            format_version: version,
            month_key: self.month_key.clone(),
            tenant_id: self.tenant_id.clone(),
            class_uid_filter: self.class_uid_filter,
            min_event_time_ms: min_ts,
            max_event_time_ms: max_ts,
            segments: self.segments.clone(),
            seg_summary_blob_offset: 0,
            seg_summary_blob_len: summary_len,
            raw_token_blob_offset: 0,
            raw_token_blob_len: raw_len,
            trigram_blob_offset: 0,
            trigram_blob_len: tri_len,
        };

        let blob = |buf: &[u8], off: u64, len: u64| -> Result<u64> {
            let (a, b) = (off as usize, (off + len) as usize);
            buf.get(a..b).map(xxhash_rust::xxh3::xxh3_64).ok_or_else(|| StorageError::Corrupt {
                kind: "OCSFPK02 build",
                detail: format!("blob range {a}..{b} outside a {}-byte region", buf.len()),
            })
        };
        let mut sums = PackBlobChecksums::default();
        for seg in &header.segments {
            sums.seg_summary.push(blob(
                &self.seg_summary_blob,
                seg.raw_token_summary_offset,
                seg.raw_token_summary_len as u64,
            )?);
            let (mut raw, mut tri) = (Vec::new(), Vec::new());
            for st in &seg.stripes {
                raw.push(blob(&self.raw_token_blob, st.raw_token_filter_offset, st.raw_token_filter_len as u64)?);
                tri.push(blob(&self.trigram_blob, st.trigram_filter_offset, st.trigram_filter_len as u64)?);
            }
            sums.raw_token.push(raw);
            sums.trigram.push(tri);
        }
        let sums_bytes = if v3 { bincode::serialize(&sums)? } else { Vec::new() };
        let fixed = if v3 {
            (PACKFILE_PREAMBLE_LEN_V3 + sums_bytes.len()) as u64
        } else {
            PACKFILE_PREAMBLE_LEN as u64
        };

        let sync_offsets = |h: &mut PackfileHeader, base_off: u64| {
            h.seg_summary_blob_offset = base_off;
            h.raw_token_blob_offset = base_off + h.seg_summary_blob_len;
            h.trigram_blob_offset = h.raw_token_blob_offset + h.raw_token_blob_len;
        };

        // Stabilize Zstd-compressed header offset (at most 3 passes, pad if oscillating).
        let est = zstd::bulk::compress(&bincode::serialize(&header)?, 6)?;
        sync_offsets(&mut header, fixed + est.len() as u64);
        let mut header_comp = zstd::bulk::compress(&bincode::serialize(&header)?, 6)?;
        if fixed + header_comp.len() as u64 != header.seg_summary_blob_offset
        {
            sync_offsets(
                &mut header,
                fixed + header_comp.len() as u64,
            );
            let h2 = zstd::bulk::compress(&bincode::serialize(&header)?, 6)?;
            if fixed + h2.len() as u64 != header.seg_summary_blob_offset {
                let padded_base =
                    fixed + h2.len().max(header_comp.len()) as u64 + 32;
                sync_offsets(&mut header, padded_base);
                header_comp = zstd::bulk::compress(&bincode::serialize(&header)?, 6)?;
            } else {
                header_comp = h2;
            }
        }

        let target_summary_off = header.seg_summary_blob_offset as usize;
        let total_cap = target_summary_off
            + self.seg_summary_blob.len()
            + self.raw_token_blob.len()
            + self.trigram_blob.len()
            + PACKFILE_TRAILER_LEN;
        let mut out = Vec::with_capacity(total_cap);
        out.extend_from_slice(&PACKFILE_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(header_comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.seg_summary_blob.len() as u32).to_le_bytes());
        if v3 {
            out.extend_from_slice(&PACKFILE_MIN_READER_VERSION.to_le_bytes());
            out.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&header_comp).to_le_bytes());
            out.extend_from_slice(&(sums_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&sums_bytes).to_le_bytes());
            debug_assert_eq!(out.len(), PACKFILE_PREAMBLE_LEN_V3);
        }
        out.extend_from_slice(&header_comp);
        out.extend_from_slice(&sums_bytes);
        if out.len() < target_summary_off {
            out.resize(target_summary_off, 0);
        }
        debug_assert_eq!(out.len(), target_summary_off);
        out.extend_from_slice(&self.seg_summary_blob);
        debug_assert_eq!(out.len() as u64, header.raw_token_blob_offset);
        out.extend_from_slice(&self.raw_token_blob);
        debug_assert_eq!(out.len() as u64, header.trigram_blob_offset);
        out.extend_from_slice(&self.trigram_blob);

        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&PACKFILE_MAGIC);
        Ok(out)
    }

    /// Write the `OCSFPK02` packfile to disk and return total bytes written.
    pub fn write_to_file(&self, path: impl AsRef<Path>) -> Result<u64> {
        let bytes = self.build_bytes()?;
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut f = File::create(path_ref)?;
        f.write_all(&bytes)?;
        f.flush()?;
        Ok(bytes.len() as u64)
    }
}

/// Stateless reader for one `OCSFPK02` Scale-Ready Metadata & Filter Packfile.
/// Holds ONLY the compact `PackfileHeader` in RAM (ZERO unbounded full-blob caching!).
pub struct PackfileReader {
    reader: Arc<dyn ByteRangeReader>,
    file_len: u64,
    header: PackfileHeader,
    /// Per-blob checksums (v3+; `None` for v2 files, which carry none).
    checksums: Option<PackBlobChecksums>,
}

impl PackfileReader {
    /// Open an `OCSFPK02` packfile reading ONLY its preamble (20 B v2, 44 B v3) + exact Zstd header
    /// (ZERO filter bytes read during open, ZERO `trigram_blob` overlap even on tiny files,
    /// ZERO unbounded full-blob cache!).
    pub fn open(reader: Arc<dyn ByteRangeReader>) -> Result<Self> {
        let file_len = reader.len()?;
        if file_len < (PACKFILE_PREAMBLE_LEN + PACKFILE_TRAILER_LEN) as u64 {
            return Err(StorageError::Corrupt {
                kind: "OCSFPK02",
                detail: format!("packfile too small: {file_len}"),
            });
        }

        let pre_len = PACKFILE_PREAMBLE_LEN_V3
            .min((file_len as usize).saturating_sub(PACKFILE_TRAILER_LEN))
            .max(PACKFILE_PREAMBLE_LEN);
        let preamble = reader.read_range(0, pre_len)?;
        let magic: [u8; 8] = preamble[0..8].try_into().unwrap();
        if magic != PACKFILE_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "OCSFPK02 header",
                expected: PACKFILE_MAGIC,
                actual: magic,
            });
        }
        let u32_at = |o: usize| u32::from_le_bytes(preamble[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(preamble[o..o + 8].try_into().unwrap());
        let ver = u32_at(8);
        if ver > PACKFILE_FORMAT_VERSION {
            // R2 E3-2: a newer writer. Every version from v3 keeps min_reader_version at 20..24.
            let min_reader = if preamble.len() >= 24 { u32_at(20) } else { ver };
            return Err(StorageError::NewerFormat {
                kind: "packfile",
                found: ver,
                min_reader,
                supported: PACKFILE_FORMAT_VERSION,
            });
        }
        if ver != PACKFILE_FORMAT_VERSION && ver != PACKFILE_FORMAT_VERSION_V2 {
            return Err(StorageError::UnsupportedVersion(ver));
        }
        let is_v3 = ver == PACKFILE_FORMAT_VERSION;
        if is_v3 && preamble.len() < PACKFILE_PREAMBLE_LEN_V3 {
            return Err(StorageError::Corrupt {
                kind: "OCSFPK02",
                detail: format!("v3 packfile too small for its preamble: {file_len}"),
            });
        }
        let header_off = if is_v3 { PACKFILE_PREAMBLE_LEN_V3 } else { PACKFILE_PREAMBLE_LEN };
        let header_len = u32_at(12) as usize;
        let sums_len = if is_v3 { u32_at(32) as usize } else { 0 };
        if (header_off as u64)
            .saturating_add(header_len as u64)
            .saturating_add(sums_len as u64)
            .saturating_add(PACKFILE_TRAILER_LEN as u64)
            > file_len
        {
            return Err(StorageError::Corrupt {
                kind: "OCSFPK02",
                detail: format!("header_len {header_len} exceeds packfile length {file_len}"),
            });
        }

        let header_comp = reader.read_range(header_off as u64, header_len + sums_len)?;
        let (header_comp, sums_raw) = header_comp.split_at(header_len);
        if is_v3 {
            verify_xxh3_checksum("OCSFPK02 header", Some(u64_at(24)), header_comp)?;
            verify_xxh3_checksum("OCSFPK02 checksum table", Some(u64_at(36)), sums_raw)?;
        }
        let header_raw = zstd_decode_stream_bounded(header_comp, MAX_DECOMPRESSED_CHUNK_BYTES)?;
        let mut header: PackfileHeader = bincode::deserialize(&header_raw)?;
        if header.format_version != ver {
            return Err(StorageError::UnsupportedVersion(header.format_version));
        }
        // Compact pre-fix legacy segments whose `enrichment_provenance` accumulated tens of
        // thousands of rolling revisions so packfile headers never retain multi-MiB metadata.
        for seg in &mut header.segments {
            if seg.meta.enrichment_provenance.len() > 1 {
                seg.meta.enrichment_provenance = crate::storage::compact_enrichment_provenance(
                    std::mem::take(&mut seg.meta.enrichment_provenance),
                );
            }
        }
        let checksums = if is_v3 {
            let sums: PackBlobChecksums = bincode::deserialize(sums_raw)?;
            let shape_ok = sums.seg_summary.len() == header.segments.len()
                && sums.raw_token.len() == header.segments.len()
                && sums.trigram.len() == header.segments.len()
                && header.segments.iter().enumerate().all(|(i, seg)| {
                    sums.raw_token[i].len() == seg.stripes.len() && sums.trigram[i].len() == seg.stripes.len()
                });
            if !shape_ok {
                return Err(StorageError::Corrupt {
                    kind: "OCSFPK02 checksum table",
                    detail: "does not match the segment and stripe directory".to_string(),
                });
            }
            Some(sums)
        } else {
            None
        };

        Ok(Self {
            reader,
            file_len,
            header,
            checksums,
        })
    }

    /// Open ONLY the routing metadata header (alias of `open` in `OCSFPK02`, which never caches
    /// filter blobs eagerly!).
    pub fn open_metadata_only(reader: Arc<dyn ByteRangeReader>) -> Result<Self> {
        Self::open(reader)
    }

    #[inline]
    pub fn header(&self) -> &PackfileHeader {
        &self.header
    }

    #[inline]
    pub fn segments(&self) -> &[PackSegmentEntry] {
        &self.header.segments
    }

    /// Route a bare `UUIDv8` in **0 ns & 0 I/O** to exact candidate segments matching
    /// `(event_time_ms, class_uid)` (100% immune to 48-hour ingest delay!).
    pub fn route_uuidv8(&self, id: &[u8; 16]) -> Vec<&SegmentMeta> {
        let Some(routing) = decode_uuidv8(id) else {
            return Vec::new();
        };
        if routing.event_time_ms < self.header.min_event_time_ms
            || routing.event_time_ms > self.header.max_event_time_ms
        {
            return Vec::new();
        }
        if let Some(pf_class) = self.header.class_uid_filter {
            if routing.class_slot != 4095 && pf_class != routing.class_uid {
                return Vec::new();
            }
        }
        self.header
            .segments
            .iter()
            .filter(|seg| {
                routing.event_time_ms >= seg.meta.min_event_time_ms
                    && routing.event_time_ms <= seg.meta.max_event_time_ms
                    && (routing.class_slot == 4095 || seg.meta.class_uid == routing.class_uid)
            })
            .map(|seg| &seg.meta)
            .collect()
    }

    /// Fail-closed RBAC-scoped `UUIDv8` routing (0 ns & 0 I/O): enforces tenant isolation AND
    /// fail-closed `rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)`.
    pub fn route_uuidv8_scoped(&self, id: &[u8; 16], rbac: &RbacScope) -> Vec<&SegmentMeta> {
        if !rbac.allows_tenant(&self.header.tenant_id) {
            return Vec::new();
        }
        self.route_uuidv8(id)
            .into_iter()
            .filter(|meta| rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids))
            .collect()
    }

    /// Prune all segments & stripes against time bounds, `class_uid`, fail-closed `RbacScope`,
    /// segment-level **`BinaryFuse16` (`<0.0015%` FP)** summaries, per-stripe `raw_token` filters,
    /// and (ONLY if `required_trigrams` is non-empty!) `trigram` filters.
    ///
    /// Guarantees **EXACTLY `0 B` of `trigram_blob` read** on token-only / IOC hunts and
    /// **ZERO unbounded filter blob caching**!
    pub fn prune_stripes(&self, query: &PackfilePruneQuery) -> Result<Vec<CandidateStripe>> {
        // 1. Packfile-level fail-closed tenant, time, and class partition prune (0 I/O!).
        if !query.rbac.allows_tenant(&self.header.tenant_id) {
            return Ok(Vec::new());
        }
        if let Some(q_min) = query.min_event_time_ms {
            if self.header.max_event_time_ms < q_min {
                return Ok(Vec::new());
            }
        }
        if let Some(q_max) = query.max_event_time_ms {
            if self.header.min_event_time_ms > q_max {
                return Ok(Vec::new());
            }
        }
        if let (Some(pf_class), Some(q_classes)) = (self.header.class_uid_filter, &query.class_uids)
        {
            if !q_classes.is_empty() && !q_classes.contains(&pf_class) {
                return Ok(Vec::new());
            }
        }

        let needs_tokens = !query.required_tokens.is_empty() || !query.required_values.is_empty();
        let needs_trigrams = !query.required_trigrams.is_empty();

        // 2. Collect metadata + fail-closed RBAC passing `(seg_idx, stripe_pos)` candidates.
        let mut meta_passing: Vec<(usize, usize)> = Vec::new();
        for (seg_idx, seg) in self.header.segments.iter().enumerate() {
            if !segment_passes_metadata(&seg.meta, query) {
                continue;
            }
            for (s_pos, stripe) in seg.stripes.iter().enumerate() {
                if !stripe_passes_metadata(&seg.meta.tenant_id, stripe, query) {
                    continue;
                }
                meta_passing.push((seg_idx, s_pos));
            }
        }

        if meta_passing.is_empty() {
            return Ok(Vec::new());
        }
        if !needs_tokens && !needs_trigrams {
            return Ok(meta_passing
                .into_iter()
                .map(|(seg_idx, s_pos)| make_candidate(&self.header.segments[seg_idx], seg_idx, s_pos))
                .collect());
        }

        // 3. Token/Value pruning:
        //    Stage 3A: Segment-level `BinaryFuse16` (<0.0015% FP) targeted range read into `seg_summary_blob`
        //    Stage 3B: Per-stripe `BinaryFuse8` targeted range read into `raw_token_blob` ONLY for
        //              surviving multi-stripe segments (or segments without a summary)!
        //    (Reads EXACTLY `0 B` of `trigram_blob`!)
        let mut survivors: Vec<(usize, usize)> = meta_passing;

        if needs_tokens {
            let mut seg_ids_with_summary: Vec<usize> = Vec::new();
            let mut seen_segs: HashSet<usize> = HashSet::new();
            for &(seg_idx, _) in &survivors {
                if seen_segs.insert(seg_idx) && self.header.segments[seg_idx].raw_token_summary_len > 0 {
                    seg_ids_with_summary.push(seg_idx);
                }
            }

            let mut seg_passed_summary: HashSet<usize> = HashSet::new();
            let mut seg_checked_summary: HashSet<usize> = HashSet::new();

            if !seg_ids_with_summary.is_empty() {
                let mut min_off = u64::MAX;
                let mut max_end = 0u64;
                for &seg_idx in &seg_ids_with_summary {
                    let seg = &self.header.segments[seg_idx];
                    min_off = min_off.min(seg.raw_token_summary_offset);
                    let seg_end = seg
                        .raw_token_summary_offset
                        .checked_add(seg.raw_token_summary_len as u64)
                        .ok_or_else(|| StorageError::Corrupt {
                            kind: "OCSFPK02",
                            detail: "segment summary range overflow".into(),
                        })?;
                    max_end = max_end.max(seg_end);
                }
                let win_len = usize::try_from(max_end.saturating_sub(min_off)).map_err(|_| {
                    StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "segment summary window size overflow".into(),
                    }
                })?;
                let base_off = self
                    .header
                    .seg_summary_blob_offset
                    .checked_add(min_off)
                    .ok_or_else(|| StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "segment summary base offset overflow".into(),
                    })?;
                let sum_buf = self.reader.read_range(base_off, win_len)?;

                for &seg_idx in &seg_ids_with_summary {
                    seg_checked_summary.insert(seg_idx);
                    let seg = &self.header.segments[seg_idx];
                    let start = (seg.raw_token_summary_offset - min_off) as usize;
                    let end = start
                        .checked_add(seg.raw_token_summary_len as usize)
                        .ok_or_else(|| StorageError::Corrupt {
                            kind: "OCSFPK02",
                            detail: "segment summary slice overflow".into(),
                        })?;
                    let bytes = self.blob_slice(
                        "OCSFPK02 segment summary",
                        &sum_buf,
                        start,
                        end,
                        self.checksums.as_ref().map(|c| c.seg_summary[seg_idx]),
                    )?;
                    let bf16 = FuseFilter::from_bytes(bytes)?;
                    if fuse_filter_matches_tokens(&bf16, query) {
                        seg_passed_summary.insert(seg_idx);
                    }
                }
            }

            // Keep only stripes whose segment passed `BinaryFuse16` (or had no summary).
            survivors.retain(|&(seg_idx, _)| {
                !seg_checked_summary.contains(&seg_idx) || seg_passed_summary.contains(&seg_idx)
            });

            if survivors.is_empty() {
                return Ok(Vec::new());
            }

            // Stage 3B: Per-stripe `raw_token_blob` read ONLY for stripes where:
            // - the segment had NO `BinaryFuse16` summary, OR
            // - the segment has `> 1` stripe (so we narrow down to the exact stripe(s) inside it).
            // For 1-stripe segments that ALREADY passed 16-bit `BinaryFuse16`, skip redundant 8-bit GET!
            let need_stripe_raw: Vec<(usize, usize)> = survivors
                .iter()
                .copied()
                .filter(|&(seg_idx, _)| {
                    !seg_checked_summary.contains(&seg_idx)
                        || self.header.segments[seg_idx].stripes.len() > 1
                })
                .collect();

            if !need_stripe_raw.is_empty() {
                let mut min_off = u64::MAX;
                let mut max_end = 0u64;
                for &(seg_idx, s_pos) in &need_stripe_raw {
                    let st = &self.header.segments[seg_idx].stripes[s_pos];
                    min_off = min_off.min(st.raw_token_filter_offset);
                    let st_end = st
                        .raw_token_filter_offset
                        .checked_add(st.raw_token_filter_len as u64)
                        .ok_or_else(|| StorageError::Corrupt {
                            kind: "OCSFPK02",
                            detail: "raw-token filter range overflow".into(),
                        })?;
                    max_end = max_end.max(st_end);
                }
                let win_len = usize::try_from(max_end.saturating_sub(min_off)).map_err(|_| {
                    StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "raw-token filter window size overflow".into(),
                    }
                })?;
                let base_off = self
                    .header
                    .raw_token_blob_offset
                    .checked_add(min_off)
                    .ok_or_else(|| StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "raw-token filter base offset overflow".into(),
                    })?;
                let raw_buf = self.reader.read_range(base_off, win_len)?;

                let mut stripe_raw_ok: HashSet<(usize, usize)> = HashSet::new();
                for &(seg_idx, s_pos) in &need_stripe_raw {
                    let st = &self.header.segments[seg_idx].stripes[s_pos];
                    let start = (st.raw_token_filter_offset - min_off) as usize;
                    let end = start
                        .checked_add(st.raw_token_filter_len as usize)
                        .ok_or_else(|| StorageError::Corrupt {
                            kind: "OCSFPK02",
                            detail: "raw-token filter slice overflow".into(),
                        })?;
                    let bytes = self.blob_slice(
                        "OCSFPK02 raw-token filter",
                        &raw_buf,
                        start,
                        end,
                        self.checksums.as_ref().map(|c| c.raw_token[seg_idx][s_pos]),
                    )?;
                    let raw_ref = FuseFilterRef::from_bytes(bytes)?;
                    if fuse_ref_matches_tokens(&raw_ref, query) {
                        stripe_raw_ok.insert((seg_idx, s_pos));
                    }
                }
                let need_set: HashSet<(usize, usize)> = need_stripe_raw.into_iter().collect();
                survivors.retain(|pair| !need_set.contains(pair) || stripe_raw_ok.contains(pair));
            }
        }

        if survivors.is_empty() {
            return Ok(Vec::new());
        }

        // 4. Trigram pruning: targeted range read into `trigram_blob` ONLY when `required_trigrams` is non-empty!
        if needs_trigrams {
            let mut min_off = u64::MAX;
            let mut max_end = 0u64;
            for &(seg_idx, s_pos) in &survivors {
                let st = &self.header.segments[seg_idx].stripes[s_pos];
                min_off = min_off.min(st.trigram_filter_offset);
                let st_end = st
                    .trigram_filter_offset
                    .checked_add(st.trigram_filter_len as u64)
                    .ok_or_else(|| StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "trigram filter range overflow".into(),
                    })?;
                max_end = max_end.max(st_end);
            }
            let win_len = usize::try_from(max_end.saturating_sub(min_off)).map_err(|_| {
                StorageError::Corrupt {
                    kind: "OCSFPK02",
                    detail: "trigram filter window size overflow".into(),
                }
            })?;
            let base_off = self
                .header
                .trigram_blob_offset
                .checked_add(min_off)
                .ok_or_else(|| StorageError::Corrupt {
                    kind: "OCSFPK02",
                    detail: "trigram filter base offset overflow".into(),
                })?;
            let tri_buf = self.reader.read_range(base_off, win_len)?;

            let mut filtered = Vec::with_capacity(survivors.len());
            for (seg_idx, s_pos) in survivors {
                let st = &self.header.segments[seg_idx].stripes[s_pos];
                let start = (st.trigram_filter_offset - min_off) as usize;
                let end = start
                    .checked_add(st.trigram_filter_len as usize)
                    .ok_or_else(|| StorageError::Corrupt {
                        kind: "OCSFPK02",
                        detail: "trigram filter slice overflow".into(),
                    })?;
                let bytes = self.blob_slice(
                    "OCSFPK02 trigram filter",
                    &tri_buf,
                    start,
                    end,
                    self.checksums.as_ref().map(|c| c.trigram[seg_idx][s_pos]),
                )?;
                let tri_ref = FuseFilterRef::from_bytes(bytes)?;
                let mut matched = true;
                for lit in &query.required_trigrams {
                    if !tri_ref.may_contain_trigrams(lit) {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    filtered.push((seg_idx, s_pos));
                }
            }
            survivors = filtered;
        }

        Ok(survivors
            .into_iter()
            .map(|(seg_idx, s_pos)| make_candidate(&self.header.segments[seg_idx], seg_idx, s_pos))
            .collect())
    }

    /// Bounds-checked blob slice, verified against its xxh3 (v3) before any decoding.
    fn blob_slice<'a>(
        &self,
        kind: &'static str,
        buf: &'a [u8],
        start: usize,
        end: usize,
        expected: Option<u64>,
    ) -> Result<&'a [u8]> {
        let bytes = buf.get(start..end).ok_or_else(|| StorageError::Corrupt {
            kind,
            detail: format!("range {start}..{end} outside a {}-byte read", buf.len()),
        })?;
        verify_xxh3_checksum(kind, expected, bytes)?;
        Ok(bytes)
    }

    /// Verify full packfile SHA-256 checksum using streaming `256 KiB` chunks (O(1) bounded RAM!).
    pub fn verify_checksum(&self) -> Result<()> {
        if self.file_len < (PACKFILE_PREAMBLE_LEN + PACKFILE_TRAILER_LEN) as u64 {
            return Err(StorageError::Corrupt {
                kind: "OCSFPK02",
                detail: "packfile too small for trailer".into(),
            });
        }
        let content_len = self.file_len - PACKFILE_TRAILER_LEN as u64;
        let mut hasher = Sha256Hasher::new();
        let mut pos = 0u64;
        while pos < content_len {
            let take = ((content_len - pos) as usize).min(CHECKSUM_STREAM_CHUNK_BYTES);
            let chunk = self.reader.read_range(pos, take)?;
            hasher.update(&chunk);
            pos += take as u64;
        }
        let trailer = self.reader.read_range(content_len, PACKFILE_TRAILER_LEN)?;
        let magic: [u8; 8] = trailer[32..40].try_into().unwrap();
        if magic != PACKFILE_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "OCSFPK02 trailer",
                expected: PACKFILE_MAGIC,
                actual: magic,
            });
        }
        let expected: [u8; 32] = trailer[0..32].try_into().unwrap();
        let actual = hasher.finalize();
        if actual != expected {
            return Err(StorageError::ChecksumMismatch {
                expected: hex_encode(&expected),
                actual: hex_encode(&actual),
            });
        }
        Ok(())
    }
}

fn fuse_filter_matches_tokens(filter: &FuseFilter, query: &PackfilePruneQuery) -> bool {
    for tok in &query.required_tokens {
        if !filter.may_contain_token(tok) {
            return false;
        }
    }
    for val in &query.required_values {
        if !filter.may_contain_value(val) {
            return false;
        }
    }
    true
}

fn fuse_ref_matches_tokens(filter: &FuseFilterRef<'_>, query: &PackfilePruneQuery) -> bool {
    for tok in &query.required_tokens {
        if !filter.may_contain_token(tok) {
            return false;
        }
    }
    for val in &query.required_values {
        if !filter.may_contain_value(val) {
            return false;
        }
    }
    true
}

fn segment_passes_metadata(meta: &SegmentMeta, query: &PackfilePruneQuery) -> bool {
    if let Some(q_min) = query.min_event_time_ms {
        if meta.max_event_time_ms < q_min {
            return false;
        }
    }
    if let Some(q_max) = query.max_event_time_ms {
        if meta.min_event_time_ms > q_max {
            return false;
        }
    }
    if let Some(classes) = &query.class_uids {
        if !classes.is_empty() && !classes.contains(&meta.class_uid) {
            return false;
        }
    }
    // Fail-closed RBAC: enforces tenant isolation, allow-list, deny-list, and denies empty
    // `source_type_ids` whenever any source restriction is active!
    if !query
        .rbac
        .allows_segment(&meta.tenant_id, &meta.source_type_ids)
    {
        return false;
    }
    true
}

fn stripe_passes_metadata(
    tenant_id: &str,
    stripe: &PackStripeEntry,
    query: &PackfilePruneQuery,
) -> bool {
    if let Some(q_min) = query.min_event_time_ms {
        if stripe.max_event_time_ms < q_min {
            return false;
        }
    }
    if let Some(q_max) = query.max_event_time_ms {
        if stripe.min_event_time_ms > q_max {
            return false;
        }
    }
    if !query
        .rbac
        .allows_segment(tenant_id, &stripe.source_type_ids)
    {
        return false;
    }
    true
}

fn make_candidate(seg: &PackSegmentEntry, seg_idx: usize, s_pos: usize) -> CandidateStripe {
    let st = &seg.stripes[s_pos];
    CandidateStripe {
        segment_idx: seg_idx,
        segment_id: seg.meta.segment_id.clone(),
        segment_path: seg.meta.path.clone(),
        class_uid: seg.meta.class_uid,
        ocsf_version: seg.meta.ocsf_version,
        stripe_idx: st.stripe_idx,
        row_count: st.row_count,
    }
}

fn split_serialized_stripe_filters(buf: &[u8]) -> Result<(&[u8], &[u8])> {
    if buf.len() < 8 {
        return Err(StorageError::Corrupt {
            kind: "StripeFilters",
            detail: "truncated serialized stripe filters".into(),
        });
    }
    let raw_len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    let tri_off = 4 + raw_len;
    if tri_off + 4 > buf.len() {
        return Err(StorageError::Corrupt {
            kind: "StripeFilters",
            detail: "truncated raw filter".into(),
        });
    }
    let tri_len = u32::from_le_bytes(buf[tri_off..tri_off + 4].try_into().unwrap()) as usize;
    if tri_off + 4 + tri_len > buf.len() {
        return Err(StorageError::Corrupt {
            kind: "StripeFilters",
            detail: "truncated trigram filter".into(),
        });
    }
    Ok((
        &buf[4..4 + raw_len],
        &buf[tri_off + 4..tri_off + 4 + tri_len],
    ))
}

/// Build an exact segment-level `BinaryFuse16` (`<0.0015%` FP, 0% FN) directly from a `SegmentReader`'s
/// string scalar columns + array string leaves when packing an `OCSFPK02` index file.
/// Eliminates ~12–14 B/ev of duplicate `BinaryFuse16` storage from `.ocsf` cold segments!
fn build_segment_raw_token_fuse16_from_reader(seg_reader: &SegmentReader) -> Result<FuseFilter> {
    let mut raw_keys: Vec<u64> = Vec::with_capacity(seg_reader.meta().row_count as usize * 8);

    for s_dir in &seg_reader.footer().stripes {
        let str_cols: Vec<&str> = s_dir
            .columns
            .iter()
            .filter(|(_, m)| m.dtype == ColumnDtype::String)
            .map(|(k, _)| k.as_str())
            .collect();

        if !str_cols.is_empty() {
            let batch = seg_reader.read_stripe_columns(s_dir.stripe_idx, &str_cols)?;
            for (path, col) in &batch.columns {
                if matches!(
                    &col.values,
                    ColumnValues::String(_)
                        | ColumnValues::DictStrings { .. }
                        | ColumnValues::Ipv4(_)
                ) {
                    if path == UNMAPPED_TAIL_COLUMN || path == COL_JSON_META {
                        for i in 0..col.len() {
                            if col.presence.get(i) {
                                if let Some(s) = col.as_str(i) {
                                    if !s.is_empty() {
                                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(s)
                                        {
                                            index_json_raw_keys_only(&v, &mut raw_keys);
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(ref jt) = col.json_types {
                        for i in 0..col.len() {
                            if col.presence.get(i) {
                                if let Some(s) = col.as_str(i) {
                                    if !s.is_empty() {
                                        match jt.get(i).copied() {
                                            Some(JTYPE_STRING) => {
                                                push_string_raw_keys(s, &mut raw_keys)
                                            }
                                            Some(JTYPE_JSON) => {
                                                if let Ok(v) =
                                                    serde_json::from_str::<serde_json::Value>(s)
                                                {
                                                    index_json_raw_keys_only(&v, &mut raw_keys);
                                                } else {
                                                    push_string_raw_keys(s, &mut raw_keys);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    } else if let ColumnValues::DictStrings { dict, .. } = &col.values {
                        for s in dict {
                            if !s.is_empty() {
                                push_string_raw_keys(s, &mut raw_keys);
                            }
                        }
                    } else if let ColumnValues::Ipv4(vals) = &col.values {
                        let mut ip_buf = [0u8; 15];
                        for (i, &ip) in vals.iter().enumerate() {
                            if col.presence.get(i) {
                                push_string_raw_keys(format_ipv4_buf(ip, &mut ip_buf), &mut raw_keys);
                            }
                        }
                    } else if let ColumnValues::String(vals) = &col.values {
                        for (i, s) in vals.iter().enumerate() {
                            if col.presence.get(i) && !s.is_empty() {
                                push_string_raw_keys(s, &mut raw_keys);
                            }
                        }
                    }
                }
            }
        }

        for (arr_path, arr_dir) in &s_dir.arrays {
            let str_leaves: Vec<&str> = arr_dir
                .columns
                .iter()
                .filter(|(_, m)| m.dtype == ColumnDtype::String)
                .map(|(k, _)| k.as_str())
                .collect();
            if str_leaves.is_empty() {
                continue;
            }
            let arr = seg_reader.read_array_struct_columns(s_dir.stripe_idx, arr_path, &str_leaves)?;
            for (leaf_name, col) in &arr.columns {
                if matches!(
                    &col.values,
                    ColumnValues::String(_)
                        | ColumnValues::DictStrings { .. }
                        | ColumnValues::Ipv4(_)
                ) {
                    if leaf_name == COL_JSON_META {
                        for i in 0..col.len() {
                            if !col.presence.get(i) {
                                continue;
                            }
                            let Some(s) = col.as_str(i) else { continue };
                            if s.is_empty() || s == "__null__" {
                                continue;
                            }
                            let json_slice = s.strip_prefix("__json__").unwrap_or(s);
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(json_slice) {
                                index_json_raw_keys_only(&v, &mut raw_keys);
                            }
                        }
                    } else if let Some(ref jt) = col.json_types {
                        for i in 0..col.len() {
                            if col.presence.get(i) {
                                if let Some(s) = col.as_str(i) {
                                    if !s.is_empty() {
                                        match jt.get(i).copied() {
                                            Some(JTYPE_STRING) => {
                                                push_string_raw_keys(s, &mut raw_keys)
                                            }
                                            Some(JTYPE_JSON) => {
                                                if let Ok(v) =
                                                    serde_json::from_str::<serde_json::Value>(s)
                                                {
                                                    index_json_raw_keys_only(&v, &mut raw_keys);
                                                } else {
                                                    push_string_raw_keys(s, &mut raw_keys);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    } else if let ColumnValues::DictStrings { dict, .. } = &col.values {
                        for s in dict {
                            if !s.is_empty() {
                                push_string_raw_keys(s, &mut raw_keys);
                            }
                        }
                    } else if let ColumnValues::Ipv4(vals) = &col.values {
                        let mut ip_buf = [0u8; 15];
                        for (i, &ip) in vals.iter().enumerate() {
                            if col.presence.get(i) {
                                push_string_raw_keys(format_ipv4_buf(ip, &mut ip_buf), &mut raw_keys);
                            }
                        }
                    } else if let ColumnValues::String(vals) = &col.values {
                        for (i, s) in vals.iter().enumerate() {
                            if col.presence.get(i) && !s.is_empty() {
                                push_string_raw_keys(s, &mut raw_keys);
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(FuseFilter::build_16(raw_keys))
}

#[cfg(test)]
mod r3_versioning_tests {
    use super::*;
    use crate::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
    use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

    fn builder() -> PackfileBuilder {
        let recs: Vec<OcsfRecord> = (0..64u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(1_790_000_000_000 + i as i64, 1007, 1, i + 1),
                event_time_ms: 1_790_000_000_000 + i as i64,
                ingest_time_ms: 1_790_000_000_000 + i as i64,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "t".into(),
                payload: serde_json::json!({ "class_uid": 1007, "process": { "cmd_line": format!("token{i} user_{i}") } }),
                wire_bytes: 64,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let (seg, _) = SegmentWriter::write_to_vec(recs, WriterConfig { stripe_rows: 16, ..Default::default() }).unwrap();
        let rd = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg))).unwrap();
        let mut pb = PackfileBuilder::new("2026-11", "default");
        pb.add_segment_reader(&rd).unwrap();
        pb
    }

    fn prune(bytes: Vec<u8>) -> Result<usize> {
        let pf = PackfileReader::open(Arc::new(MemoryByteReader::new(bytes)))?;
        let q = PackfilePruneQuery { required_tokens: vec!["token3".into()], ..Default::default() };
        pf.prune_stripes(&q).map(|c| c.len())
    }

    #[test]
    fn r3_11_packfile_v3_reads_v2_and_refuses_newer_formats_clearly() {
        let pb = builder();
        let v3 = pb.build_bytes().unwrap();
        let v2 = pb.build_bytes_as(PACKFILE_FORMAT_VERSION_V2).unwrap();
        assert_eq!(u32::from_le_bytes(v3[8..12].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(v2[8..12].try_into().unwrap()), 2);
        let n = prune(v3.clone()).unwrap();
        assert!(n > 0);
        assert_eq!(prune(v2.clone()).unwrap(), n, "a v2 packfile reads the same");
        PackfileReader::open(Arc::new(MemoryByteReader::new(v2))).unwrap().verify_checksum().unwrap();

        let mut v9 = v3;
        v9[8..12].copy_from_slice(&9u32.to_le_bytes());
        v9[20..24].copy_from_slice(&5u32.to_le_bytes());
        let err = PackfileReader::open(Arc::new(MemoryByteReader::new(v9))).err().expect("newer format refused");
        assert!(
            matches!(err, StorageError::NewerFormat { found: 9, min_reader: 5, supported: 3, .. }),
            "{err}"
        );
        assert!(err.to_string().contains("Upgrade this binary"), "{err}");
    }

    #[test]
    fn nan6525_p02_packfile_single_stripe_reuses_stripe0_filter_with_zero_row_reads() {
        use crate::storage::IoTelemetry;

        let recs: Vec<OcsfRecord> = (0..64u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(1_791_000_000_000 + i as i64 * 1_000, 1007, 1, i + 1),
                event_time_ms: 1_791_000_000_000 + i as i64 * 1_000,
                ingest_time_ms: 1_791_000_000_000 + i as i64 * 1_000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "src_endpoint": { "ip": if i == 17 { "45.155.205.233" } else { "10.0.0.1" } },
                    "process": { "cmd_line": format!("single_stripe_tok_{i:04} user_{i}") }
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let (seg_bytes, meta) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "pf-single-stripe".into(),
                stripe_rows: 8_192,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.stripe_count, 1);

        let tel = IoTelemetry::new();
        let seg_reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            seg_bytes.clone(),
            Arc::clone(&tel),
        )))
        .unwrap();
        assert_eq!(seg_reader.footer().seg_raw_filter_len, 0);
        let expected_filter_len = seg_reader.footer().stripes[0].filter_len as u64;
        assert!(expected_filter_len > 0);

        // Reset telemetry before `add_segment_reader`: MUST read ONLY `stripes[0]`'s filter blob
        // (ZERO column/row reads — never falling back to `build_segment_raw_token_fuse16_from_reader`!).
        tel.reset();
        let mut pb = PackfileBuilder::new("2026-11", "default");
        pb.add_segment_reader(&seg_reader).unwrap();
        assert_eq!(
            tel.get_count(),
            1,
            "add_segment_reader on single-stripe segment must do exactly 1 filter read (0 column reads)"
        );
        assert_eq!(
            tel.bytes_read(),
            expected_filter_len,
            "add_segment_reader must read ONLY stripes[0].filter_len bytes"
        );

        let pf_bytes = pb.build_bytes().unwrap();
        let pf_tel = IoTelemetry::new();
        let pf = PackfileReader::open(Arc::new(MemoryByteReader::with_telemetry(
            pf_bytes,
            Arc::clone(&pf_tel),
        )))
        .unwrap();
        pf.verify_checksum().unwrap();
        assert!(pf.header().seg_summary_blob_len > 0);
        assert!(pf.segments()[0].raw_token_summary_len > 0);

        // Token hunt hits Stage 3A summary cleanly (present matches, absent prunes, 0 Stage 3B GETs).
        pf_tel.reset();
        let hit_q = PackfilePruneQuery {
            required_tokens: vec!["single".into(), "0017".into()],
            required_values: vec!["45.155.205.233".into()],
            ..Default::default()
        };
        let hits = pf.prune_stripes(&hit_q).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(pf_tel.get_count(), 1, "1-stripe packfile hit must read ONLY Stage 3A summary");

        pf_tel.reset();
        let miss_q = PackfilePruneQuery {
            required_values: vec!["198.51.100.254".into()],
            ..Default::default()
        };
        assert!(pf.prune_stripes(&miss_q).unwrap().is_empty());
        assert_eq!(pf_tel.get_count(), 1, "1-stripe packfile miss must prune in 1 Stage 3A GET");

        // Corrupt stripe 0 filter propagates StorageError::Corrupt during `add_segment_reader`.
        let mut bad_seg = seg_bytes;
        let off = seg_reader.footer().stripes[0].filter_offset as usize;
        bad_seg[off + 1] ^= 0xFF;
        let bad_rd =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bad_seg))).unwrap();
        let mut bad_pb = PackfileBuilder::new("2026-11", "default");
        assert!(matches!(
            bad_pb.add_segment_reader(&bad_rd),
            Err(StorageError::Corrupt { .. })
        ));
    }
}
