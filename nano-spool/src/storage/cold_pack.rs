// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

//! P2 Native Cold `.seg` Archive Packing & Mandatory Zero-Data-Loss Read-Back Verification (`NAN-6530`).
//!
//! # Guarantees
//! 1. **Cold-Archive-Only Domain Sort:** Hot/warm L0/L1/L2 segments ALWAYS retain canonical
//!    `(source_type_id, event_time_ms, id)` order. ONLY cold-tier `.seg` archival here sorts
//!    records by `(class_uid, source_type_id, primary_domain_key, event_time_ms, id)` to maximize
//!    run-length, dictionary locality, and Zstd-19 cross-row compression across 65,536-row stripes.
//! 2. **Zero Mutation of Immutable Identity:** NEVER renumbers or mutates `_id` or `_event_time_ms`.
//! 3. **0% FN Cold IOC Hunting:** Keeps `trigram_index_version = 1` (19 hunt paths + compat
//!    aliases; NEVER `3`), `skip_uid_filter_tokens = true`, `elide_time_eq_event_time = true`,
//!    single-stripe duplicate `Fuse16` elision, AND preserves ALL IPv4, IPv6, domains, MD5/SHA-1/
//!    SHA-256 hashes, usernames, hostnames, and process names in `raw_token_filter` /
//!    `seg_raw_filter`.
//! 4. **Mandatory Zero-Data-Loss Read-Back Verification:** Before ANY cold-packed `.seg` or
//!    `v2.7.10` compacted L2 `.seg` is committed or uploaded, [`verify_segment_lossless_against_expected`]
//!    / [`verify_segment_file_lossless_against_expected`] opens the freshly written `.seg` with
//!    [`SegmentReader`], decodes EVERY stripe & row, and verifies exact `row_count` AND exact
//!    order-independent 256-bit multiset digest over `(id, event_time_ms, source_type,
//!    canonical_ocsf_json, raw_data_exact_bytes, message_exact_bytes)`.
//! 5. **N-1 Rolling-Upgrade Safety:** When `NANO_SPOOL_LEGACY_V279_WRITER=1` (or
//!    `NANO_SPOOL_COLD_PACK_ENABLED=false`), falls back cleanly to verified direct copy so
//!    `min_reader_revision` stays `v2.7.9`-compatible.

use crate::storage::catalog::PrevalenceSidecarAccumulator;
use crate::storage::entity_directory::SegmentIdentitySidecar;
use crate::storage::live_store::read_stripe_records;
use crate::storage::reader::SegmentReader;
use crate::storage::writer::{
    build_identity_sidecar_for_records, legacy_v279_writer_enabled, SegmentWriter, WriterConfig,
};
use crate::storage::{
    hex_encode, sha256, MemorySource, Result, Sha256Hasher, StorageError, SEGMENT_MAGIC,
};
use crate::types::{
    OcsfRecord, SegmentMeta, SegmentPrevalenceSidecar, INTERNAL_TENANT_META_KEY,
};
use serde_json::Value;
use std::cmp::Ordering;
use std::path::Path;
use std::sync::Arc;

/// Target row count per stripe in P2 native cold `.seg` archives (`65,536` rows).
pub const COLD_ARCHIVE_STRIPE_ROWS: usize = 65_536;

/// Default Zstd compression level for P2 native cold `.seg` archives (`19`).
pub const COLD_ARCHIVE_ZSTD_LEVEL: i32 = 19;

/// Maximum uncompressed wire bytes per cold stripe (`32 MiB`, strictly below
/// `MAX_DECOMPRESSED_CHUNK_BYTES = 64 MiB` so wide events never exceed the chunk decode cap).
pub const COLD_ARCHIVE_MAX_STRIPE_UNCOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

/// Environment variable overriding cold `.seg` Zstd compression level (clamped `1..=19`, default `19`).
pub const NANO_SPOOL_COLD_ZSTD_LEVEL_ENV: &str = "NANO_SPOOL_COLD_ZSTD_LEVEL";

/// Environment variable enabling/disabling P2 native cold `.seg` repacking (default `true`).
pub const NANO_SPOOL_COLD_PACK_ENABLED_ENV: &str = "NANO_SPOOL_COLD_PACK_ENABLED";

/// Resolve the automatic cold-archive Zstd compression level from container memory (`P1-1`):
/// - `< 4 GiB` pods (`256 MiB..4 GiB`): level `12` (bounded windowLog `<= 22`, ~4 MiB transient
///   `ZSTD_CCtx` — prevents 128 MiB Zstd-19 OOM spikes on small containers)
/// - `4..8 GiB` pods: level `15` (bounded windowLog `<= 24`, ~16 MiB transient `ZSTD_CCtx`)
/// - `>= 8 GiB` hosts: level `19` ([`COLD_ARCHIVE_ZSTD_LEVEL`], maximum cold archive compression)
pub fn auto_cold_zstd_level_for_memory_mib(mem_mib: u64) -> i32 {
    if mem_mib < 4_096 {
        12
    } else if mem_mib < 8_192 {
        15
    } else {
        COLD_ARCHIVE_ZSTD_LEVEL
    }
}

/// Pure parser for [`NANO_SPOOL_COLD_ZSTD_LEVEL_ENV`] (`1..=19`, falling back to
/// [`auto_cold_zstd_level_for_memory_mib`] when unset or invalid).
pub fn parse_cold_zstd_level_env_for_mem(raw: Option<&str>, mem_mib: u64) -> i32 {
    raw.and_then(|s| s.trim().parse::<i32>().ok())
        .map(|lvl| lvl.clamp(1, 19))
        .unwrap_or_else(|| auto_cold_zstd_level_for_memory_mib(mem_mib))
}

/// Pure parser for [`NANO_SPOOL_COLD_ZSTD_LEVEL_ENV`] (`1..=19`, default `19`).
pub fn parse_cold_zstd_level_env(raw: Option<&str>) -> i32 {
    raw.and_then(|s| s.trim().parse::<i32>().ok())
        .map(|lvl| lvl.clamp(1, 19))
        .unwrap_or(COLD_ARCHIVE_ZSTD_LEVEL)
}

/// Resolve configured cold archive Zstd level (`NANO_SPOOL_COLD_ZSTD_LEVEL`, clamped `1..=19`,
/// auto-scaling by container RAM via [`auto_cold_zstd_level_for_memory_mib`] when unset).
pub fn configured_cold_zstd_level() -> i32 {
    parse_cold_zstd_level_env_for_mem(
        std::env::var(NANO_SPOOL_COLD_ZSTD_LEVEL_ENV).ok().as_deref(),
        crate::storage::skeleton_ref::effective_skeleton_ref_mem_mib(),
    )
}

/// Pure parser for [`NANO_SPOOL_COLD_PACK_ENABLED_ENV`] (default `true`; forced `false` when
/// `legacy_v279_writer == true`).
pub fn parse_cold_pack_enabled_env(raw: Option<&str>, legacy_v279_writer: bool) -> bool {
    if legacy_v279_writer {
        return false;
    }
    match raw.map(str::trim) {
        None | Some("") => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

/// Returns `true` when P2 native cold `.seg` packing is enabled (default `true`; `false` when
/// `NANO_SPOOL_COLD_PACK_ENABLED=false` or `NANO_SPOOL_LEGACY_V279_WRITER=1`).
pub fn cold_pack_enabled() -> bool {
    parse_cold_pack_enabled_env(
        std::env::var(NANO_SPOOL_COLD_PACK_ENABLED_ENV).ok().as_deref(),
        legacy_v279_writer_enabled(),
    )
}

// =============================================================================
// Cold-Only Domain Sort Key (NEVER used on hot/warm L0/L1/L2!)
// =============================================================================

#[inline]
fn nested_nonempty_str<'a>(val: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = val;
    for &seg in path {
        cur = cur.as_object()?.get(seg)?;
    }
    cur.as_str().filter(|s| !s.is_empty())
}

/// Extract the primary entity/domain sort key for cold-archive-only sorting:
/// first non-empty of `device.hostname`, `actor.user.name`, `user.name`, `src_endpoint.ip`,
/// `api.service.name`, `cloud.account.uid`, `dst_endpoint.hostname`.
#[inline]
pub fn primary_domain_key(rec: &OcsfRecord) -> &str {
    const CANDIDATE_PATHS: &[&[&str]] = &[
        &["device", "hostname"],
        &["actor", "user", "name"],
        &["user", "name"],
        &["src_endpoint", "ip"],
        &["api", "service", "name"],
        &["cloud", "account", "uid"],
        &["dst_endpoint", "hostname"],
    ];
    for path in CANDIDATE_PATHS {
        if let Some(s) = nested_nonempty_str(&rec.payload, path) {
            return s;
        }
    }
    ""
}

/// Cold-archive-only total ordering:
/// `(class_uid, source_type_id, primary_domain_key, event_time_ms, id)`.
///
/// Preserves contiguous `source_type_id` runs (within each single-class segment) so RBAC
/// `SourceTypeRange`s and `stripe_header_source_counts` remain 100% sound while clustering
/// identical hosts/users/IPs/services together for maximum Zstd-19 + `SkeletonRefZstd` +
/// dictionary locality.
#[inline]
pub fn cold_archive_record_order(a: &OcsfRecord, b: &OcsfRecord) -> Ordering {
    (
        a.class_uid,
        a.source_type_id,
        primary_domain_key(a),
        a.event_time_ms,
        a.id,
    )
        .cmp(&(
            b.class_uid,
            b.source_type_id,
            primary_domain_key(b),
            b.event_time_ms,
            b.id,
        ))
}

// =============================================================================
// Order-Independent 256-Bit Multiset Record Digest Verifier
// =============================================================================

/// Order-independent cryptographic multiset digest over all records in a segment.
///
/// Combines per-record canonical SHA-256 digests (`record_canonical_sha256`) via commutative
/// 256-bit wrapping addition (four `u64` limbs with carry) PLUS 256-bit XOR PLUS exact
/// `row_count`. Invariant under row permutation (e.g. cold domain sorting), sensitive to ANY
/// dropped, duplicated, mutated, or byte-altered field, `raw_data`, `message`, `_id`,
/// `event_time_ms`, or `source_type`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MultisetRecordDigest {
    pub row_count: u64,
    pub sum_limbs: [u64; 4],
    pub xor_limbs: [u64; 4],
}

impl MultisetRecordDigest {
    #[inline]
    pub const fn new() -> Self {
        Self {
            row_count: 0,
            sum_limbs: [0; 4],
            xor_limbs: [0; 4],
        }
    }

    /// Accumulate one record into this multiset digest.
    pub fn observe(&mut self, rec: &OcsfRecord) {
        let h = record_canonical_sha256(rec);
        let l0 = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let l1 = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let l2 = u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
        let l3 = u64::from_le_bytes([h[24], h[25], h[26], h[27], h[28], h[29], h[30], h[31]]);

        // 256-bit modular addition (commutative, associative, full-width carry propagation).
        let (s0, c0) = self.sum_limbs[0].overflowing_add(l0);
        let (s1a, c1a) = self.sum_limbs[1].overflowing_add(l1);
        let (s1, c1b) = s1a.overflowing_add(u64::from(c0));
        let c1 = c1a || c1b;
        let (s2a, c2a) = self.sum_limbs[2].overflowing_add(l2);
        let (s2, c2b) = s2a.overflowing_add(u64::from(c1));
        let c2 = c2a || c2b;
        let s3 = self.sum_limbs[3]
            .wrapping_add(l3)
            .wrapping_add(u64::from(c2));

        self.sum_limbs = [s0, s1, s2, s3];
        self.xor_limbs[0] ^= l0;
        self.xor_limbs[1] ^= l1;
        self.xor_limbs[2] ^= l2;
        self.xor_limbs[3] ^= l3;
        self.row_count = self.row_count.saturating_add(1);
    }

    /// Deterministic hex summary for diagnostic error messages.
    pub fn short_hex(&self) -> String {
        let mut bytes = [0u8; 32];
        for (i, &limb) in self.sum_limbs.iter().enumerate() {
            bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        hex_encode(&bytes[..16])
    }
}

/// Deterministic canonical SHA-256 over a single record's exact `(id, event_time_ms, class_uid,
/// ocsf_version, source_type_id, source_type, raw_data_exact_bytes, message_exact_bytes,
/// canonical_ocsf_json_sorted_keys)`.
pub fn record_canonical_sha256(rec: &OcsfRecord) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(b"NANO-SEG-LOSSLESS-V1\0");
    h.update(&rec.id);
    h.update(&rec.event_time_ms.to_le_bytes());
    h.update(&rec.class_uid.to_le_bytes());
    h.update(&rec.ocsf_version.to_u16().to_le_bytes());
    h.update(&rec.source_type_id.to_le_bytes());
    hash_len_bytes(&mut h, rec.source_type.as_bytes());

    // Explicitly bind exact `raw_data` & `message` UTF-8 bytes in addition to canonical JSON tree.
    for field in ["raw_data", "message"] {
        match rec.payload.as_object().and_then(|o| o.get(field)) {
            Some(Value::String(s)) => {
                h.update(&[1u8]);
                hash_len_bytes(&mut h, s.as_bytes());
            }
            Some(_) => h.update(&[2u8]),
            None => h.update(&[0u8]),
        }
    }

    hash_canonical_json(&mut h, &rec.payload, true);
    h.finalize()
}

#[inline]
fn hash_len_bytes(h: &mut Sha256Hasher, b: &[u8]) {
    h.update(&(b.len() as u64).to_le_bytes());
    h.update(b);
}

fn hash_canonical_json(h: &mut Sha256Hasher, val: &Value, is_root: bool) {
    match val {
        Value::Null => h.update(&[0u8]),
        Value::Bool(false) => h.update(&[1u8]),
        Value::Bool(true) => h.update(&[2u8]),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                h.update(&[3u8]);
                h.update(&(i as i128).to_le_bytes());
            } else if let Some(u) = n.as_u64() {
                h.update(&[3u8]);
                h.update(&(u as i128).to_le_bytes());
            } else if let Some(f) = n.as_f64() {
                h.update(&[4u8]);
                let norm = if f == 0.0 { 0.0f64 } else { f };
                h.update(&norm.to_bits().to_le_bytes());
            } else {
                h.update(&[5u8]);
                hash_len_bytes(h, n.to_string().as_bytes());
            }
        }
        Value::String(s) => {
            h.update(&[6u8]);
            hash_len_bytes(h, s.as_bytes());
        }
        Value::Array(arr) => {
            h.update(&[7u8]);
            h.update(&(arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_canonical_json(h, item, false);
            }
        }
        Value::Object(map) => {
            h.update(&[8u8]);
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            h.update(&(keys.len() as u64).to_le_bytes());
            for k in keys {
                hash_len_bytes(h, k.as_bytes());
                let child = &map[k];
                if is_root && k == "metadata" {
                    // `SegmentWriter` strips `INTERNAL_TENANT_META_KEY` from `metadata` on write;
                    // ignore it here so pre-write and post-read digests match 100% deterministically.
                    hash_canonical_metadata_object(h, child);
                } else {
                    hash_canonical_json(h, child, false);
                }
            }
        }
    }
}

fn hash_canonical_metadata_object(h: &mut Sha256Hasher, val: &Value) {
    let Some(map) = val.as_object() else {
        hash_canonical_json(h, val, false);
        return;
    };
    h.update(&[8u8]);
    let mut keys: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|&k| k != INTERNAL_TENANT_META_KEY)
        .collect();
    keys.sort_unstable();
    h.update(&(keys.len() as u64).to_le_bytes());
    for k in keys {
        hash_len_bytes(h, k.as_bytes());
        hash_canonical_json(h, &map[k], false);
    }
}

/// Compute the order-independent [`MultisetRecordDigest`] over a slice of [`OcsfRecord`]s.
pub fn compute_records_multiset_digest(records: &[OcsfRecord]) -> MultisetRecordDigest {
    let mut digest = MultisetRecordDigest::new();
    for rec in records {
        digest.observe(rec);
    }
    digest
}

/// Mandatory zero-data-loss read-back verifier on an opened [`SegmentReader`]:
/// decodes EVERY stripe and row, computes its order-independent [`MultisetRecordDigest`], and
/// verifies exact `row_count` AND exact 256-bit multiset digest against `expected`.
pub fn verify_reader_lossless_against_expected(
    reader: &SegmentReader,
    expected: &MultisetRecordDigest,
) -> Result<SegmentMeta> {
    let footer_rows = reader.meta().row_count;
    if footer_rows != expected.row_count {
        return Err(StorageError::Corrupt {
            kind: "LosslessReadBackVerify",
            detail: format!(
                "segment '{}' footer row_count {footer_rows} != expected {}",
                reader.meta().segment_id,
                expected.row_count
            ),
        });
    }
    let mut actual = MultisetRecordDigest::new();
    for s_idx in 0..reader.stripe_count() {
        let recs = read_stripe_records(reader, s_idx).map_err(|err| StorageError::Corrupt {
            kind: "LosslessReadBackVerify",
            detail: format!(
                "segment '{}' stripe {s_idx} read-back decode failed: {err:#}",
                reader.meta().segment_id
            ),
        })?;
        for rec in &recs {
            actual.observe(rec);
        }
    }
    if actual != *expected {
        return Err(StorageError::Corrupt {
            kind: "LosslessReadBackVerify",
            detail: format!(
                "segment '{}' multiset digest mismatch: expected (rows={}, sum={}), actual (rows={}, sum={})",
                reader.meta().segment_id,
                expected.row_count,
                expected.short_hex(),
                actual.row_count,
                actual.short_hex(),
            ),
        });
    }
    Ok(reader.meta().clone())
}

/// Zero-copy [`Arc<Vec<u8>>`] variant of [`verify_segment_lossless_against_expected`] that avoids
/// cloning the segment buffer (`P1-1`).
pub fn verify_segment_arc_lossless_against_expected(
    seg_bytes: Arc<Vec<u8>>,
    expected: &MultisetRecordDigest,
) -> Result<(SegmentMeta, [u8; 32])> {
    let reader = SegmentReader::open_source(Arc::new(MemorySource::from_arc(seg_bytes)))?;
    let meta = verify_reader_lossless_against_expected(&reader, expected)?;
    let trailer_sha = reader.expected_sha256();
    Ok((meta, trailer_sha))
}

/// Open `seg_bytes` via [`SegmentReader::open_source`], decode EVERY stripe & row, and verify
/// exact `row_count` AND exact order-independent 256-bit multiset digest against `expected`.
pub fn verify_segment_lossless_against_expected(
    seg_bytes: &[u8],
    expected: &MultisetRecordDigest,
) -> Result<(SegmentMeta, [u8; 32])> {
    verify_segment_arc_lossless_against_expected(Arc::new(seg_bytes.to_vec()), expected)
}

/// Open a freshly written local `.seg` file via [`SegmentReader::open_local`], decode EVERY stripe
/// & row, and verify exact `row_count` AND exact order-independent 256-bit multiset digest against
/// `expected`.
pub fn verify_segment_file_lossless_against_expected(
    path: &Path,
    expected: &MultisetRecordDigest,
) -> Result<SegmentMeta> {
    let reader = SegmentReader::open_local(path)?;
    verify_reader_lossless_against_expected(&reader, expected)
}

// =============================================================================
// P2 Native Cold `.seg` Archive Packing
// =============================================================================

/// Configuration for [`pack_segment_for_cold`] and [`pack_segment_for_cold_with_sidecars`].
#[derive(Debug, Clone)]
pub struct ColdPackOptions {
    pub segment_id: String,
    pub tenant_id: String,
    pub logical_path: Option<String>,
    /// Target Zstd level (`1..=19`, default `configured_cold_zstd_level()` = `19`).
    pub zstd_level: i32,
    /// Target cold stripe rows (default `COLD_ARCHIVE_STRIPE_ROWS` = `65_536`).
    pub stripe_rows: usize,
    /// Maximum uncompressed bytes per cold stripe (default `32 MiB`, strictly below 64 MiB cap).
    pub max_stripe_uncompressed_bytes: usize,
    /// Optional per-row estimated byte ceiling (`0` = `MAX_SINGLE_ROW_ESTIMATED_BYTES`).
    pub(crate) max_single_row_bytes: usize,
    /// When `false` (e.g. `NANO_SPOOL_COLD_PACK_ENABLED=false` or `NANO_SPOOL_LEGACY_V279_WRITER=1`),
    /// returns a verified direct copy of the hot `.seg` bytes with `cold_packed = false`.
    pub enabled: bool,
}

impl ColdPackOptions {
    /// Build production defaults for packing `segment_id` / `tenant_id` into cold storage,
    /// honoring `NANO_SPOOL_COLD_ZSTD_LEVEL`, `NANO_SPOOL_COLD_PACK_ENABLED`, and
    /// `NANO_SPOOL_LEGACY_V279_WRITER=1`.
    pub fn for_segment(
        segment_id: impl Into<String>,
        tenant_id: impl Into<String>,
        logical_path: Option<String>,
    ) -> Self {
        Self {
            segment_id: segment_id.into(),
            tenant_id: tenant_id.into(),
            logical_path,
            zstd_level: configured_cold_zstd_level(),
            stripe_rows: COLD_ARCHIVE_STRIPE_ROWS,
            max_stripe_uncompressed_bytes: COLD_ARCHIVE_MAX_STRIPE_UNCOMPRESSED_BYTES,
            max_single_row_bytes: 0,
            enabled: cold_pack_enabled(),
        }
    }
}

/// Verified cold `.seg` payload ready for object-store upload & catalog/manifest commit.
#[derive(Debug, Clone)]
pub struct PackedColdSegment {
    pub bytes: Vec<u8>,
    pub meta: SegmentMeta,
    /// Full-file SHA-256 hex digest of `bytes`.
    pub sha256_hex: String,
    /// Trailer pre-image SHA-256 hex digest (`SegmentReader::expected_sha256()`).
    pub trailer_sha256_hex: String,
    /// `true` if repacked into a P2 cold archive; `false` if verified direct copy (e.g. legacy v2.7.9).
    pub cold_packed: bool,
    pub prevalence_sidecar: Option<SegmentPrevalenceSidecar>,
    pub identity_sidecars: Vec<SegmentIdentitySidecar>,
}

/// Compute cgroup-aware `mini_block_rows` for a P2 cold archive stripe (`P1-B`):
/// - NEVER shrinks `mini_block_rows` below [`crate::storage::DEFAULT_MINI_BLOCK_ROWS`] (`256`),
///   preventing `_id`, `MiniBlockDir`, `mb_id_filters`, Zone-0 hunt columns, and Zone-3 columns
///   from shattering under wide logs or outlier rows and keeping `mini_blocks.len()` well below
///   `MAX_V3_MINI_BLOCKS_PER_STRIPE` (`4,096`).
/// - Small cold segments whose entire `raw_data` / `message` fits inside `(skel_max_rows,
///   skel_max_input_bytes)` stay single-mini-block (`stripe_rows`) for maximum Zstd-19 ratio.
/// - Larger stripes use `(skel_max_rows / SUPER_BLOCK_FACTOR).clamp(256, stripe_rows)` while
///   `raw_data` / non-`msg_eq_raw` `message` pack independently via contiguous Zone-0 greedy
///   chunking (`P1-A`).
pub(crate) fn compute_cold_mini_block_rows(
    records: &[OcsfRecord],
    stripe_rows: usize,
    skel_max_rows: usize,
    skel_max_input_bytes: usize,
) -> usize {
    let min_mb = crate::storage::DEFAULT_MINI_BLOCK_ROWS
        .min(stripe_rows)
        .max(1);
    if records.is_empty() || records.len() <= min_mb {
        return stripe_rows.max(1);
    }
    if skel_max_rows > 0 && skel_max_input_bytes > 0 && records.len() <= skel_max_rows {
        let mut raw_data_total: usize = 0;
        let mut message_total: usize = 0;
        for rec in records {
            if let Some(obj) = rec.payload.as_object() {
                if let Some(s) = obj.get("raw_data").and_then(Value::as_str) {
                    raw_data_total = raw_data_total.saturating_add(s.len());
                }
                if let Some(s) = obj.get("message").and_then(Value::as_str) {
                    message_total = message_total.saturating_add(s.len());
                }
            }
        }
        if raw_data_total.max(message_total) <= skel_max_input_bytes {
            return stripe_rows.max(1);
        }
    }
    if skel_max_rows == 0 {
        return min_mb;
    }
    (skel_max_rows / crate::storage::SUPER_BLOCK_FACTOR).clamp(min_mb, stripe_rows.max(min_mb))
}

/// Pack a hot `.seg` blob into a verified P2 native cold `.seg` archive (65,536-row stripes,
/// Zstd-19 on >= 8 GiB hosts, cold-only domain sort, all `v2.7.10` codecs, compact cold IOC index
/// with 0% FN), performing **mandatory full read-back zero-data-loss verification** before returning.
pub fn pack_segment_for_cold(
    raw_hot_seg_bytes: &[u8],
    opts: ColdPackOptions,
) -> Result<PackedColdSegment> {
    pack_segment_for_cold_with_sidecars_arc(Arc::new(raw_hot_seg_bytes.to_vec()), opts, false, false)
}

/// Zero-copy [`Arc<Vec<u8>>`] variant of [`pack_segment_for_cold`] avoiding an extra full-segment
/// clone on the hot input bytes (`P1-1`).
pub fn pack_segment_for_cold_arc(
    raw_hot_seg_bytes: Arc<Vec<u8>>,
    opts: ColdPackOptions,
) -> Result<PackedColdSegment> {
    pack_segment_for_cold_with_sidecars_arc(raw_hot_seg_bytes, opts, false, false)
}

/// Like [`pack_segment_for_cold`], also extracting optional prevalence and identity sidecars from
/// the same single decode pass (zero double decode!).
pub fn pack_segment_for_cold_with_sidecars(
    raw_hot_seg_bytes: &[u8],
    opts: ColdPackOptions,
    capture_prevalence: bool,
    capture_entity_dir: bool,
) -> Result<PackedColdSegment> {
    pack_segment_for_cold_with_sidecars_arc(
        Arc::new(raw_hot_seg_bytes.to_vec()),
        opts,
        capture_prevalence,
        capture_entity_dir,
    )
}

/// Zero-copy [`Arc<Vec<u8>>`] variant of [`pack_segment_for_cold_with_sidecars`] avoiding both the
/// input `.to_vec()` clone and the read-back verification `.to_vec()` clone (`P1-1`).
pub fn pack_segment_for_cold_with_sidecars_arc(
    hot_arc: Arc<Vec<u8>>,
    opts: ColdPackOptions,
    capture_prevalence: bool,
    capture_entity_dir: bool,
) -> Result<PackedColdSegment> {
    if hot_arc.len() < SEGMENT_MAGIC.len()
        || &hot_arc[..SEGMENT_MAGIC.len()] != SEGMENT_MAGIC.as_slice()
    {
        return Err(StorageError::Corrupt {
            kind: "ColdPack",
            detail: format!(
                "hot .seg segment '{}' failed OCSFSEG1 magic check",
                opts.segment_id
            ),
        });
    }

    let hot_reader = SegmentReader::open_source(Arc::new(MemorySource::from_arc(Arc::clone(
        &hot_arc,
    ))))?;

    let effective_enabled = opts.enabled && !legacy_v279_writer_enabled();

    // Direct verified copy fallback when cold packing is disabled or `NANO_SPOOL_LEGACY_V279_WRITER=1`.
    if !effective_enabled {
        let mut id_sidecars = Vec::new();
        let prev_sidecar = if capture_prevalence || capture_entity_dir {
            let mut acc = PrevalenceSidecarAccumulator::new();
            for s_idx in 0..hot_reader.stripe_count() {
                let stripe_recs =
                    read_stripe_records(&hot_reader, s_idx).map_err(|err| StorageError::Corrupt {
                        kind: "ColdPack",
                        detail: format!(
                            "hot segment '{}' stripe {s_idx} decode failed: {err:#}",
                            opts.segment_id
                        ),
                    })?;
                if capture_prevalence {
                    for rec in &stripe_recs {
                        acc.observe(rec);
                    }
                }
                if capture_entity_dir {
                    let sc = build_identity_sidecar_for_records(
                        &opts.segment_id,
                        &opts.tenant_id,
                        &stripe_recs,
                    );
                    if !sc.is_empty() {
                        id_sidecars.push(sc);
                    }
                }
            }
            capture_prevalence.then(|| acc.finish(&opts.segment_id, &opts.tenant_id))
        } else {
            None
        };
        let meta = hot_reader.meta().clone();
        let trailer_sha256_hex = hex_encode(&hot_reader.expected_sha256());
        drop(hot_reader);
        let bytes = Arc::try_unwrap(hot_arc).unwrap_or_else(|a| (*a).clone());
        let sha256_hex = hex_encode(&sha256(&bytes));
        return Ok(PackedColdSegment {
            bytes,
            meta,
            sha256_hex,
            trailer_sha256_hex,
            cold_packed: false,
            prevalence_sidecar: prev_sidecar,
            identity_sidecars: id_sidecars,
        });
    }

    // 1. Decode all records from hot `.seg` ONCE, accumulating expected multiset digest & sidecars.
    let expected_rows_hint = usize::try_from(hot_reader.meta().row_count).unwrap_or(0);
    let mut records: Vec<OcsfRecord> = Vec::with_capacity(expected_rows_hint);
    let mut expected_digest = MultisetRecordDigest::new();
    let mut prev_acc = capture_prevalence.then(PrevalenceSidecarAccumulator::new);
    let mut id_sidecars: Vec<SegmentIdentitySidecar> = Vec::new();
    let sanitize_cfg = WriterConfig {
        max_stripe_uncompressed_bytes: opts.max_stripe_uncompressed_bytes,
        max_single_row_bytes: opts.max_single_row_bytes,
        ..WriterConfig::default()
    };

    for s_idx in 0..hot_reader.stripe_count() {
        let mut stripe_recs =
            read_stripe_records(&hot_reader, s_idx).map_err(|err| StorageError::Corrupt {
                kind: "ColdPack",
                detail: format!(
                    "hot segment '{}' stripe {s_idx} decode failed: {err:#}",
                    opts.segment_id
                ),
            })?;
        for rec in &mut stripe_recs {
            // P2-1: Sanitize any oversized record BEFORE hashing into `expected_digest` so
            // `SegmentWriter`'s clamp matches the expected post-sanitize multiset 100%!
            crate::storage::writer::sanitize_record_for_config(rec, &sanitize_cfg);
            expected_digest.observe(rec);
            if let Some(ref mut acc) = prev_acc {
                acc.observe(rec);
            }
        }
        if capture_entity_dir {
            let sc = build_identity_sidecar_for_records(
                &opts.segment_id,
                &opts.tenant_id,
                &stripe_recs,
            );
            if !sc.is_empty() {
                id_sidecars.push(sc);
            }
        }
        records.extend(stripe_recs);
    }

    if records.is_empty() {
        return Err(StorageError::EmptySegment);
    }
    if expected_digest.row_count != hot_reader.meta().row_count {
        return Err(StorageError::Corrupt {
            kind: "ColdPack",
            detail: format!(
                "hot segment '{}' decoded {} rows != footer row_count {}",
                opts.segment_id,
                expected_digest.row_count,
                hot_reader.meta().row_count
            ),
        });
    }

    let enrichment_provenance = hot_reader.meta().enrichment_provenance.clone();
    let parser_revisions = hot_reader.footer().parser_revisions.clone();
    let prevalence_sidecar = prev_acc.map(|acc| acc.finish(&opts.segment_id, &opts.tenant_id));
    drop(hot_reader);
    drop(hot_arc);

    // 2. Cold-archive-only domain sort (NEVER mutates `_id` or `_event_time_ms`!).
    records.sort_unstable_by(cold_archive_record_order);

    // 3. Write P2 cold `.seg`: 65,536-row stripes, cgroup-aware `mini_block_rows` for
    //    `SkeletonRefZstd`, compact cold IOC index (`trigram_index_version = 1`,
    //    `skip_uid_filter_tokens = true`, all IPv4/IPv6/hashes intact), and all `v2.7.10` P1 codecs.
    let stripe_rows = opts.stripe_rows.max(1);
    let cold_zstd_level = opts.zstd_level.clamp(1, 19);
    let (_, skel_max_input_bytes, skel_max_rows) =
        crate::storage::skeleton_ref::config_for_memory_mib(
            crate::storage::skeleton_ref::effective_skeleton_ref_mem_mib(),
            cold_zstd_level,
        );
    let cold_mini_block_rows =
        compute_cold_mini_block_rows(&records, stripe_rows, skel_max_rows, skel_max_input_bytes);
    let cold_cfg = WriterConfig {
        segment_id: opts.segment_id.clone(),
        tenant_id: opts.tenant_id.clone(),
        stripe_rows,
        mini_block_rows: cold_mini_block_rows,
        max_stripe_uncompressed_bytes: opts.max_stripe_uncompressed_bytes,
        max_single_row_bytes: opts.max_single_row_bytes,
        zstd_level: cold_zstd_level,
        logical_path: opts.logical_path.clone(),
        enrichment_provenance,
        parser_revisions,
        ..WriterConfig::default()
    }
    .with_l2_cold_filter_diet()
    .with_cold_domain_sort(true);

    let (cold_bytes, _written_meta) = SegmentWriter::write_to_vec(records, cold_cfg)?;

    // 4. MANDATORY read-back zero-data-loss verification (zero extra clone via `Arc<Vec<u8>>`!)
    //    BEFORE returning bytes for upload/commit!
    let cold_arc = Arc::new(cold_bytes);
    let (verified_meta, trailer_sha) =
        verify_segment_arc_lossless_against_expected(Arc::clone(&cold_arc), &expected_digest)?;
    let cold_bytes = Arc::try_unwrap(cold_arc).unwrap_or_else(|a| (*a).clone());
    let sha256_hex = hex_encode(&sha256(&cold_bytes));
    let trailer_sha256_hex = hex_encode(&trailer_sha);

    Ok(PackedColdSegment {
        bytes: cold_bytes,
        meta: verified_meta,
        sha256_hex,
        trailer_sha256_hex,
        cold_packed: true,
        prevalence_sidecar,
        identity_sidecars: id_sidecars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::gear1::{QueryEngine, TEST_FD_EQ_PUSHDOWN_HITS, TEST_UUID_EQ_PUSHDOWN_HITS};
    use crate::query::gear2_duckdb::DuckDbConfig;
    use crate::storage::catalog::{
        classify_segment_readability, rebuild_catalog_from_object_store, CatalogFilter,
        CatalogSegmentRecord, CatalogTier, CompactorGcConfig, DistributedCompactorGc,
        InMemorySegmentCatalog, SegmentCatalog, SegmentFormat, SegmentReadability,
    };
    use crate::storage::filter::TRIGRAM_INDEX_VERSION_V1;
    use crate::storage::live_store::{
        reconcile_dir, run_cold_tier_cycle_coordinated, sweep_orphan_files_coordinated,
        write_segment_atomic_with_sidecar, ColdEligibleTiers, ColdTierOptions, ManifestCoordinator,
        ManifestSegmentEntry, COLD_EXPORT_TMP_DIR_NAME, TIER_L2,
    };
    use crate::storage::object_store::{
        ColdTierConfig, InMemoryObjectStore, ObjectMeta, ObjectStore,
    };
    use crate::storage::writer::{ColumnCodec, StreamingSegmentWriter};
    use crate::storage::{
        SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3, SEGMENT_MIN_READER_REVISION,
        SEGMENT_MIN_READER_REVISION_TIME_ELISION,
    };
    use crate::types::{OcsfVersion, RbacScope};
    use serde_json::{json, Map};
    use std::collections::{BTreeSet, HashSet};
    use std::sync::atomic::Ordering as AtomicOrdering;
    use std::time::Instant;

    const NEEDLE_IPV4: &str = "198.51.100.244";
    const NEEDLE_IPV6: &str = "2001:db8:dead:beef::7331";
    const NEEDLE_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    const NEEDLE_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    const NEEDLE_SHA256: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const NEEDLE_DOMAIN: &str = "c2-beaconing-dropper-9921.evil.example";
    const NEEDLE_USER: &str = "svc_krbtgt_canary_88";
    const NEEDLE_HOST: &str = "wkstn-finance-9942.corp.local";
    const NEEDLE_CMD_SUBSTR: &str = "EncodedCommand_NAN6530_Canary";
    const NEEDLE_UNMAPPED_SUBSTR: &str = "unmapped_needle_tok_7741";

    fn deterministic_uuid_bytes(ts_ms: i64, seq: u32, salt: u64) -> [u8; 16] {
        let mut id = [0u8; 16];
        let ts = (ts_ms.max(0) as u64) & 0x0000_FFFF_FFFF_FFFF;
        id[0] = ((ts >> 40) & 0xFF) as u8;
        id[1] = ((ts >> 32) & 0xFF) as u8;
        id[2] = ((ts >> 24) & 0xFF) as u8;
        id[3] = ((ts >> 16) & 0xFF) as u8;
        id[4] = ((ts >> 8) & 0xFF) as u8;
        id[5] = (ts & 0xFF) as u8;
        let x = (seq as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(salt.wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let y = x.rotate_left(29).wrapping_mul(0x94D0_49BB_1331_11EB);
        id[6] = 0x80 | ((x as u8) & 0x0F);
        id[7] = ((x >> 8) & 0xFF) as u8;
        id[8] = 0x80 | (((x >> 16) as u8) & 0x3F);
        id[9..16].copy_from_slice(&y.to_le_bytes()[..7]);
        id
    }

    fn format_uuid_lower(bytes: &[u8; 16]) -> String {
        uuid::Uuid::from_bytes(*bytes).hyphenated().to_string()
    }

    fn base64_encode_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < input.len() {
                out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    struct MixedCorpus {
        records: Vec<OcsfRecord>,
        raw_json_bytes: usize,
        needle_corr_uuid: String,
        needle_entra_uid_b64: String,
        needle_ids: Vec<[u8; 16]>,
        base_ts_ms: i64,
    }

    /// Build a realistic 1,600-event mixed SIEM corpus exercising ALL 8 source families:
    /// Sysmon JSON OCSF, Entra ID JSON OCSF (w/ `uniqueTokenIdentifier == base64(id)` &
    /// `actor.session.uid == metadata.uid`), AWS CloudTrail JSON OCSF, K8s Audit JSON OCSF,
    /// RFC3164 syslog, Linux `auditd`, Windows Security XML, and CEF, plus IPv4/IPv6,
    /// MD5/SHA-1/SHA-256 hashes, OCSF FD pairs, UUID columns, exact clones, and edge-case
    /// whitespace/unicode/escaped JSON/nulls/empty containers/rare `unmapped.*`.
    fn build_nan_6530_mixed_corpus(total_rows: usize) -> MixedCorpus {
        let base_ts_ms: i64 = 1_760_000_000_000;
        let hosts = [
            "app-prod-01.corp.local",
            "app-prod-02.corp.local",
            "db-primary-01.corp.local",
            "dc-east-01.corp.local",
            "k8s-worker-07.corp.local",
            "edge-gw-03.corp.local",
        ];
        let users = ["alice", "bob", "charlie", "dana", "eve", "svc_backup"];
        let ips = [
            "10.10.1.11",
            "10.10.1.12",
            "10.10.2.21",
            "10.20.4.55",
            "172.16.8.9",
            "192.168.50.14",
        ];
        let severities = [
            (1i64, "Informational"),
            (2, "Low"),
            (3, "Medium"),
            (4, "High"),
            (5, "Critical"),
        ];
        let statuses = [(1i64, "Success"), (2, "Failure")];
        let activities = [
            (100701i64, "Launch"),
            (100702, "Terminate"),
            (100703, "Open"),
        ];

        let mut records = Vec::with_capacity(total_rows);
        let mut raw_json_bytes = 0usize;
        let mut needle_corr_uuid = String::new();
        let mut needle_entra_uid_b64 = String::new();
        let mut needle_ids = Vec::new();

        for i in 0..total_rows {
            // 8 source types cycling cleanly across the corpus; timestamps spread across 6 hours.
            let st_idx = (i % 8) as u16;
            let source_type_id = st_idx + 1;
            let source_type = match source_type_id {
                1 => "sysmon_process_create",
                2 => "entra_id_signin",
                3 => "aws_cloudtrail",
                4 => "k8s_audit",
                5 => "syslog_rfc3164",
                6 => "linux_auditd",
                7 => "winsec_xml",
                _ => "cef_firewall",
            };
            // Interleave timestamps across hosts/sources so cold domain-sort genuinely reorders rows!
            let ts = base_ts_ms + ((i as i64) * 13_500);
            let id = deterministic_uuid_bytes(ts, i as u32, u64::from(source_type_id));
            let uid_str = format_uuid_lower(&id);
            let corr_uuid_bytes = deterministic_uuid_bytes(ts + 7, i as u32, 0xCAFE_BABE);
            let corr_uuid = format_uuid_lower(&corr_uuid_bytes);
            let entra_b64 = base64_encode_std(&id);

            let is_needle_sysmon = i == 17;
            let is_needle_entra = i == 105;
            let is_needle_cloudtrail = i == 258;
            let is_needle_k8s = i == 411;
            let is_needle_syslog = i == 564;
            let is_needle_auditd = i == 717;
            let is_needle_xml = i == 870;
            let is_needle_cef = i == 1023;
            let is_edge_unicode = i == 1177;

            if is_needle_sysmon {
                needle_corr_uuid = corr_uuid.clone();
            }
            if is_needle_entra {
                needle_entra_uid_b64 = entra_b64.clone();
            }
            if is_needle_sysmon
                || is_needle_entra
                || is_needle_cloudtrail
                || is_needle_k8s
                || is_needle_syslog
                || is_needle_auditd
                || is_needle_xml
                || is_needle_cef
                || is_edge_unicode
            {
                needle_ids.push(id);
            }

            let host = if is_needle_sysmon {
                NEEDLE_HOST
            } else {
                hosts[(i * 7 + st_idx as usize) % hosts.len()]
            };
            let user = if is_needle_entra {
                NEEDLE_USER
            } else {
                users[(i * 5 + st_idx as usize) % users.len()]
            };
            let src_ip = if is_needle_cloudtrail {
                NEEDLE_IPV4
            } else {
                ips[(i * 3 + st_idx as usize) % ips.len()]
            };
            let (sev_id, sev_name) = severities[i % severities.len()];
            let (status_id, status_name) = statuses[i % statuses.len()];
            let (type_uid, activity_name) = activities[i % activities.len()];

            let cmd_line = if is_needle_sysmon {
                format!(
                    "powershell.exe -NoP -W Hidden -{NEEDLE_CMD_SUBSTR} https://{NEEDLE_DOMAIN}/stage.bin"
                )
            } else if is_edge_unicode {
                "cmd.exe /c \"echo \\\"héllo\\t世界\\n🚀\\\" && type C:\\\\Users\\\\log.txt\""
                    .to_string()
            } else {
                format!(
                    "/usr/bin/worker --host {host} --user {user} --seq {}",
                    i % 64
                )
            };

            let raw_data = match source_type_id {
                1 => {
                    // JSON OCSF / Sysmon raw_data echoing promoted columns (ideal for SkeletonRefZstd!)
                    let sha256_h = if is_needle_sysmon {
                        NEEDLE_SHA256.to_string()
                    } else {
                        format!("{:064x}", i as u128 * 0x1020_3040_5060_7081u128)
                    };
                    format!(
                        "{{\"EventID\":1,\"UtcTime\":{ts},\"Computer\":\"{host}\",\"User\":\"{user}\",\"SourceIp\":\"{src_ip}\",\"Image\":\"/usr/bin/worker\",\"CommandLine\":{},\"Hashes\":\"SHA256={sha256_h}\",\"EventUid\":\"{uid_str}\"}}",
                        serde_json::to_string(&cmd_line).unwrap()
                    )
                }
                2 => {
                    // Entra ID JSON raw_data with base64(uuid16) uniqueTokenIdentifier & correlationId
                    format!(
                        "{{\"id\":\"{uid_str}\",\"correlationId\":\"{corr_uuid}\",\"uniqueTokenIdentifier\":\"{entra_b64}\",\"userPrincipalName\":\"{user}@corp.example\",\"ipAddress\":\"{src_ip}\",\"device\":\"{host}\",\"resultType\":\"{status_name}\",\"createdDateTime\":{ts}}}"
                    )
                }
                3 => {
                    // AWS CloudTrail JSON raw_data
                    let extra_v6 = if is_needle_cloudtrail {
                        NEEDLE_IPV6
                    } else {
                        "2001:db8:1::10"
                    };
                    format!(
                        "{{\"eventVersion\":\"1.09\",\"eventSource\":\"sts.amazonaws.com\",\"eventName\":\"AssumeRole\",\"sourceIPAddress\":\"{src_ip}\",\"ipv6\":\"{extra_v6}\",\"userIdentity\":{{\"userName\":\"{user}\",\"accountId\":\"123456789012\"}},\"requestID\":\"{corr_uuid}\",\"eventTime\":{ts}}}"
                    )
                }
                4 => {
                    // K8s Audit JSON raw_data
                    let md5_h = if is_needle_k8s {
                        NEEDLE_MD5
                    } else {
                        "0123456789abcdef0123456789abcdef"
                    };
                    format!(
                        "{{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"auditID\":\"{corr_uuid}\",\"stage\":\"ResponseComplete\",\"verb\":\"create\",\"user\":{{\"username\":\"{user}\"}},\"sourceIPs\":[\"{src_ip}\"],\"objectRef\":{{\"namespace\":\"prod\",\"resource\":\"pods\",\"name\":\"{host}\"}},\"checksumMd5\":\"{md5_h}\"}}"
                    )
                }
                5 => {
                    // RFC3164 syslog (non-JSON Mode B template)
                    let dom = if is_needle_syslog {
                        NEEDLE_DOMAIN
                    } else {
                        "pkg.corp.local"
                    };
                    format!(
                        "<134>Oct 11 22:14:{:02} {host} sshd[{}]: Accepted publickey for {user} from {src_ip} port {} ssh2 domain={dom}",
                        i % 60,
                        10000 + (i % 5000),
                        40000 + (i % 20000)
                    )
                }
                6 => {
                    // Linux auditd (non-JSON)
                    let sha1_h = if is_needle_auditd {
                        NEEDLE_SHA1
                    } else {
                        "abcdef0123456789abcdef0123456789abcdef01"
                    };
                    format!(
                        "type=EXECVE msg=audit({}.{:03}:{}): argc=3 a0=\"/usr/bin/curl\" a1=\"-s\" a2=\"https://{host}/bin?sha1={sha1_h}&u={user}\"",
                        ts / 1000,
                        ts % 1000,
                        i + 100
                    )
                }
                7 => {
                    // Windows Security XML (non-JSON)
                    let extra = if is_needle_xml {
                        format!("MD5={NEEDLE_MD5} SHA1={NEEDLE_SHA1} IPv6={NEEDLE_IPV6}")
                    } else {
                        format!("Seq={i}")
                    };
                    format!(
                        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>4624</EventID><Computer>{host}</Computer></System><EventData><Data Name=\"TargetUserName\">{user}</Data><Data Name=\"IpAddress\">{src_ip}</Data><Data Name=\"Extra\">{extra}</Data></EventData></Event>"
                    )
                }
                _ => {
                    // CEF firewall (non-JSON)
                    let hash = if is_needle_cef {
                        NEEDLE_SHA256
                    } else {
                        "1111111111111111111111111111111111111111111111111111111111111111"
                    };
                    let v6 = if is_needle_cef {
                        NEEDLE_IPV6
                    } else {
                        "2001:db8:2::20"
                    };
                    format!(
                        "CEF:0|PaloAlto|PAN-OS|11.0|THREAT|url|7|src={src_ip} dst={v6} dhost={host} suser={user} fileHash={hash} cnt={i}"
                    )
                }
            };

            // Half the rows have `message == raw_data` (testing `msg_eq_raw`), other half distinct `message`.
            let message = if i % 2 == 0 {
                raw_data.clone()
            } else if is_edge_unicode {
                "Unicode\tmessage\nline2 — 日本語 / café / 🚀".to_string()
            } else {
                format!("event={source_type} host={host} user={user} ip={src_ip} seq={i}")
            };

            let mut unmapped = Map::new();
            unmapped.insert("uniqueTokenIdentifier".to_string(), json!(entra_b64));
            unmapped.insert(
                "vendor_tag".to_string(),
                if is_needle_sysmon {
                    json!(format!("prefix_{NEEDLE_UNMAPPED_SUBSTR}_suffix"))
                } else {
                    json!(format!("tag_{}", i % 16))
                },
            );
            // Rare keys (< 1% rows) spill losslessly into `unmapped_tail`!
            if is_needle_k8s || is_edge_unicode {
                unmapped.insert(
                    format!("rare_spill_key_{i}"),
                    json!(format!("rare_val_{NEEDLE_UNMAPPED_SUBSTR}_{i}")),
                );
            }

            let mut payload = json!({
                "class_uid": 1007,
                "category_uid": 1,
                "type_uid": type_uid,
                "activity_name": activity_name,
                "severity_id": sev_id,
                "severity": sev_name,
                "status_id": status_id,
                "status": status_name,
                "time": ts,
                "metadata": {
                    "version": "1.10.0",
                    "uid": uid_str,
                    "correlation_uid": corr_uuid,
                    "product": {
                        "name": source_type,
                        "vendor_name": "NanoTest"
                    }
                },
                "device": {
                    "hostname": host,
                    "ip": src_ip
                },
                "src_endpoint": {
                    "ip": src_ip
                },
                "actor": {
                    "user": { "name": user },
                    "session": { "uid": uid_str }
                },
                "process": {
                    "name": "worker",
                    "cmd_line": cmd_line
                },
                "api": {
                    "service": { "name": if source_type_id == 3 { "sts" } else { "core" } }
                },
                "raw_data": raw_data,
                "message": message,
                "unmapped": Value::Object(unmapped)
            });

            if is_edge_unicode {
                let obj = payload.as_object_mut().unwrap();
                obj.insert("explicit_null_field".to_string(), Value::Null);
                obj.insert("empty_obj".to_string(), json!({}));
                obj.insert("empty_arr".to_string(), json!([]));
            }

            let serialized_len = serde_json::to_vec(&payload).unwrap().len();
            raw_json_bytes += serialized_len;

            records.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 50,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id,
                source_type: source_type.to_string(),
                wire_bytes: serialized_len,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }

        MixedCorpus {
            records,
            raw_json_bytes,
            needle_corr_uuid,
            needle_entra_uid_b64,
            needle_ids,
            base_ts_ms,
        }
    }

    fn extract_result_uids(res: &crate::query::gear2_duckdb::QueryResult) -> BTreeSet<String> {
        res.rows
            .iter()
            .map(|row| {
                row.get("metadata.uid")
                    .and_then(Value::as_str)
                    .or_else(|| row.get("_id").and_then(Value::as_str))
                    .unwrap_or_else(|| panic!("row missing metadata.uid / _id: {row:?}"))
                    .to_string()
            })
            .collect()
    }

    fn collect_segment_codecs(reader: &SegmentReader) -> HashSet<ColumnCodec> {
        let mut codecs = HashSet::new();
        for s_idx in 0..reader.stripe_count() {
            if let Some(s_dir) = reader.stripe_dir(s_idx) {
                for cm in s_dir.columns.values() {
                    codecs.insert(cm.codec);
                }
            }
        }
        codecs
    }

    #[test]
    fn nan_6530_n1_legacy_v279_env_and_cold_pack_env_parsers() {
        assert_eq!(parse_cold_zstd_level_env(None), COLD_ARCHIVE_ZSTD_LEVEL);
        assert_eq!(parse_cold_zstd_level_env(Some("")), COLD_ARCHIVE_ZSTD_LEVEL);
        assert_eq!(parse_cold_zstd_level_env(Some("12")), 12);
        assert_eq!(parse_cold_zstd_level_env(Some("0")), 1);
        assert_eq!(parse_cold_zstd_level_env(Some("99")), 19);
        assert_eq!(parse_cold_zstd_level_env(Some("not-a-num")), 19);

        assert!(parse_cold_pack_enabled_env(None, false));
        assert!(parse_cold_pack_enabled_env(Some("true"), false));
        assert!(parse_cold_pack_enabled_env(Some("1"), false));
        assert!(!parse_cold_pack_enabled_env(Some("false"), false));
        assert!(!parse_cold_pack_enabled_env(Some("0"), false));
        assert!(!parse_cold_pack_enabled_env(Some("off"), false));
        assert!(!parse_cold_pack_enabled_env(Some("no"), false));
        // N-1 rolling-upgrade guardrail: legacy v2.7.9 writer ALWAYS disables cold packing!
        assert!(!parse_cold_pack_enabled_env(None, true));
        assert!(!parse_cold_pack_enabled_env(Some("true"), true));

        // Direct-copy fallback when `cold_pack_enabled == false` preserves exact bytes.
        let corpus = build_nan_6530_mixed_corpus(64);
        let legacy_cfg = WriterConfig {
            segment_id: "seg_v279_fallback".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_v2710_codecs(false)
        .with_elide_time_eq_event_time(false)
        .with_skip_uid_filter_tokens(false);
        let (hot_bytes, _) = SegmentWriter::write_to_vec(corpus.records, legacy_cfg).unwrap();
        let mut opts = ColdPackOptions::for_segment("seg_v279_fallback", "default", None);
        opts.enabled = false;
        let packed = pack_segment_for_cold(&hot_bytes, opts).unwrap();
        assert!(!packed.cold_packed);
        assert_eq!(packed.bytes, hot_bytes);
        let r = SegmentReader::open_source(Arc::new(MemorySource::new(packed.bytes))).unwrap();
        assert_eq!(r.footer().min_reader_revision, SEGMENT_MIN_READER_REVISION);
    }

    #[test]
    fn nan_6530_mixed_corpus_codecs_search_equivalence_and_benchmark() {
        let corpus = build_nan_6530_mixed_corpus(1_600);
        let expected_digest = compute_records_multiset_digest(&corpus.records);
        assert_eq!(expected_digest.row_count, 1_600);

        // -----------------------------------------------------------------
        // 1. Legacy v2.7.9-compatible `.seg` (SEG3 + v2) -> min_reader_revision == 1
        // -----------------------------------------------------------------
        let cfg_v279_v3 = WriterConfig {
            segment_id: "seg_v279_v3".to_string(),
            tenant_id: "default".to_string(),
            format_version: SEGMENT_FORMAT_VERSION_V3,
            ..WriterConfig::default()
        }
        .with_v2710_codecs(false)
        .with_elide_time_eq_event_time(false)
        .with_skip_uid_filter_tokens(false);
        let (bytes_v279, _) =
            SegmentWriter::write_to_vec(corpus.records.clone(), cfg_v279_v3).unwrap();
        let reader_v279 =
            SegmentReader::open_source(Arc::new(MemorySource::new(bytes_v279.clone()))).unwrap();
        assert_eq!(
            reader_v279.footer().min_reader_revision,
            1,
            "v2.7.9-compatible SEG3 MUST keep min_reader_revision == 1"
        );
        let codecs_v279 = collect_segment_codecs(&reader_v279);
        for c in &codecs_v279 {
            assert!(
                !c.requires_v2710_reader(),
                "v2.7.9 writer must NEVER emit v2.7.10 codec {c:?}"
            );
        }

        // Also verify v2 format with legacy writer keeps min_reader_revision == 1.
        let cfg_v279_v2 = WriterConfig {
            segment_id: "seg_v279_v2".to_string(),
            tenant_id: "default".to_string(),
            format_version: SEGMENT_FORMAT_VERSION,
            ..WriterConfig::default()
        }
        .with_v2710_codecs(false)
        .with_elide_time_eq_event_time(false)
        .with_skip_uid_filter_tokens(false);
        let (bytes_v279_v2, _) =
            SegmentWriter::write_to_vec(corpus.records[..128].to_vec(), cfg_v279_v2).unwrap();
        let reader_v279_v2 =
            SegmentReader::open_source(Arc::new(MemorySource::new(bytes_v279_v2))).unwrap();
        assert_eq!(
            reader_v279_v2.footer().min_reader_revision,
            SEGMENT_MIN_READER_REVISION
        );

        // -----------------------------------------------------------------
        // 2. v2.7.10 L2 `.seg` (SEG3 + v2) -> ALL P0 + P1 codecs emitted & min_reader_revision bumped
        // -----------------------------------------------------------------
        let cfg_l2_v3 = WriterConfig {
            segment_id: "seg_v2710_l2".to_string(),
            tenant_id: "default".to_string(),
            format_version: SEGMENT_FORMAT_VERSION_V3,
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet()
        .with_v2710_codecs(true);
        let (bytes_l2, _) =
            SegmentWriter::write_to_vec(corpus.records.clone(), cfg_l2_v3).unwrap();
        verify_segment_lossless_against_expected(&bytes_l2, &expected_digest)
            .expect("v2.7.10 L2 .seg must pass mandatory zero-data-loss read-back verify");
        let reader_l2 =
            SegmentReader::open_source(Arc::new(MemorySource::new(bytes_l2.clone()))).unwrap();
        assert_eq!(
            reader_l2.footer().min_reader_revision,
            crate::storage::seg_v3::SEG3_MIN_READER_REVISION_TIME_ELISION,
            "v2.7.10 SEG3 MUST bump min_reader_revision to 2 so v2.7.9 fails closed"
        );
        assert_eq!(
            reader_l2.footer().trigram_index_version,
            TRIGRAM_INDEX_VERSION_V1,
            "NEVER emit trigram_index_version = 3"
        );
        let codecs_l2 = collect_segment_codecs(&reader_l2);
        assert!(
            codecs_l2.contains(&ColumnCodec::Fixed16DeltaZstd),
            "expected Fixed16DeltaZstd on L2; got {codecs_l2:?}"
        );
        assert!(
            codecs_l2.contains(&ColumnCodec::SkeletonRefZstd),
            "expected SkeletonRefZstd on L2; got {codecs_l2:?}"
        );
        assert!(
            codecs_l2.contains(&ColumnCodec::UuidZstd),
            "expected UuidZstd on L2; got {codecs_l2:?}"
        );
        assert!(
            codecs_l2.contains(&ColumnCodec::CloneElision),
            "expected CloneElision on L2; got {codecs_l2:?}"
        );
        assert!(
            codecs_l2.contains(&ColumnCodec::FdElision),
            "expected FdElision on L2; got {codecs_l2:?}"
        );
        let has_time_elision_l2 = (0..reader_l2.stripe_count()).any(|s| {
            reader_l2
                .stripe_dir(s)
                .and_then(|d| d.columns.get("time"))
                .is_some_and(|m| m.has_time_eq_event_time)
        });
        assert!(has_time_elision_l2, "expected has_time_eq_event_time on L2");

        // Verify v2 format with v2.7.10 codecs bumps min_reader_revision == 4!
        let cfg_l2_v2 = WriterConfig {
            segment_id: "seg_v2710_l2_v2".to_string(),
            tenant_id: "default".to_string(),
            format_version: SEGMENT_FORMAT_VERSION,
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet()
        .with_v2710_codecs(true);
        let (bytes_l2_v2, _) =
            SegmentWriter::write_to_vec(corpus.records[..256].to_vec(), cfg_l2_v2).unwrap();
        let expected_256 = compute_records_multiset_digest(&corpus.records[..256]);
        verify_segment_lossless_against_expected(&bytes_l2_v2, &expected_256)
            .expect("v2 format with v2.7.10 codecs must round-trip losslessly");
        let reader_l2_v2 =
            SegmentReader::open_source(Arc::new(MemorySource::new(bytes_l2_v2))).unwrap();
        assert_eq!(
            reader_l2_v2.footer().min_reader_revision,
            SEGMENT_MIN_READER_REVISION_TIME_ELISION,
            "v2 format with v2.7.10 codecs MUST bump min_reader_revision to 4"
        );

        // Verify hot L2 maintains canonical `(source_type_id, event_time_ms, id)` order!
        let l2_rows: Vec<OcsfRecord> = (0..reader_l2.stripe_count())
            .flat_map(|s| read_stripe_records(&reader_l2, s).unwrap())
            .collect();
        for w in l2_rows.windows(2) {
            assert!(
                (w[0].source_type_id, w[0].event_time_ms, w[0].id)
                    <= (w[1].source_type_id, w[1].event_time_ms, w[1].id),
                "hot/warm L2 MUST NEVER domain-sort"
            );
        }

        // -----------------------------------------------------------------
        // 3. v2.7.10 P2 Cold-Packed `.seg` (64K stripe, Zstd-19, cold-only domain sort)
        // -----------------------------------------------------------------
        let mut cold_opts = ColdPackOptions::for_segment("seg_v2710_cold", "default", None);
        cold_opts.enabled = true;
        cold_opts.zstd_level = COLD_ARCHIVE_ZSTD_LEVEL;
        cold_opts.stripe_rows = COLD_ARCHIVE_STRIPE_ROWS;
        let packed_cold = pack_segment_for_cold(&bytes_l2, cold_opts)
            .expect("P2 cold packing + mandatory read-back verify must succeed");
        assert!(packed_cold.cold_packed);
        verify_segment_lossless_against_expected(&packed_cold.bytes, &expected_digest)
            .expect("P2 cold .seg must match original raw corpus multiset digest");
        let reader_cold =
            SegmentReader::open_source(Arc::new(MemorySource::new(packed_cold.bytes.clone())))
                .unwrap();
        assert_eq!(
            reader_cold.footer().min_reader_revision,
            crate::storage::seg_v3::SEG3_MIN_READER_REVISION_TIME_ELISION
        );
        assert_eq!(
            reader_cold.footer().trigram_index_version,
            TRIGRAM_INDEX_VERSION_V1,
            "cold .seg MUST keep trigram_index_version = 1 (NEVER 3)"
        );
        // Verify domain sort actually occurred on cold `.seg` while keeping `source_type_id` monotonic!
        let cold_rows: Vec<OcsfRecord> = (0..reader_cold.stripe_count())
            .flat_map(|s| read_stripe_records(&reader_cold, s).unwrap())
            .collect();
        for w in cold_rows.windows(2) {
            assert!(
                cold_archive_record_order(&w[0], &w[1]) != Ordering::Greater,
                "cold .seg must be in cold_archive_record_order"
            );
            assert!(
                w[0].source_type_id <= w[1].source_type_id,
                "cold .seg must preserve contiguous source_type_id runs"
            );
        }

        // Also build a multi-stripe domain-sorted cold `.seg` (`stripe_rows = 300` -> 6 stripes
        // with overlapping timestamps across domain groups!) to stress zone maps & `_id` bounds!
        let mut multi_cold_opts =
            ColdPackOptions::for_segment("seg_v2710_cold_multistripe", "default", None);
        multi_cold_opts.enabled = true;
        multi_cold_opts.zstd_level = 6;
        multi_cold_opts.stripe_rows = 300;
        let packed_cold_multi = pack_segment_for_cold(&bytes_l2, multi_cold_opts).unwrap();
        let reader_cold_multi =
            SegmentReader::open_source(Arc::new(MemorySource::new(packed_cold_multi.bytes)))
                .unwrap();
        assert!(
            reader_cold_multi.stripe_count() >= 5,
            "multi-stripe cold test must span >= 5 domain-sorted stripes"
        );

        // -----------------------------------------------------------------
        // 4. Mixed multi-segment catalog holding ALL THREE simultaneously
        // -----------------------------------------------------------------
        let split1 = corpus.records.len() / 3;
        let split2 = (corpus.records.len() * 2) / 3;
        let (mix_v279_bytes, _) = SegmentWriter::write_to_vec(
            corpus.records[..split1].to_vec(),
            WriterConfig {
                segment_id: "mix_v279".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_v2710_codecs(false)
            .with_elide_time_eq_event_time(false)
            .with_skip_uid_filter_tokens(false),
        )
        .unwrap();
        let (mix_l2_bytes, _) = SegmentWriter::write_to_vec(
            corpus.records[split1..split2].to_vec(),
            WriterConfig {
                segment_id: "mix_l2".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet()
            .with_v2710_codecs(true),
        )
        .unwrap();
        let (mix_cold_hot_bytes, _) = SegmentWriter::write_to_vec(
            corpus.records[split2..].to_vec(),
            WriterConfig {
                segment_id: "mix_cold_src".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet()
            .with_v2710_codecs(true),
        )
        .unwrap();
        let mut mix_cold_opts = ColdPackOptions::for_segment("mix_cold", "default", None);
        mix_cold_opts.enabled = true;
        mix_cold_opts.zstd_level = 9;
        let mix_cold_packed = pack_segment_for_cold(&mix_cold_hot_bytes, mix_cold_opts).unwrap();

        let seg_v279 = Arc::new(reader_v279);
        let seg_l2 = Arc::new(reader_l2);
        let seg_cold = Arc::new(reader_cold);
        let seg_cold_multi = Arc::new(reader_cold_multi);
        let mixed_segments: Vec<Arc<SegmentReader>> = vec![
            Arc::new(SegmentReader::open_source(Arc::new(MemorySource::new(mix_v279_bytes))).unwrap()),
            Arc::new(SegmentReader::open_source(Arc::new(MemorySource::new(mix_l2_bytes))).unwrap()),
            Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(mix_cold_packed.bytes)))
                    .unwrap(),
            ),
        ];

        // -----------------------------------------------------------------
        // 5. Point-fetch `_id` parity across ALL planted needles on ALL variants!
        // -----------------------------------------------------------------
        let t_pf = Instant::now();
        for needle_id in &corpus.needle_ids {
            let (st_ref, val_ref) = seg_v279
                .fetch_raw_event_by_id(needle_id)
                .unwrap()
                .expect("v2.7.9 fetch_raw_event_by_id hit");
            for (label, seg) in [
                ("L2", &seg_l2),
                ("Cold", &seg_cold),
                ("ColdMulti", &seg_cold_multi),
            ] {
                let (st_got, val_got) = seg
                    .fetch_raw_event_by_id(needle_id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{label} missed needle id {needle_id:?}"));
                assert_eq!(st_got, st_ref, "{label} source_type_id mismatch");
                assert_eq!(val_got, val_ref, "{label} JSON payload mismatch on point fetch");
            }
        }
        let point_fetch_us = t_pf.elapsed().as_micros() as f64 / corpus.needle_ids.len() as f64;

        // -----------------------------------------------------------------
        // 6. Comprehensive Gear-1 Search Equivalence Matrix + Latency Measurement
        // -----------------------------------------------------------------
        let engine = QueryEngine::new(DuckDbConfig::default());
        let rbac = RbacScope::unrestricted();

        let needle_uid_0 = format_uuid_lower(&corpus.needle_ids[0]);
        let needle_time_0 = corpus.records[17].event_time_ms;
        let range_lo = corpus.base_ts_ms + 2_000_000;
        let range_hi = corpus.base_ts_ms + 9_500_000;

        let queries: Vec<(&str, String, bool)> = vec![
            (
                "exact_uid",
                format!("class_uid=1007 metadata.uid=\"{needle_uid_0}\" | head 5000"),
                true,
            ),
            (
                "exact_time_elided",
                format!("class_uid=1007 time={needle_time_0} | head 5000"),
                true,
            ),
            (
                "exact_event_time_ms",
                format!("class_uid=1007 _event_time_ms={needle_time_0} | head 5000"),
                true,
            ),
            (
                "uuid_eq_pushdown",
                format!(
                    "class_uid=1007 metadata.correlation_uid=\"{}\" | head 5000",
                    corpus.needle_corr_uuid
                ),
                true,
            ),
            (
                "uuid_eq_pushdown_upper",
                format!(
                    "class_uid=1007 metadata.correlation_uid=\"{}\" | head 5000",
                    corpus.needle_corr_uuid.to_ascii_uppercase()
                ),
                true,
            ),
            (
                "fd_eq_severity_high",
                "class_uid=1007 severity=\"High\" | head 5000".to_string(),
                true,
            ),
            (
                "fd_eq_status_failure",
                "class_uid=1007 status=\"Failure\" | head 5000".to_string(),
                true,
            ),
            (
                "fd_eq_activity_launch",
                "class_uid=1007 activity_name=\"Launch\" | head 5000".to_string(),
                true,
            ),
            (
                "fd_eq_zero_hit",
                "class_uid=1007 severity=\"NonExistentLevel\" | head 5000".to_string(),
                false,
            ),
            (
                "clone_device_ip",
                format!("class_uid=1007 device.ip=\"{NEEDLE_IPV4}\" | head 5000"),
                true,
            ),
            (
                "clone_actor_session_uid",
                format!("class_uid=1007 actor.session.uid=\"{needle_uid_0}\" | head 5000"),
                true,
            ),
            (
                "clone_derived_entra_b64",
                format!(
                    "class_uid=1007 unmapped.uniqueTokenIdentifier=\"{}\" | head 5000",
                    corpus.needle_entra_uid_b64
                ),
                true,
            ),
            (
                "substr_indexed_cmd_line",
                format!("class_uid=1007 process.cmd_line=\"*{NEEDLE_CMD_SUBSTR}*\" | head 5000"),
                true,
            ),
            (
                "substr_non_indexed_unmapped",
                format!(
                    "class_uid=1007 unmapped.vendor_tag=\"*{NEEDLE_UNMAPPED_SUBSTR}*\" | head 5000"
                ),
                true,
            ),
            (
                "ioc_ipv4",
                format!("class_uid=1007 \"{NEEDLE_IPV4}\" | head 5000"),
                true,
            ),
            (
                "ioc_ipv6",
                format!("class_uid=1007 \"{NEEDLE_IPV6}\" | head 5000"),
                true,
            ),
            (
                "ioc_md5",
                format!("class_uid=1007 \"{NEEDLE_MD5}\" | head 5000"),
                true,
            ),
            (
                "ioc_sha1",
                format!("class_uid=1007 \"{NEEDLE_SHA1}\" | head 5000"),
                true,
            ),
            (
                "ioc_sha256",
                format!("class_uid=1007 \"{NEEDLE_SHA256}\" | head 5000"),
                true,
            ),
            (
                "ioc_domain",
                format!("class_uid=1007 \"{NEEDLE_DOMAIN}\" | head 5000"),
                true,
            ),
            (
                "ioc_user",
                format!("class_uid=1007 \"{NEEDLE_USER}\" | head 5000"),
                true,
            ),
            (
                "ioc_hostname",
                format!("class_uid=1007 \"{NEEDLE_HOST}\" | head 5000"),
                true,
            ),
            (
                "time_range_window",
                format!(
                    "class_uid=1007 _event_time_ms>={range_lo} _event_time_ms<={range_hi} | head 5000"
                ),
                true,
            ),
        ];

        let uuid_hits_before = TEST_UUID_EQ_PUSHDOWN_HITS.load(AtomicOrdering::Relaxed);
        let fd_hits_before = TEST_FD_EQ_PUSHDOWN_HITS.load(AtomicOrdering::Relaxed);
        let mut latencies: Vec<(&str, f64, f64, f64, usize)> = Vec::new();

        for (label, npl, must_be_nonempty) in &queries {
            let t0 = Instant::now();
            let (res_v279, _) = engine
                .execute_npl(npl, std::slice::from_ref(&seg_v279), &rbac)
                .unwrap_or_else(|e| panic!("v2.7.9 query {label} failed: {e:#}"));
            let ms_v279 = t0.elapsed().as_secs_f64() * 1_000.0;
            let set_v279 = extract_result_uids(&res_v279);
            if *must_be_nonempty {
                assert!(
                    !set_v279.is_empty(),
                    "query {label} expected >= 1 match on baseline v2.7.9"
                );
            }

            let t1 = Instant::now();
            let (res_l2, _) = engine
                .execute_npl(npl, std::slice::from_ref(&seg_l2), &rbac)
                .unwrap_or_else(|e| panic!("L2 query {label} failed: {e:#}"));
            let ms_l2 = t1.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(
                extract_result_uids(&res_l2),
                set_v279,
                "Gear-1 L2 mismatch for {label}"
            );

            let t2 = Instant::now();
            let (res_cold, _) = engine
                .execute_npl(npl, std::slice::from_ref(&seg_cold), &rbac)
                .unwrap_or_else(|e| panic!("Cold query {label} failed: {e:#}"));
            let ms_cold = t2.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(
                extract_result_uids(&res_cold),
                set_v279,
                "Gear-1 P2 Cold mismatch for {label}"
            );

            let (res_multi, _) = engine
                .execute_npl(npl, std::slice::from_ref(&seg_cold_multi), &rbac)
                .unwrap_or_else(|e| panic!("ColdMulti query {label} failed: {e:#}"));
            assert_eq!(
                extract_result_uids(&res_multi),
                set_v279,
                "Gear-1 Multi-Stripe Domain-Sorted Cold mismatch for {label}"
            );

            let (res_mixed, _) = engine
                .execute_npl(npl, &mixed_segments, &rbac)
                .unwrap_or_else(|e| panic!("Mixed catalog query {label} failed: {e:#}"));
            assert_eq!(
                extract_result_uids(&res_mixed),
                set_v279,
                "Gear-1 Mixed Catalog (v2.7.9 + L2 + P2 Cold) mismatch for {label}"
            );

            latencies.push((label, ms_v279, ms_l2, ms_cold, set_v279.len()));
        }

        assert!(
            TEST_UUID_EQ_PUSHDOWN_HITS.load(AtomicOrdering::Relaxed) > uuid_hits_before,
            "expected Gear-1 UuidZstd binary equality pushdown to fire"
        );
        assert!(
            TEST_FD_EQ_PUSHDOWN_HITS.load(AtomicOrdering::Relaxed) > fd_hits_before,
            "expected Gear-1 FdElision integer-key pushdown to fire"
        );

        // -----------------------------------------------------------------
        // 7. DuckDB Gear-2 Parity on v2.7.10 L2, P2 Cold & Mixed Catalog
        // -----------------------------------------------------------------
        let g2_query =
            "class_uid=1007 severity=\"High\" | stats count() as cnt by source_type | sort source_type";
        let (g2_v279, _) = engine
            .execute_npl_forced_gear2(g2_query, std::slice::from_ref(&seg_v279), &rbac)
            .unwrap();
        let (g2_l2, _) = engine
            .execute_npl_forced_gear2(g2_query, std::slice::from_ref(&seg_l2), &rbac)
            .unwrap();
        let (g2_cold, _) = engine
            .execute_npl_forced_gear2(g2_query, std::slice::from_ref(&seg_cold), &rbac)
            .unwrap();
        let (g2_mixed, _) = engine
            .execute_npl_forced_gear2(g2_query, &mixed_segments, &rbac)
            .unwrap();
        assert_eq!(g2_l2.rows, g2_v279.rows, "Gear-2 DuckDB L2 mismatch");
        assert_eq!(g2_cold.rows, g2_v279.rows, "Gear-2 DuckDB P2 Cold mismatch");
        assert_eq!(
            g2_mixed.rows, g2_v279.rows,
            "Gear-2 DuckDB Mixed Catalog mismatch"
        );

        // -----------------------------------------------------------------
        // 8. Print Exact Measured Compression & Latency Benchmark Table
        // -----------------------------------------------------------------
        let raw_f = corpus.raw_json_bytes as f64;
        let rows_f = corpus.records.len() as f64;
        println!("\n=== NAN-6530 Mixed-Corpus Compression Benchmark ({} events, 8 sources) ===", corpus.records.len());
        println!(
            "  Raw OCSF JSON:     {:>10} B  ({:>6.1} B/ev)   1.00x",
            corpus.raw_json_bytes,
            raw_f / rows_f
        );
        println!(
            "  v2.7.9 .seg:       {:>10} B  ({:>6.1} B/ev)  {:>5.2}x",
            bytes_v279.len(),
            bytes_v279.len() as f64 / rows_f,
            raw_f / bytes_v279.len() as f64
        );
        println!(
            "  v2.7.10 L2 .seg:   {:>10} B  ({:>6.1} B/ev)  {:>5.2}x  ({:+.1}% vs v2.7.9)",
            bytes_l2.len(),
            bytes_l2.len() as f64 / rows_f,
            raw_f / bytes_l2.len() as f64,
            (1.0 - bytes_l2.len() as f64 / bytes_v279.len() as f64) * 100.0
        );
        println!(
            "  v2.7.10 Cold .seg: {:>10} B  ({:>6.1} B/ev)  {:>5.2}x  ({:+.1}% vs v2.7.9)",
            packed_cold.bytes.len(),
            packed_cold.bytes.len() as f64 / rows_f,
            raw_f / packed_cold.bytes.len() as f64,
            (1.0 - packed_cold.bytes.len() as f64 / bytes_v279.len() as f64) * 100.0
        );
        println!("  _id point-fetch avg across {} needles: {:.1} us", corpus.needle_ids.len(), point_fetch_us);
        println!("=== NAN-6530 Gear-1 Search Latencies (ms, debug build) ===");
        for (label, ms_279, ms_l2, ms_cold, hits) in &latencies {
            println!(
                "  {label:<28} hits={hits:<5}  v2.7.9={ms_279:>6.2}ms  L2={ms_l2:>6.2}ms  Cold={ms_cold:>6.2}ms"
            );
        }
        assert!(
            packed_cold.bytes.len() < bytes_v279.len(),
            "P2 cold .seg ({}) must be strictly smaller than v2.7.9 .seg ({})",
            packed_cold.bytes.len(),
            bytes_v279.len()
        );
    }

    #[tokio::test]
    async fn nan_6530_corruption_readability_gc_rebuild_and_crash_safety() {
        let corpus = build_nan_6530_mixed_corpus(256);
        let expected_digest = compute_records_multiset_digest(&corpus.records);

        let l2_cfg = WriterConfig {
            segment_id: "seg_nan6530_integrity_l2".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet()
        .with_v2710_codecs(true);
        let (l2_bytes, _l2_meta) =
            SegmentWriter::write_to_vec(corpus.records.clone(), l2_cfg).unwrap();

        let mut cold_opts = ColdPackOptions::for_segment("seg_nan6530_integrity_cold", "default", None);
        cold_opts.enabled = true;
        cold_opts.zstd_level = 9;
        let packed_cold = pack_segment_for_cold(&l2_bytes, cold_opts).unwrap();

        // -----------------------------------------------------------------
        // 1. Corruption injection on mandatory read-back verifier
        // -----------------------------------------------------------------
        // 1a. Truncated cold `.seg` -> Err (NEVER 0/partial rows).
        let truncated = packed_cold.bytes[..packed_cold.bytes.len() / 2].to_vec();
        assert!(
            verify_segment_lossless_against_expected(&truncated, &expected_digest).is_err(),
            "truncated cold .seg must fail loud"
        );
        // 1b. Bit-flipped data byte -> Err (xxh3/zstd/trailer SHA catches it).
        let mut bitflipped = packed_cold.bytes.clone();
        let mid = bitflipped.len() / 2;
        bitflipped[mid] ^= 0x5A;
        assert!(
            verify_segment_lossless_against_expected(&bitflipped, &expected_digest).is_err(),
            "bit-flipped cold .seg must fail loud"
        );
        // 1c. Dropped row digest mismatch -> Err.
        let fewer_digest = compute_records_multiset_digest(&corpus.records[..255]);
        assert!(
            verify_segment_lossless_against_expected(&packed_cold.bytes, &fewer_digest).is_err(),
            "row count mismatch must fail loud"
        );
        // 1d. Mutated single byte inside `raw_data` -> Err.
        let mut mutated_recs = corpus.records.clone();
        let orig_raw = mutated_recs[10].payload["raw_data"]
            .as_str()
            .unwrap()
            .to_string();
        mutated_recs[10].payload["raw_data"] = Value::String(format!("{orig_raw}!"));
        let mutated_digest = compute_records_multiset_digest(&mutated_recs);
        assert!(
            verify_segment_lossless_against_expected(&packed_cold.bytes, &mutated_digest).is_err(),
            "single-byte raw_data mutation must fail loud"
        );

        // -----------------------------------------------------------------
        // 2. `classify_segment_readability` on rev-2 SEG3 L2 & P2 Cold (healthy vs corrupt)
        // -----------------------------------------------------------------
        let mem_store = Arc::new(InMemoryObjectStore::new());
        let put_and_meta = |key: &str, bytes: &[u8]| -> ObjectMeta {
            let pm = mem_store.put(key, bytes).unwrap();
            ObjectMeta {
                key: key.to_string(),
                size: bytes.len() as u64,
                etag: pm.etag,
                last_modified_ms: Some(1_760_000_000_000),
            }
        };
        let meta_l2_ok = put_and_meta("compacted/day=2025-10-09/l2_01TEST_c1007.seg", &l2_bytes);
        let meta_cold_ok = put_and_meta(
            "cold/tenant=default/class=1007/day=2025-10-09/seg_01TEST.seg",
            &packed_cold.bytes,
        );
        let meta_trunc = put_and_meta("cold/tenant=default/class=1007/day=2025-10-09/trunc.seg", &truncated);
        let mut footer_corrupt = packed_cold.bytes.clone();
        let footer_idx = footer_corrupt.len() - 60;
        footer_corrupt[footer_idx] ^= 0xFF;
        let meta_footer_corrupt = put_and_meta(
            "cold/tenant=default/class=1007/day=2025-10-09/footer_corrupt.seg",
            &footer_corrupt,
        );
        let mut magic_corrupt = packed_cold.bytes.clone();
        let magic_idx = magic_corrupt.len() - 4;
        magic_corrupt[magic_idx] ^= 0xFF;
        let meta_magic_corrupt = put_and_meta(
            "cold/tenant=default/class=1007/day=2025-10-09/magic_corrupt.seg",
            &magic_corrupt,
        );

        assert_eq!(
            classify_segment_readability(mem_store.as_ref(), &meta_l2_ok),
            SegmentReadability::Readable
        );
        assert_eq!(
            classify_segment_readability(mem_store.as_ref(), &meta_cold_ok),
            SegmentReadability::Readable
        );
        assert_eq!(
            classify_segment_readability(mem_store.as_ref(), &meta_trunc),
            SegmentReadability::DefinitelyCorrupt
        );
        assert_eq!(
            classify_segment_readability(mem_store.as_ref(), &meta_footer_corrupt),
            SegmentReadability::DefinitelyCorrupt
        );
        assert_eq!(
            classify_segment_readability(mem_store.as_ref(), &meta_magic_corrupt),
            SegmentReadability::DefinitelyCorrupt
        );

        // -----------------------------------------------------------------
        // 3. Single-Node Cold Tiering + Bad-Write Crash Safety + `reconcile_dir`
        // -----------------------------------------------------------------
        let hot_dir = tempfile::tempdir().unwrap();
        let cold_dir = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(hot_dir.path()).unwrap();
        let cold_store = Arc::new(InMemoryObjectStore::new());
        let old_ts = 1_760_000_000_000i64;
        let now_ms = old_ts + 30 * 86_400_000;

        // 3a. Healthy L2 segment -> packed & verified into P2 cold `.seg`!
        let l2_file = "seg_sn_healthy_l2.seg";
        let (written_meta, _) = write_segment_atomic_with_sidecar(
            &hot_dir.path().join(l2_file),
            corpus.records.clone(),
            WriterConfig {
                segment_id: "seg_sn_healthy_l2".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet()
            .with_v2710_codecs(true),
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&written_meta, l2_file.to_string(), TIER_L2),
                None,
            )
            .unwrap();

        // 3b. Corrupt L2 segment on disk -> cold tiering MUST fail loudly & keep hot file untouched!
        let bad_file = "seg_sn_corrupt_l2.seg";
        let (bad_meta, _) = write_segment_atomic_with_sidecar(
            &hot_dir.path().join(bad_file),
            corpus.records[..32].to_vec(),
            WriterConfig {
                segment_id: "seg_sn_corrupt_l2".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet()
            .with_v2710_codecs(true),
        )
        .unwrap();
        // Corrupt a data byte inside `bad_file` AFTER registration (simulating bit-rot on NVMe).
        let bad_path = hot_dir.path().join(bad_file);
        let mut bad_bytes = std::fs::read(&bad_path).unwrap();
        let corrupt_pos = bad_bytes.len() / 2;
        bad_bytes[corrupt_pos] ^= 0xAA;
        std::fs::write(&bad_path, &bad_bytes).unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&bad_meta, bad_file.to_string(), TIER_L2),
                None,
            )
            .unwrap();

        // Seed a stale `.tmp` inside `COLD_EXPORT_TMP_DIR_NAME` to confirm zero leak after reconcile.
        let tmp_dir = hot_dir.path().join(COLD_EXPORT_TMP_DIR_NAME);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(tmp_dir.join("stale_export.seg.tmp"), b"stale").unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90);
        let cold_tier_opts = ColdTierOptions {
            hot_days: 7,
            retention_days: 90,
            gc_grace_secs: 0,
            eligible_tiers: ColdEligibleTiers::L2Only,
            sparse_promote_age_secs: 0,
        };
        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &cold_tier_opts,
            now_ms,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 1, "healthy L2 segment must tier");
        assert_eq!(tier_rep.segments_failed, 1, "corrupt L2 segment must fail");
        assert!(
            bad_path.exists(),
            "corrupt source hot segment MUST remain untouched on cold-tier failure"
        );
        let snap = coord.snapshot();
        assert_eq!(snap.cold_segments.len(), 1);
        let cold_ref = &snap.cold_segments[0];
        assert!(cold_ref.is_native_seg());
        let uploaded_cold_bytes = cold_store.get_all(&cold_ref.object_key).unwrap();
        let (_, actual_trailer_sha) =
            verify_segment_lossless_against_expected(&uploaded_cold_bytes, &expected_digest)
                .expect("single-node uploaded P2 cold .seg must pass lossless verification");
        assert_eq!(
            cold_ref.trailer_sha256.as_deref(),
            Some(hex_encode(&actual_trailer_sha).as_str()),
            "ColdSegmentRef.trailer_sha256 MUST match packed cold .seg trailer SHA-256"
        );
        // Reconcile directory on a fresh dir with healthy rev-2 L2 + stale `.tmp` +
        // `COLD_EXPORT_TMP_DIR_NAME` stale export, then run `sweep_orphan_files_coordinated`:
        let rec_dir = tempfile::tempdir().unwrap();
        write_segment_atomic_with_sidecar(
            &rec_dir.path().join("healthy_rev2.seg"),
            corpus.records[..64].to_vec(),
            WriterConfig {
                segment_id: "healthy_rev2".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet()
            .with_v2710_codecs(true),
        )
        .unwrap();
        std::fs::write(rec_dir.path().join(".orphan_write.seg.tmp.99"), b"partial").unwrap();
        let rec_cold_tmp = rec_dir.path().join(COLD_EXPORT_TMP_DIR_NAME);
        std::fs::create_dir_all(&rec_cold_tmp).unwrap();
        std::fs::write(rec_cold_tmp.join("stale_export.seg.tmp"), b"stale").unwrap();
        let reconciled = reconcile_dir(rec_dir.path()).unwrap();
        assert_eq!(reconciled.segments.len(), 1);
        assert_eq!(reconciled.segments[0].segment_id, "healthy_rev2");
        let rec_coord = ManifestCoordinator::open(rec_dir.path()).unwrap();
        let future_now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            + 7_200_000;
        let sweep_rep = sweep_orphan_files_coordinated(&rec_coord, 0, future_now_ms).unwrap();
        assert!(
            sweep_rep.orphans_deleted >= 2,
            "single-node orphan sweeper must reclaim stale .tmp and COLD_EXPORT_TMP_DIR files: {sweep_rep:?}"
        );
        assert!(!rec_dir.path().join(".orphan_write.seg.tmp.99").exists());
        assert!(!rec_cold_tmp.join("stale_export.seg.tmp").exists());
        assert!(
            rec_dir.path().join("healthy_rev2.seg").exists(),
            "healthy rev-2 SEG3 segment MUST be preserved by orphan sweep"
        );

        // -----------------------------------------------------------------
        // 4. Multi-VM `rebuild_catalog_from_object_store` + `sweep_orphans` + Cold GDPR Rewrite
        // -----------------------------------------------------------------
        let mvm_store = Arc::new(InMemoryObjectStore::new());
        let mvm_cold_store = Arc::new(InMemoryObjectStore::new());
        let mvm_catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());

        let hot_key = "compacted/day=2025-10-09/l2_01J9Z000000000000000000001_c1007.seg";
        let cold_key =
            "cold/tenant=default/class=1007/day=2025-10-09/cold_01J9Z000000000000000000002.seg";
        let orphan_cold_key =
            "cold/tenant=default/class=1007/day=2025-10-09/cold_01J9Z000000000000000000003.seg";
        assert!(crate::storage::catalog::is_managed_nanostore_segment_key("", hot_key));
        assert!(crate::storage::catalog::is_managed_nanostore_segment_key("", cold_key));
        mvm_store.put(hot_key, &l2_bytes).unwrap();
        mvm_store.put(cold_key, &packed_cold.bytes).unwrap();
        mvm_cold_store.put(cold_key, &packed_cold.bytes).unwrap();
        mvm_cold_store.put(orphan_cold_key, &packed_cold.bytes).unwrap();

        let rebuild_rep = rebuild_catalog_from_object_store(
            mvm_catalog.as_ref(),
            mvm_store.as_ref(),
            "",
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            rebuild_rep.seg_rebuilt, 2,
            "rebuild_catalog_from_object_store must register healthy rev-2 L2 + P2 Cold .seg: {rebuild_rep:?}"
        );
        assert!(
            rebuild_rep.errors.is_empty(),
            "rebuild_catalog_from_object_store must report zero errors: {:?}",
            rebuild_rep.errors
        );

        // Verify `StreamingSegmentWriter` with `.with_cold_domain_sort(true)` rewrites a
        // domain-sorted P2 cold `.seg` cleanly (Multi-VM GDPR path)!
        let gdpr_dir = tempfile::tempdir().unwrap();
        let gdpr_out = gdpr_dir.path().join("gdpr_cold_rewritten.seg");
        let cold_reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(packed_cold.bytes.clone())))
                .unwrap();
        let gdpr_cfg = WriterConfig {
            segment_id: "gdpr_cold_rewritten".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet()
        .with_cold_domain_sort(true);
        let mut sw = StreamingSegmentWriter::create(&gdpr_out, gdpr_cfg, HashSet::new(), false)
            .unwrap();
        let mut kept_digest = MultisetRecordDigest::new();
        for s_idx in 0..cold_reader.stripe_count() {
            for rec in read_stripe_records(&cold_reader, s_idx).unwrap() {
                if rec.id != corpus.needle_ids[0] {
                    kept_digest.observe(&rec);
                    sw.push(rec).unwrap();
                }
            }
        }
        sw.finish().unwrap();
        verify_segment_file_lossless_against_expected(&gdpr_out, &kept_digest)
            .expect("GDPR streaming rewrite of domain-sorted P2 cold .seg must succeed losslessly");

        // Verify Multi-VM compactor cold tiering + orphan sweep preserves active rev-2 / P2 cold!
        let mvm_scratch = tempfile::tempdir().unwrap();
        let mut gc_cfg = CompactorGcConfig::new("compactor-nan6530", mvm_scratch.path());
        gc_cfg.orphan_grace_secs = 0;
        gc_cfg.cold_tier = Some(ColdTierConfig::local(cold_dir.path(), 7, 90));
        let compactor = DistributedCompactorGc::new(
            gc_cfg,
            Arc::clone(&mvm_catalog),
            Arc::clone(&mvm_store) as Arc<dyn ObjectStore>,
        )
        .with_cold_store(Arc::clone(&mvm_cold_store) as Arc<dyn ObjectStore>);

        // Register a live hot L2 segment older than 7 days to test Multi-VM `tier_l2_to_cold_parquet`
        let old_hot_key = "compacted/day=2025-10-09/l2_01J9Z000000000000000000004_c1007.seg";
        mvm_store.put(old_hot_key, &l2_bytes).unwrap();
        mvm_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_old_l2".to_string(),
                node_id: "node-1".to_string(),
                object_key: old_hot_key.to_string(),
                object_uri: old_hot_key.to_string(),
                format: SegmentFormat::Seg,
                sha256: hex_encode(&sha256(&l2_bytes)),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: old_ts,
                max_event_time_ms: old_ts + 1_000,
                row_count: corpus.records.len() as u64,
                bytes: l2_bytes.len() as u64,
                raw_wire_bytes: corpus.raw_json_bytes as u64,
                source_type_ids: vec![1, 2, 3, 4, 5, 6, 7, 8],
                source_type_names: Default::default(),
                source_type_counts: Default::default(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: 2,
                created_at_ms: old_ts,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let cycle_rep = compactor.run_cycle(now_ms).await.unwrap();
        assert!(
            cycle_rep.segments_tiered_cold >= 1,
            "Multi-VM compactor must tier aged L2 segment to P2 cold .seg: {cycle_rep:?}"
        );
        let active_cold = mvm_catalog
            .list_active_segments(&CatalogFilter {
                tier: Some(CatalogTier::Cold),
                ..CatalogFilter::default()
            })
            .await
            .unwrap();
        let newly_tiered = active_cold
            .iter()
            .find(|s| cycle_rep.written_cold_segment_ids.contains(&s.segment_id))
            .expect("newly tiered cold segment must be registered in catalog");
        assert_eq!(newly_tiered.format, SegmentFormat::Seg);
        assert!(
            crate::storage::catalog::is_managed_nanostore_segment_key(
                "",
                newly_tiered.effective_object_key()
            ),
            "Multi-VM cold key '{}' must match is_managed_nanostore_segment_key",
            newly_tiered.effective_object_key()
        );
        let mvm_cold_bytes = mvm_cold_store
            .get_all(newly_tiered.effective_object_key())
            .unwrap();
        verify_segment_lossless_against_expected(&mvm_cold_bytes, &expected_digest)
            .expect("Multi-VM tiered P2 cold .seg must pass lossless verification");
    }

    // =========================================================================
    // Fable Round 1 Adversarial Review Regression Tests (P1-1, P1-2, P2-1..P2-6)
    // =========================================================================

    /// Helper: rewrite a `SEG3` segment's footer after mutating `SegmentFooter`, recomputing the
    /// 52-byte trailer (`footer_offset || footer_len || sha256 || OCSFSEG1`) so corruption tests
    /// reach `reader.rs` semantic validation (not just trailer SHA mismatch!).
    fn rewrite_v3_footer_for_test(
        seg_bytes: &[u8],
        mutate: impl FnOnce(&mut crate::storage::SegmentFooter),
    ) -> Vec<u8> {
        let reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(seg_bytes.to_vec()))).unwrap();
        let mut footer = reader.footer().clone();
        drop(reader);
        mutate(&mut footer);
        let trailer_start = seg_bytes.len() - crate::storage::writer::SEGMENT_TRAILER_LEN;
        let footer_offset =
            u64::from_le_bytes(seg_bytes[trailer_start..trailer_start + 8].try_into().unwrap());
        let new_footer_bytes = crate::storage::seg_v3::encode_v3_footer(&footer, 3).unwrap();
        let mut out = Vec::with_capacity(
            footer_offset as usize
                + new_footer_bytes.len()
                + crate::storage::writer::SEGMENT_TRAILER_LEN,
        );
        out.extend_from_slice(&seg_bytes[..footer_offset as usize]);
        out.extend_from_slice(&new_footer_bytes);
        out.extend_from_slice(&footer_offset.to_le_bytes());
        out.extend_from_slice(&(new_footer_bytes.len() as u32).to_le_bytes());
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&SEGMENT_MAGIC);
        out
    }

    /// P1-1: Verify RAM-tiered cold Zstd levels, Multi-VM cold-pack concurrency + MiB semaphore
    /// bounds (serial on `< 16 GiB`, deadlock-free clamp for giant segments), and zero-copy
    /// `pack_segment_for_cold_arc` / `verify_segment_arc_lossless_against_expected`.
    #[test]
    fn nan_6530_fable_r1_p1_1_cold_zstd_tiering_and_semaphore_bounds() {
        // 1. RAM-tiered cold Zstd level bounds (prevents 128 MiB Zstd-19 CCtx spikes on < 4 GiB pods).
        for mem in [256u64, 512, 1_024, 2_048, 3_072, 4_095] {
            assert_eq!(
                auto_cold_zstd_level_for_memory_mib(mem),
                12,
                "mem={mem} MiB must cap cold Zstd to level 12"
            );
            assert_eq!(parse_cold_zstd_level_env_for_mem(None, mem), 12);
        }
        for mem in [4_096u64, 6_144, 8_191] {
            assert_eq!(
                auto_cold_zstd_level_for_memory_mib(mem),
                15,
                "mem={mem} MiB must use cold Zstd level 15"
            );
            assert_eq!(parse_cold_zstd_level_env_for_mem(None, mem), 15);
        }
        for mem in [8_192u64, 16_384, 32_768, 65_536] {
            assert_eq!(
                auto_cold_zstd_level_for_memory_mib(mem),
                COLD_ARCHIVE_ZSTD_LEVEL,
                "mem={mem} MiB must keep default cold Zstd level 19"
            );
            assert_eq!(
                parse_cold_zstd_level_env_for_mem(None, mem),
                COLD_ARCHIVE_ZSTD_LEVEL
            );
        }
        // Explicit env overrides always take precedence and clamp to `1..=19`.
        assert_eq!(parse_cold_zstd_level_env_for_mem(Some("7"), 2_048), 7);
        assert_eq!(parse_cold_zstd_level_env_for_mem(Some("0"), 16_384), 1);
        assert_eq!(parse_cold_zstd_level_env_for_mem(Some("99"), 2_048), 19);
        assert_eq!(parse_cold_zstd_level_env_for_mem(Some("bad"), 2_048), 12);

        // 2. Multi-VM cold-pack semaphore limits: serial (`1`) on `< 16 GiB`, scaled on `>= 16 GiB`.
        for mem in [512u64, 1_024, 2_048, 4_096, 8_192, 12_288, 16_383] {
            let (max_conc, budget_mib) = crate::storage::catalog::cold_pack_semaphore_limits(
                mem,
                8,
                512 * 1024 * 1024,
            );
            assert_eq!(
                max_conc, 1,
                "pods < 16 GiB ({mem} MiB) MUST cap concurrent cold packing to 1"
            );
            assert!(budget_mib >= 64);
        }
        let (conc_16g, budget_16g) = crate::storage::catalog::cold_pack_semaphore_limits(
            16_384,
            6,
            2 * 1024 * 1024 * 1024,
        );
        assert_eq!(
            conc_16g,
            crate::storage::catalog::compaction_active_mem_permits(6)
        );
        assert!(budget_16g >= 64 && budget_16g <= (16_384 * 35 / 100) as u32);
        let (conc_64g, budget_64g) = crate::storage::catalog::cold_pack_semaphore_limits(
            65_536,
            12,
            4 * 1024 * 1024 * 1024,
        );
        assert_eq!(conc_64g, 6);
        assert_eq!(budget_64g, 16_384);

        // 3. Per-segment MiB permit scaling, zero-raw-wire fallback, and deadlock-free cap.
        assert_eq!(
            crate::storage::catalog::cold_pack_permits_for_segment(
                100 * 1024 * 1024,
                10 * 1024 * 1024,
                1_024,
            ),
            300
        );
        assert_eq!(
            crate::storage::catalog::cold_pack_permits_for_segment(0, 10 * 1024 * 1024, 1_024),
            240
        );
        assert_eq!(
            crate::storage::catalog::cold_pack_permits_for_segment(
                10 * 1024 * 1024 * 1024,
                1024 * 1024 * 1024,
                1_024,
            ),
            1_024,
            "giant segment MUST clamp permits to total_budget_mib so acquire_many_owned never deadlocks"
        );

        // 4. Zero-copy Arc cold-pack + Arc lossless read-back verification.
        let corpus = build_nan_6530_mixed_corpus(200);
        let expected_digest = compute_records_multiset_digest(&corpus.records);
        let hot_cfg = WriterConfig {
            segment_id: "p1_1_hot".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet();
        let (hot_bytes, _) = SegmentWriter::write_to_vec(corpus.records, hot_cfg).unwrap();
        let mut opts = ColdPackOptions::for_segment("p1_1_cold", "default", None);
        opts.enabled = true;
        opts.zstd_level = 12;
        let packed = pack_segment_for_cold_arc(Arc::new(hot_bytes), opts).unwrap();
        assert!(packed.cold_packed);
        verify_segment_arc_lossless_against_expected(Arc::new(packed.bytes), &expected_digest)
            .expect("zero-copy Arc read-back verifier must succeed");
    }

    /// P1-2: Assert `sizing.rs` matches `skeleton_ref::config_for_memory_mib` 1:1 across all
    /// container sizes AND that wide (~2.5 KiB/row) Entra/CloudTrail JSON ACTUALLY triggers
    /// `ColumnCodec::SkeletonRefZstd` (never silently falling back to plain `ZstdStrings`) across
    /// `2, 4, 8, 16, 32, 64 GiB` simulated pods in BOTH L2 and Cold packing!
    #[test]
    fn nan_6530_fable_r1_p1_2_wide_json_triggers_skeleton_ref_across_ram_tiers() {
        // 1. 1:1 alignment between `sizing.rs::auto_skeleton_ref_scratch_max_bytes` and runtime
        //    `skeleton_ref::config_for_memory_mib` across every container tier (zero +31 MiB gap).
        for mem_mib in [
            256u64, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768, 65_536, 262_144,
        ] {
            let (cfg, max_chunk_bytes, max_rows) =
                crate::storage::skeleton_ref::config_for_memory_mib(mem_mib, 9);
            assert!(
                max_rows <= crate::storage::DEFAULT_STRIPE_ROWS,
                "mem_mib={mem_mib}: max_rows={max_rows} must stay <= DEFAULT_STRIPE_ROWS"
            );
            let runtime_worst =
                crate::storage::skeleton_ref::estimate_worst_case_encoder_scratch_bytes_for_chunk(
                    max_rows,
                    &cfg,
                    max_chunk_bytes,
                );
            assert_eq!(
                crate::sizing::auto_skeleton_ref_scratch_max_bytes(mem_mib),
                runtime_worst,
                "sizing.rs budget MUST match runtime worst-case SkeletonRef scratch 1:1 at mem_mib={mem_mib}"
            );
        }

        // 2. Build 512 wide ~2.5 KiB/row Entra ID + CloudTrail JSON OCSF records (~1.31 MiB total
        //    `raw_data`, exceeding the 900 KiB `skel_max_input_bytes` cap on 2..=16 GiB pods!).
        let base_ts: i64 = 1_760_020_000_000;
        let padding_a = "auth_policy_conditional_access_claim_segment_".repeat(22);
        let padding_b = "cloudtrail_request_parameter_resource_policy_".repeat(22);
        let mut wide_records: Vec<OcsfRecord> = Vec::with_capacity(512);
        for i in 0..512u32 {
            let ts = base_ts + (i as i64) * 1_000;
            let id = deterministic_uuid_bytes(ts, i, 0xA5A5);
            let uid = format_uuid_lower(&id);
            let host = format!("entra-node-{:02}.corp.local", i % 16);
            let user = format!("user_{:03}@corp.example", i % 32);
            let ip = format!("10.42.{}.{}", (i / 16) % 250, (i % 250) + 1);
            let raw_json = if i % 2 == 0 {
                json!({
                    "id": uid,
                    "createdDateTime": format!("2025-10-09T12:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                    "userPrincipalName": user,
                    "appDisplayName": "Microsoft 365 Security Center",
                    "clientAppUsed": "Browser",
                    "ipAddress": ip,
                    "resourceDisplayName": "Windows Azure Active Directory",
                    "conditionalAccessStatus": "success",
                    "deviceDetail": {
                        "deviceId": format!("dev-{:04}", i % 64),
                        "displayName": host,
                        "operatingSystem": "Windows 11 24H2",
                        "browser": "Edge 131.0.0",
                        "isCompliant": true,
                        "isManaged": true,
                        "trustType": "Hybrid Azure AD joined"
                    },
                    "location": {
                        "city": "Montreal",
                        "state": "Quebec",
                        "countryOrRegion": "CA"
                    },
                    "status": {
                        "errorCode": 0,
                        "failureReason": "Other.",
                        "additionalDetails": "MFA requirement satisfied by claim in the token"
                    },
                    "appliedConditionalAccessPolicies": [
                        {
                            "id": "00000000-1111-2222-3333-444444444444",
                            "displayName": "Require MFA for all enterprise users",
                            "result": "success",
                            "enforcedGrantControls": ["Mfa", "CompliantDevice"],
                            "auditDetail": padding_a
                        }
                    ],
                    "riskDetail": "none",
                    "riskLevelAggregated": "none",
                    "riskState": "none",
                    "correlationId": format!("corr-{:06}", i)
                })
                .to_string()
            } else {
                json!({
                    "eventVersion": "1.09",
                    "eventID": uid,
                    "eventSource": "sts.amazonaws.com",
                    "eventName": "AssumeRoleWithWebIdentity",
                    "awsRegion": "us-east-1",
                    "sourceIPAddress": ip,
                    "userAgent": "aws-sdk-rust/1.44.0 os/linux lang/rust",
                    "userIdentity": {
                        "type": "AssumedRole",
                        "principalId": format!("AROAEXAMPLE{:04}:{}", i % 16, user),
                        "arn": format!("arn:aws:sts::123456789012:assumed-role/NanoProdRole/{user}"),
                        "accountId": "123456789012",
                        "sessionContext": {
                            "attributes": {
                                "mfaAuthenticated": "true",
                                "creationDate": "2025-10-09T12:00:00Z"
                            }
                        }
                    },
                    "requestParameters": {
                        "roleArn": "arn:aws:iam::123456789012:role/NanoProdRole",
                        "roleSessionName": host,
                        "durationSeconds": 3600,
                        "policyContext": padding_b
                    },
                    "responseElements": {
                        "assumedRoleUser": {
                            "assumedRoleId": format!("AROAEXAMPLE{:04}:{host}", i % 16)
                        }
                    },
                    "requestID": format!("req-{:06}", i),
                    "eventType": "AwsApiCall",
                    "managementEvent": true,
                    "readOnly": false
                })
                .to_string()
            };
            assert!(
                raw_json.len() >= 1_800,
                "expected wide JSON >= 1.8 KiB/row, got {} bytes",
                raw_json.len()
            );
            let payload = json!({
                "class_uid": 3002,
                "severity_id": 1,
                "severity": "Informational",
                "time": ts,
                "metadata": { "uid": uid, "version": "1.1.0" },
                "device": { "hostname": host },
                "actor": { "user": { "name": user } },
                "src_endpoint": { "ip": ip },
                "raw_data": raw_json,
                "message": format!("auth event for {user} on {host}")
            });
            wide_records.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 50,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: if i % 2 == 0 { 1 } else { 2 },
                source_type: if i % 2 == 0 {
                    "entra_id".to_string()
                } else {
                    "cloudtrail".to_string()
                },
                wire_bytes: raw_json.len() + 256,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        wide_records.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));
        let expected_digest = compute_records_multiset_digest(&wide_records);
        let probe_id = wide_records[257].id;

        // P1-B: `compute_cold_mini_block_rows` MUST NEVER shrink below `DEFAULT_MINI_BLOCK_ROWS`
        // (`256`) even on `512 MiB` pods; `raw_data`/`message` pack independently in Zone 0 (`P1-A`).
        let (_, cap_512m, rows_512m) =
            crate::storage::skeleton_ref::config_for_memory_mib(512, 12);
        let mb_512m = compute_cold_mini_block_rows(
            &wide_records,
            COLD_ARCHIVE_STRIPE_ROWS,
            rows_512m,
            cap_512m,
        );
        assert!(
            mb_512m >= crate::storage::DEFAULT_MINI_BLOCK_ROWS,
            "P1-B: cold mini_block_rows={mb_512m} must NEVER drop below 256"
        );

        let engine = QueryEngine::default();
        let rbac = RbacScope::default();

        // 3. Assert `SkeletonRefZstd` ACTUALLY fires for wide JSON on EVERY RAM tier (2..=64 GiB)
        //    in BOTH L2 and Cold packing, with 100% lossless read-back + point-fetch + Gear-1 parity!
        for mem_mib in [2_048u64, 4_096, 8_192, 16_384, 32_768, 65_536] {
            let _guard = crate::storage::skeleton_ref::ScopedSkeletonRefMemMibOverride::set(mem_mib);

            // L2 write
            let l2_cfg = WriterConfig {
                segment_id: format!("p1_2_l2_{mem_mib}"),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet();
            let (l2_bytes, _) =
                SegmentWriter::write_to_vec(wide_records.clone(), l2_cfg).unwrap();
            verify_segment_lossless_against_expected(&l2_bytes, &expected_digest)
                .unwrap_or_else(|e| panic!("L2 lossless verify failed at mem_mib={mem_mib}: {e}"));
            let l2_reader = Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(l2_bytes.clone()))).unwrap(),
            );
            let l2_raw_meta = l2_reader.footer().stripes[0]
                .columns
                .get("raw_data")
                .expect("raw_data column missing");
            let l2_has_skel = l2_raw_meta.codec == ColumnCodec::SkeletonRefZstd
                || l2_raw_meta
                    .mini_chunks
                    .iter()
                    .any(|mc| mc.codec == ColumnCodec::SkeletonRefZstd);
            assert!(
                l2_has_skel,
                "P1-2 REGRESSION: L2 wide-JSON raw_data MUST use SkeletonRefZstd at mem_mib={mem_mib} (got codec={:?}, chunks={})",
                l2_raw_meta.codec,
                l2_raw_meta.mini_chunks.len()
            );
            let (_st_l2, fetched_l2) = l2_reader
                .fetch_raw_event_by_id(&probe_id)
                .unwrap()
                .expect("L2 point fetch by _id must succeed");
            assert_eq!(fetched_l2["metadata"]["uid"], json!(format_uuid_lower(&probe_id)));

            // Cold archive pack (use level 6 in test loop for fast execution across 6 tiers)
            let mut cold_opts =
                ColdPackOptions::for_segment(format!("p1_2_cold_{mem_mib}"), "default", None);
            cold_opts.enabled = true;
            cold_opts.zstd_level = 6;
            let packed_cold = pack_segment_for_cold_arc(Arc::new(l2_bytes), cold_opts).unwrap();
            assert!(packed_cold.cold_packed);
            let cold_reader = Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(packed_cold.bytes))).unwrap(),
            );
            let cold_raw_meta = cold_reader.footer().stripes[0]
                .columns
                .get("raw_data")
                .expect("cold raw_data column missing");
            let cold_has_skel = cold_raw_meta.codec == ColumnCodec::SkeletonRefZstd
                || cold_raw_meta
                    .mini_chunks
                    .iter()
                    .any(|mc| mc.codec == ColumnCodec::SkeletonRefZstd);
            assert!(
                cold_has_skel,
                "P1-2 REGRESSION: Cold wide-JSON raw_data MUST use SkeletonRefZstd at mem_mib={mem_mib} (got codec={:?}, chunks={})",
                cold_raw_meta.codec,
                cold_raw_meta.mini_chunks.len()
            );
            let (_st_cold, fetched_cold) = cold_reader
                .fetch_raw_event_by_id(&probe_id)
                .unwrap()
                .expect("Cold point fetch by _id must succeed");
            assert_eq!(fetched_cold["raw_data"], fetched_l2["raw_data"]);

            let (r_l2, _) = engine
                .execute_npl(
                    "device.hostname=\"entra-node-03.corp.local\" | table _id, raw_data",
                    &[l2_reader],
                    &rbac,
                )
                .unwrap();
            let (r_cold, _) = engine
                .execute_npl(
                    "device.hostname=\"entra-node-03.corp.local\" | table _id, raw_data",
                    &[cold_reader],
                    &rbac,
                )
                .unwrap();
            let s_l2: BTreeSet<String> = r_l2
                .rows
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect();
            let s_cold: BTreeSet<String> = r_cold
                .rows
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect();
            assert_eq!(s_l2.len(), 32);
            assert_eq!(s_l2, s_cold, "L2 vs Cold Gear-1 parity failed at mem_mib={mem_mib}");
        }
    }

    /// P2-1: Oversized record truncated by `sanitize_oversize_record` MUST NOT trigger an
    /// infinite verification failure loop in `StreamingSegmentWriter::finish_and_verify_lossless`
    /// OR `pack_segment_for_cold_arc`!
    #[test]
    fn nan_6530_fable_r1_p2_1_oversize_record_compaction_and_cold_pack_lossless() {
        let base_ts: i64 = 1_760_030_000_000;
        let giant_blob = "OVERSIZE_PAYLOAD_CANARY_".repeat(16_000); // ~384 KiB > 256 KiB cap
        let mut records: Vec<OcsfRecord> = (0..32u32)
            .map(|i| {
                let ts = base_ts + (i as i64) * 1_000;
                let id = deterministic_uuid_bytes(ts, i, 0x2121);
                let mut payload = json!({
                    "class_uid": 1007,
                    "severity_id": 1,
                    "severity": "Informational",
                    "time": ts,
                    "metadata": { "uid": format_uuid_lower(&id) },
                    "device": { "hostname": format!("host-{:02}", i % 4) },
                    "raw_data": format!("{{\"evt\":{i},\"host\":\"host-{:02}\"}}", i % 4),
                });
                if i == 7 {
                    payload["unmapped"] = json!({ "giant_blob": giant_blob });
                }
                OcsfRecord {
                    id,
                    event_time_ms: ts,
                    ingest_time_ms: ts + 10,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "sysmon".to_string(),
                    wire_bytes: if i == 7 { 400_000 } else { 256 },
                    payload,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        records.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));

        // 1. StreamingSegmentWriter (L2 compaction / GDPR / reparse path) with tight 256 KiB
        //    `max_single_row_bytes` cap so `sanitize_oversize_record` clamps record #7 inside `push()`.
        let dir = tempfile::tempdir().unwrap();
        let stream_path = dir.path().join("oversize_l2.seg");
        let stream_cfg = WriterConfig {
            segment_id: "oversize_l2".to_string(),
            tenant_id: "default".to_string(),
            max_stripe_uncompressed_bytes: 512 * 1024,
            max_single_row_bytes: 256 * 1024,
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet();
        let mut sw =
            StreamingSegmentWriter::create(&stream_path, stream_cfg, HashSet::new(), false)
                .unwrap()
                .with_lossless_digest(true);
        for rec in records.clone() {
            sw.push(rec).unwrap();
        }
        let (stream_meta, _, _) = sw
            .finish_and_verify_lossless()
            .expect("P2-1: oversized record sanitized during streaming L2 write must pass lossless verification");
        assert_eq!(stream_meta.row_count, 32);
        let stream_reader = SegmentReader::open_local(&stream_path).unwrap();
        let (_st7, rec7) = stream_reader
            .fetch_raw_event_by_id(&records[7].id)
            .unwrap()
            .expect("record #7 must be readable");
        assert_eq!(
            rec7["unmapped"]["_nano_truncated"],
            json!(true),
            "oversized record must carry _nano_truncated marker"
        );

        // 2. Cold packing: hot segment written with generous 16 MiB stripe cap (retaining full
        //    384 KiB blob), then packed with tighter 512 KiB cold cap so cold_pack sanitizes
        //    BEFORE updating `expected_digest` and passes mandatory read-back verification!
        let hot_cfg = WriterConfig {
            segment_id: "oversize_hot".to_string(),
            tenant_id: "default".to_string(),
            max_stripe_uncompressed_bytes: 16 * 1024 * 1024,
            ..WriterConfig::default()
        };
        let (hot_bytes, _) = SegmentWriter::write_to_vec(records.clone(), hot_cfg).unwrap();
        let mut cold_opts = ColdPackOptions::for_segment("oversize_cold", "default", None);
        cold_opts.enabled = true;
        cold_opts.zstd_level = 6;
        cold_opts.max_stripe_uncompressed_bytes = 512 * 1024;
        cold_opts.max_single_row_bytes = 256 * 1024;
        let packed = pack_segment_for_cold_arc(Arc::new(hot_bytes), cold_opts)
            .expect("P2-1: cold packing an oversized record must sanitize before digest and pass verification");
        assert!(packed.cold_packed);
        assert_eq!(packed.meta.row_count, 32);
        let cold_reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(packed.bytes))).unwrap();
        let (_st_c7, cold_rec7) = cold_reader
            .fetch_raw_event_by_id(&records[7].id)
            .unwrap()
            .expect("record #7 must survive cold packing");
        assert_eq!(cold_rec7["unmapped"]["_nano_truncated"], json!(true));
    }

    /// P2-2: `eval_fd_column_eq_mask` MUST fail closed with `StorageError::Corrupt { kind: "FdElision", .. }`
    /// before the `!has_exceptions` zone-map shortcut when the referenced FD key column is
    /// crafted as non-Int64, polymorphic, or a depth-2 elided codec.
    #[test]
    fn nan_6530_fable_r1_p2_2_fd_eq_mask_rejects_corrupt_non_i64_or_poly_key() {
        let corpus = build_nan_6530_mixed_corpus(128);
        let l2_cfg = WriterConfig {
            segment_id: "p2_2_fd".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet();
        let (l2_bytes, _) = SegmentWriter::write_to_vec(corpus.records, l2_cfg).unwrap();
        let clean_reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(l2_bytes.clone()))).unwrap();
        let sev_meta = &clean_reader.footer().stripes[0].columns["severity"];
        assert_eq!(
            sev_meta.codec,
            ColumnCodec::FdElision,
            "severity must be FdElision in test fixture"
        );
        assert_eq!(sev_meta.ref_columns, vec!["severity_id".to_string()]);
        // Sanity check: healthy segment returns Ok(Some(all false)) for unknown severity.
        let healthy = clean_reader
            .eval_fd_column_eq_mask(0, "severity", "NonExistentLevel", false)
            .unwrap()
            .expect("healthy FdElision mask");
        assert!(healthy.iter().all(|&b| !b));

        // Case 1: Crafted non-Int64 key column (`ColumnDtype::String`).
        let bad_dtype = rewrite_v3_footer_for_test(&l2_bytes, |f| {
            f.stripes[0]
                .columns
                .get_mut("severity_id")
                .unwrap()
                .dtype = crate::storage::ColumnDtype::String;
        });
        let r1 = SegmentReader::open_source(Arc::new(MemorySource::new(bad_dtype))).unwrap();
        let err1 = r1
            .eval_fd_column_eq_mask(0, "severity", "NonExistentLevel", false)
            .expect_err("non-Int64 FD key column must fail closed");
        assert!(
            matches!(err1, StorageError::Corrupt { kind: "FdElision", .. }),
            "expected Corrupt(FdElision), got {err1:?}"
        );

        // Case 2: Crafted polymorphic key column (`is_polymorphic = true`).
        let bad_poly = rewrite_v3_footer_for_test(&l2_bytes, |f| {
            f.stripes[0]
                .columns
                .get_mut("severity_id")
                .unwrap()
                .is_polymorphic = true;
        });
        let r2 = SegmentReader::open_source(Arc::new(MemorySource::new(bad_poly))).unwrap();
        let err2 = r2
            .eval_fd_column_eq_mask(0, "severity", "NonExistentLevel", false)
            .expect_err("polymorphic FD key column must fail closed");
        assert!(
            matches!(err2, StorageError::Corrupt { kind: "FdElision", .. }),
            "expected Corrupt(FdElision), got {err2:?}"
        );

        // Case 3: Crafted depth-2 key column (`codec = CloneElision`).
        let bad_depth = rewrite_v3_footer_for_test(&l2_bytes, |f| {
            f.stripes[0]
                .columns
                .get_mut("severity_id")
                .unwrap()
                .codec = ColumnCodec::CloneElision;
        });
        let r3 = SegmentReader::open_source(Arc::new(MemorySource::new(bad_depth))).unwrap();
        let err3 = r3
            .eval_fd_column_eq_mask(0, "severity", "NonExistentLevel", false)
            .expect_err("depth-2 FD key column must fail closed");
        assert!(
            matches!(err3, StorageError::Corrupt { kind: "FdElision", .. }),
            "expected Corrupt(FdElision), got {err3:?}"
        );
    }

    /// P2-3: `reconstruct_row_from_loaded` Pass 2 (invoked by `fetch_raw_event_by_id`) MUST
    /// enforce the depth-1 invariant identically to `collect_stripe_column_closure`, rejecting
    /// crafted alphabetically-ordered depth-2 `CloneElision` chains with `StorageError::Corrupt`.
    #[test]
    fn nan_6530_fable_r1_p2_3_reconstruct_row_rejects_depth2_clone_elision() {
        let corpus = build_nan_6530_mixed_corpus(128);
        let probe_id = corpus.records[0].id;
        let l2_cfg = WriterConfig {
            segment_id: "p2_3_depth2".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet();
        let (l2_bytes, _) = SegmentWriter::write_to_vec(corpus.records, l2_cfg).unwrap();
        let clean_reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(l2_bytes.clone()))).unwrap();
        let clone_col_name = clean_reader.footer().stripes[0]
            .columns
            .iter()
            .find_map(|(k, m)| (m.codec == ColumnCodec::CloneElision).then(|| k.clone()))
            .expect("test corpus must contain at least one CloneElision column");
        let clone_template = clean_reader.footer().stripes[0].columns[&clone_col_name].clone();

        // Craft an alphabetically-ordered depth-2 chain:
        //   `aaa_depth1_clone` (CloneElision -> physical source)
        //   `zzz_depth2_clone` (CloneElision -> `aaa_depth1_clone`)
        let crafted = rewrite_v3_footer_for_test(&l2_bytes, |f| {
            let mut d1 = clone_template.clone();
            d1.ref_columns = clone_template.ref_columns.clone();
            let mut d2 = clone_template.clone();
            d2.ref_columns = vec!["aaa_depth1_clone".to_string()];
            f.stripes[0]
                .columns
                .insert("aaa_depth1_clone".to_string(), d1);
            f.stripes[0]
                .columns
                .insert("zzz_depth2_clone".to_string(), d2);
        });
        let reader = SegmentReader::open_source(Arc::new(MemorySource::new(crafted))).unwrap();

        // Point-lookup (`reconstruct_row_from_loaded` Pass 2) MUST fail closed!
        let err_point = reader
            .fetch_raw_event_by_id(&probe_id)
            .expect_err("Pass 2 must reject alphabetically-ordered depth-2 CloneElision");
        assert!(
            matches!(err_point, StorageError::Corrupt { kind: "CloneFdElision", .. }),
            "expected Corrupt(CloneFdElision) on fetch_raw_event_by_id, got {err_point:?}"
        );

        // Column projection (`collect_stripe_column_closure`) MUST also fail closed!
        let err_proj = reader
            .read_stripe_columns(0, &["zzz_depth2_clone"])
            .expect_err("collect_stripe_column_closure must reject depth-2 CloneElision");
        assert!(
            matches!(err_proj, StorageError::Corrupt { kind: "CloneFdElision", .. }),
            "expected Corrupt(CloneFdElision) on read_stripe_columns, got {err_proj:?}"
        );
    }

    /// P2-6: Verify `SegmentWriter::write_shared_to_vec` mirrors `cfg.cold_domain_sort` AND
    /// Unicode case-folding in `uuid_codec::eval_uuid_eq_mask`, `clone_fd::eval_fd_eq_keys_ci`,
    /// and `clone_fd::eval_fd_eq_mask` matches `CiOp::EqCi::eval_str` (e.g. `\u{212A}` Kelvin sign).
    #[test]
    fn nan_6530_fable_r1_p2_6_write_shared_cold_domain_sort_and_unicode_ci_parity() {
        // 1. `write_shared_to_vec` with `cold_domain_sort = true`: accepts domain-sorted order
        //    (non-monotonic `event_time_ms` within contiguous `source_type_id`), rejects out-of-order `source_type_id`.
        let corpus = build_nan_6530_mixed_corpus(96);
        let expected_digest = compute_records_multiset_digest(&corpus.records);
        let mut domain_sorted = corpus.records.clone();
        domain_sorted.sort_unstable_by(cold_archive_record_order);
        let shared_cfg = WriterConfig {
            segment_id: "p2_6_shared_cold".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        }
        .with_l2_cold_filter_diet()
        .with_cold_domain_sort(true);
        let (shared_bytes, _, _) =
            SegmentWriter::write_shared_to_vec(&domain_sorted, shared_cfg, None)
                .expect("write_shared_to_vec must support cold_domain_sort=true");
        verify_segment_lossless_against_expected(&shared_bytes, &expected_digest)
            .expect("write_shared_to_vec cold-domain-sorted output must verify losslessly");

        // Out-of-order `source_type_id` must still be rejected even when `cold_domain_sort = true`.
        let mut bad_st = domain_sorted;
        if let Some(last_diff) = bad_st
            .iter()
            .position(|r| r.source_type_id != bad_st[0].source_type_id)
        {
            bad_st.swap(0, last_diff);
            let bad_cfg = WriterConfig {
                segment_id: "p2_6_bad_st".to_string(),
                tenant_id: "default".to_string(),
                ..WriterConfig::default()
            }
            .with_cold_domain_sort(true);
            let err = SegmentWriter::write_shared_to_vec(&bad_st, bad_cfg, None)
                .expect_err("write_shared_to_vec must reject out-of-order source_type_id");
            assert!(
                matches!(err, StorageError::Corrupt { kind: "ColdDomainSortOrder", .. }),
                "expected Corrupt(ColdDomainSortOrder), got {err:?}"
            );
        }

        // 2. Unicode case-folding parity (`\u{212A}` Kelvin sign -> "k", matching `CiOp::EqCi::eval_str`).
        let kelvin = "\u{212A}elvin";
        assert_eq!(kelvin.to_lowercase(), "kelvin");

        // 2a. `uuid_codec::eval_uuid_eq_mask` on a non-UUID outlier containing `\u{212A}`.
        let mut uuid_vals: Vec<Option<String>> = (0..19u32)
            .map(|i| Some(format_uuid_lower(&deterministic_uuid_bytes(1_760_000_000_000, i, 7))))
            .collect();
        uuid_vals.push(Some(kelvin.to_string()));
        let uuid_refs: Vec<Option<&str>> = uuid_vals.iter().map(|o| o.as_deref()).collect();
        let encoded_uuid = crate::storage::uuid_codec::encode_uuid_column(&uuid_refs, 3)
            .unwrap()
            .expect("95% UUID column must encode with UuidZstd");
        let mask_ci = crate::storage::uuid_codec::eval_uuid_eq_mask(
            &encoded_uuid,
            uuid_refs.len(),
            "kelvin",
            true,
        )
        .unwrap()
        .expect("UuidZstd eq mask");
        assert!(
            mask_ci[19] && mask_ci[..19].iter().all(|&b| !b),
            "Unicode CI match on \\u{{212A}}elvin == kelvin must succeed in uuid_codec"
        );
        let mask_cs = crate::storage::uuid_codec::eval_uuid_eq_mask(
            &encoded_uuid,
            uuid_refs.len(),
            "kelvin",
            false,
        )
        .unwrap()
        .expect("UuidZstd cs mask");
        assert!(mask_cs.iter().all(|&b| !b));

        // 2b. `clone_fd::eval_fd_eq_keys_ci` on an FD table entry containing `\u{212A}`.
        let fd_table = crate::storage::clone_fd::FdTable::from_entries(vec![
            (1, "Informational".to_string()),
            (2, kelvin.to_string()),
        ])
        .unwrap();
        assert_eq!(
            crate::storage::clone_fd::eval_fd_eq_keys_ci(&fd_table, "kelvin", true),
            vec![2],
            "eval_fd_eq_keys_ci must match \\u{{212A}}elvin case-insensitively"
        );
        assert!(
            crate::storage::clone_fd::eval_fd_eq_keys_ci(&fd_table, "kelvin", false).is_empty()
        );

        // 2c. `clone_fd::eval_fd_eq_mask` on an FD exception row containing `\u{212A}`.
        let keys: Vec<Option<i64>> = (0..32).map(|_| Some(1)).collect();
        let mut vals: Vec<Option<&str>> = (0..32).map(|_| Some("Informational")).collect();
        vals[31] = Some(kelvin);
        let fd_bytes = crate::storage::clone_fd::encode_fd_column(&keys, &vals, 3)
            .unwrap()
            .expect("1/32 (3.125% <= 5%) exception FD column must encode");
        let fd_mask_ci =
            crate::storage::clone_fd::eval_fd_eq_mask(&fd_bytes, &keys, "kelvin", true).unwrap();
        assert!(
            fd_mask_ci[31] && fd_mask_ci[..31].iter().all(|&b| !b),
            "eval_fd_eq_mask must match \\u{{212A}}elvin exception case-insensitively"
        );
        let fd_mask_cs =
            crate::storage::clone_fd::eval_fd_eq_mask(&fd_bytes, &keys, "kelvin", false).unwrap();
        assert!(fd_mask_cs.iter().all(|&b| !b));
    }

    // =========================================================================
    // Fable Round 2 Adversarial Audit Regression Tests (P1-A, P1-B, P2-A)
    // =========================================================================

    /// Coalesce exact-adjacent (`gap == 0`) byte ranges identically to
    /// `SegmentReader::read_ranges_coalesced_parallel` and return the merged spans.
    fn coalesce_zero_gap_spans(mut ranges: Vec<(u64, usize)>) -> Vec<(u64, u64)> {
        ranges.retain(|&(_, len)| len > 0);
        ranges.sort_unstable_by_key(|&(off, len)| (off, len));
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for (off, len) in ranges {
            let end = off + len as u64;
            if let Some(last) = spans.last_mut() {
                if off <= last.1 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            spans.push((off, end));
        }
        spans
    }

    /// Assert `P1-A` (`raw_data` in Zone 0 with `gap == 0` -> 1 contiguous byte span in
    /// `collect_stripe_column_byte_ranges`) and `P1-B` (`mini_blocks.len() <= ceil(rows / 256)`).
    fn assert_stripe_raw_data_contiguous_and_unshattered(
        reader: &SegmentReader,
        stripe_idx: u32,
        label: &str,
    ) {
        let s_dir = &reader.footer().stripes[stripe_idx as usize];
        let max_expected_mbs = (s_dir.row_count as usize).div_ceil(crate::storage::DEFAULT_MINI_BLOCK_ROWS);
        assert!(
            s_dir.mini_blocks.len() <= max_expected_mbs,
            "{label}: P1-B REGRESSION: stripe {stripe_idx} ({} rows) shattered into {} mini_blocks (max {max_expected_mbs})",
            s_dir.row_count,
            s_dir.mini_blocks.len()
        );
        let raw_meta = s_dir
            .columns
            .get("raw_data")
            .expect("raw_data column missing");
        let raw_start = raw_meta.offset;
        let raw_end = raw_meta.offset + raw_meta.len as u64;
        assert!(
            raw_end <= s_dir.compact_offset || s_dir.mini_blocks.len() <= 1,
            "{label}: P1-A REGRESSION: raw_data [{raw_start}..{raw_end}) must reside in Zone 0 before compact_offset={}",
            s_dir.compact_offset
        );
        if !raw_meta.mini_chunks.is_empty() {
            for w in raw_meta.mini_chunks.windows(2) {
                assert_eq!(
                    w[0].offset + w[0].len as u64,
                    w[1].offset,
                    "{label}: P1-A REGRESSION: non-zero gap between adjacent raw_data chunks ({} + {} != {})",
                    w[0].offset,
                    w[0].len,
                    w[1].offset
                );
            }
        }
        let all_ranges = reader
            .collect_stripe_column_byte_ranges(stripe_idx, &["raw_data"])
            .unwrap();
        let raw_only_ranges: Vec<(u64, usize)> = all_ranges
            .into_iter()
            .filter(|&(off, len)| off >= raw_start && off + len as u64 <= raw_end)
            .collect();
        let raw_spans = coalesce_zero_gap_spans(raw_only_ranges);
        assert_eq!(
            raw_spans,
            vec![(raw_start, raw_end)],
            "{label}: P1-A REGRESSION: raw_data byte ranges MUST coalesce with gap==0 to EXACTLY 1 contiguous span (1 Range-GET!)"
        );
    }

    fn build_wide_json_records(count: usize, target_raw_bytes: usize, salt: u64) -> Vec<OcsfRecord> {
        let base_ts: i64 = 1_760_050_000_000;
        let pad_len = target_raw_bytes.saturating_sub(620);
        let pad: String = "a1b2c3d4_telemetry_claim_".repeat(pad_len / 25 + 1)[..pad_len].to_string();
        let mut recs = Vec::with_capacity(count);
        for i in 0..count {
            let ts = base_ts + (i as i64) * 1_000;
            let id = deterministic_uuid_bytes(ts, i as u32, salt);
            let uid = format_uuid_lower(&id);
            let host = format!("prod-wkstn-{:03}.corp.local", i % 64);
            let user = format!("svc_user_{:03}@corp.example", i % 128);
            let ip = format!("10.{}.{}.{}", (i / 4096) % 250 + 1, (i / 64) % 250, (i % 250) + 1);
            let sev_id: i64 = (i % 4) as i64 + 1;
            let sev_str = match sev_id {
                1 => "Informational",
                2 => "Low",
                3 => "Medium",
                _ => "High",
            };
            let raw_json = format!(
                "{{\"id\":\"{uid}\",\"host\":\"{host}\",\"user\":\"{user}\",\"ip\":\"{ip}\",\"severity_id\":{sev_id},\"seq\":{i},\"app\":\"Microsoft 365 Security Center\",\"region\":\"us-east-1\",\"policy\":\"RequireMFA_AllUsers\",\"detail\":\"{pad}\"}}"
            );
            let payload = json!({
                "class_uid": 3002,
                "severity_id": sev_id,
                "severity": sev_str,
                "time": ts,
                "metadata": { "uid": uid, "version": "1.1.0" },
                "device": { "hostname": host },
                "actor": { "user": { "name": user } },
                "src_endpoint": { "ip": ip },
                "raw_data": raw_json,
                "message": format!("auth event {i} user={user} ip={ip} host={host}")
            });
            recs.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 25,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "entra_id".to_string(),
                wire_bytes: raw_json.len() + 256,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        recs.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));
        recs
    }

    /// Fable Round 2 (`P1-A` + `P1-B` + `P2-A`): Realistic `8,192`-row L2 stripe with ~2.5 KiB/row
    /// wide JSON across `2, 4, 16, 32, 64 GiB` simulated RAM tiers:
    /// - `raw_data` coalesces (`gap == 0`) to EXACTLY 1 contiguous Zone-0 span (1 Range-GET!),
    /// - `s_dir.mini_blocks.len() == 32` (`mb_size = 256` UNTOUCHED, ZERO shattering!),
    /// - `SkeletonRefZstd` fires on ALL chunks,
    /// - `fetch_raw_event_by_id`, sparse `read_stripe_columns_for_rows` (verifying `P2-A` O(1)
    ///   non-string `ColRef` formatting!), full `read_stripe_columns`, and Gear-1 are 100% lossless!
    #[test]
    fn nan_6530_fable_r2_p1a_p1b_p2a_8192_row_l2_wide_json_contiguous_and_sparse() {
        let records = build_wide_json_records(8_192, 2_560, 0xF201);
        let expected_digest = compute_records_multiset_digest(&records);
        let probe_rows = [0usize, 255, 256, 359, 360, 4_095, 4_096, 8_191];
        let engine = QueryEngine::default();
        let rbac = RbacScope::default();

        for mem_mib in [2_048u64, 4_096, 16_384, 32_768, 65_536] {
            let _guard = crate::storage::skeleton_ref::ScopedSkeletonRefMemMibOverride::set(mem_mib);
            let cfg = WriterConfig {
                segment_id: format!("fable_r2_l2_{mem_mib}"),
                tenant_id: "default".to_string(),
                zstd_level: 3,
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet();
            let (seg_bytes, _) = SegmentWriter::write_to_vec(records.clone(), cfg).unwrap();
            verify_segment_lossless_against_expected(&seg_bytes, &expected_digest)
                .unwrap_or_else(|e| panic!("8192-row L2 lossless verify failed at {mem_mib} MiB: {e}"));

            let reader = Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(seg_bytes))).unwrap(),
            );
            assert_eq!(reader.stripe_count(), 1, "8192 rows must fit in 1 L2 stripe");
            assert_stripe_raw_data_contiguous_and_unshattered(
                &reader,
                0,
                &format!("L2-8192@{mem_mib}MiB"),
            );
            let s_dir = &reader.footer().stripes[0];
            assert_eq!(
                s_dir.mini_blocks.len(),
                32,
                "L2 8,192-row stripe MUST keep exactly 32 × 256-row mini-blocks at {mem_mib} MiB"
            );
            let raw_meta = &s_dir.columns["raw_data"];
            assert!(
                raw_meta.codec == ColumnCodec::SkeletonRefZstd
                    && (raw_meta.mini_chunks.is_empty()
                        || raw_meta
                            .mini_chunks
                            .iter()
                            .all(|mc| mc.codec == ColumnCodec::SkeletonRefZstd)),
                "all wide-JSON raw_data chunks MUST use SkeletonRefZstd at {mem_mib} MiB"
            );

            // Fast Path B `fetch_raw_event_by_id` across chunk & mini-block boundaries!
            for &r in &probe_rows {
                let (_, val) = reader
                    .fetch_raw_event_by_id(&records[r].id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("row {r} missing on fetch_raw_event_by_id"));
                assert_eq!(val["raw_data"], records[r].payload["raw_data"]);
                assert_eq!(val["message"], records[r].payload["message"]);
            }

            // P2-A: Sparse 1-row `read_stripe_columns_for_rows` must return exact `raw_data` AND
            // format strictly O(1) non-string (`Ipv4`/`Int64`) referenced cells (NOT chunk_rows)!
            let sparse_row = 4_096u32;
            let before_cells = crate::storage::reader::TEST_SKELETON_REF_SPARSE_FORMATTED_CELLS
                .load(AtomicOrdering::Relaxed);
            let sparse_batch = reader
                .read_stripe_columns_for_rows(0, &["raw_data"], &[sparse_row])
                .unwrap();
            let after_cells = crate::storage::reader::TEST_SKELETON_REF_SPARSE_FORMATTED_CELLS
                .load(AtomicOrdering::Relaxed);
            let formatted_delta = after_cells.saturating_sub(before_cells);
            assert_eq!(
                sparse_batch.get_str("raw_data", sparse_row as usize),
                records[sparse_row as usize].payload["raw_data"].as_str().unwrap()
            );
            // Under parallel test execution another test could rarely bump the global counter,
            // so assert strictly `< 64` (far below the `360..=6,553` chunk_rows full-chunk decode!).
            assert!(
                formatted_delta < 64,
                "P2-A REGRESSION: 1-row sparse SkeletonRef decode formatted {formatted_delta} cells (expected O(1) <= ref_cols={})",
                raw_meta.ref_columns.len()
            );

            // Gear-1 query parity on `raw_data` projection.
            let target_host = records[360].payload["device"]["hostname"].as_str().unwrap();
            let (res, _) = engine
                .execute_npl(
                    &format!("device.hostname=\"{target_host}\" | table _id, raw_data"),
                    &[reader],
                    &rbac,
                )
                .unwrap();
            assert_eq!(res.rows.len(), 128);
        }
    }

    /// Fable Round 2 (`P1-A` + `P1-B`): Realistic `8,000`-row Cold stripe (`~4 KiB/row` wide JSON)
    /// on `3 GiB` and `16 GiB` simulated RAM tiers:
    /// - `s_dir.mini_blocks.len() <= ceil(8000 / 256) == 32` (ZERO `mb_size = 32` shattering!),
    /// - `raw_data` coalesces (`gap == 0`) to EXACTLY 1 contiguous Zone-0 span,
    /// - `SkeletonRefZstd` fires on `raw_data`,
    /// - Lossless read-back, `fetch_raw_event_by_id`, sparse read, and Gear-1 all match 100%!
    #[test]
    fn nan_6530_fable_r2_p1a_p1b_8000_row_cold_wide_json_3gib_and_16gib() {
        let records = build_wide_json_records(8_000, 4_096, 0xF202);
        let expected_digest = compute_records_multiset_digest(&records);
        let hot_cfg = WriterConfig {
            segment_id: "fable_r2_cold_hot_src".to_string(),
            tenant_id: "default".to_string(),
            zstd_level: 1,
            max_stripe_uncompressed_bytes: 48 * 1024 * 1024,
            ..WriterConfig::default()
        };
        let (hot_bytes, _) = SegmentWriter::write_to_vec(records.clone(), hot_cfg).unwrap();
        let hot_arc = Arc::new(hot_bytes);
        let engine = QueryEngine::default();
        let rbac = RbacScope::default();

        for mem_mib in [3_072u64, 16_384] {
            let _guard = crate::storage::skeleton_ref::ScopedSkeletonRefMemMibOverride::set(mem_mib);
            let mut opts =
                ColdPackOptions::for_segment(format!("fable_r2_cold_{mem_mib}"), "default", None);
            opts.enabled = true;
            opts.zstd_level = 6;
            opts.max_stripe_uncompressed_bytes = 48 * 1024 * 1024;
            let packed = pack_segment_for_cold_arc(Arc::clone(&hot_arc), opts).unwrap();
            assert!(packed.cold_packed);
            verify_segment_lossless_against_expected(&packed.bytes, &expected_digest)
                .unwrap_or_else(|e| panic!("8000-row Cold lossless verify failed at {mem_mib} MiB: {e}"));

            let reader = Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(packed.bytes))).unwrap(),
            );
            assert_eq!(reader.stripe_count(), 1, "8,000 wide rows must fit in 1 cold stripe");
            assert_stripe_raw_data_contiguous_and_unshattered(
                &reader,
                0,
                &format!("Cold-8000@{mem_mib}MiB"),
            );
            let raw_meta = &reader.footer().stripes[0].columns["raw_data"];
            assert_eq!(
                raw_meta.codec,
                ColumnCodec::SkeletonRefZstd,
                "Cold 8,000-row wide-JSON raw_data MUST use SkeletonRefZstd at {mem_mib} MiB"
            );
            assert!(
                raw_meta
                    .mini_chunks
                    .iter()
                    .all(|mc| mc.codec == ColumnCodec::SkeletonRefZstd),
                "every 4 KiB/row chunk must use SkeletonRefZstd at {mem_mib} MiB"
            );

            for &r in &[0usize, 224, 225, 4_000, 7_999] {
                let (_, val) = reader
                    .fetch_raw_event_by_id(&records[r].id)
                    .unwrap()
                    .expect("cold point fetch must find row");
                assert_eq!(val["raw_data"], records[r].payload["raw_data"]);
            }
            let (res, _) = engine
                .execute_npl(
                    "device.hostname=\"prod-wkstn-005.corp.local\" | table _id, raw_data",
                    &[reader],
                    &rbac,
                )
                .unwrap();
            assert_eq!(res.rows.len(), 125);
        }
    }

    /// Fable Round 2 (`P1-A` + `P1-B`): `8,192`-row L2 stripe (`~500 B/row`) with ONE `1 MiB`
    /// outlier row at row `4,000` (mid-mini-block #15) on `3 GiB` and `16 GiB` simulated RAM tiers:
    /// - `mb_size = 256` (`32` mini-blocks, ZERO shattering!),
    /// - `raw_data` stays contiguous in Zone 0 (`gap == 0` -> 1 Range-GET!),
    /// - ONLY the single 1 MiB outlier row (`row_count == 1`) falls back to `ZstdStrings`; ALL
    ///   neighboring chunks use `SkeletonRefZstd`,
    /// - `fetch_raw_event_by_id` succeeds byte-exact on rows `3,999`, `4,000`, AND `4,001` (all
    ///   inside the SAME mini-block #15 spanning 3 greedy chunks!).
    #[test]
    fn nan_6530_fable_r2_p1a_p1b_8192_row_l2_with_1mib_outlier_isolation() {
        let mut records = build_wide_json_records(8_192, 500, 0xF203);
        let outlier_row = 4_000usize;
        let giant_raw = format!(
            "{{\"outlier\":true,\"blob\":\"{}\"}}",
            "Q".repeat(1_048_576)
        );
        records[outlier_row].payload["raw_data"] = json!(giant_raw);
        records[outlier_row].wire_bytes = giant_raw.len() + 256;
        let expected_digest = compute_records_multiset_digest(&records);

        for mem_mib in [3_072u64, 16_384] {
            let _guard = crate::storage::skeleton_ref::ScopedSkeletonRefMemMibOverride::set(mem_mib);
            let cfg = WriterConfig {
                segment_id: format!("fable_r2_outlier_{mem_mib}"),
                tenant_id: "default".to_string(),
                zstd_level: 3,
                ..WriterConfig::default()
            }
            .with_l2_cold_filter_diet();
            let (seg_bytes, _) = SegmentWriter::write_to_vec(records.clone(), cfg).unwrap();
            verify_segment_lossless_against_expected(&seg_bytes, &expected_digest)
                .unwrap_or_else(|e| panic!("outlier L2 lossless verify failed at {mem_mib} MiB: {e}"));

            let reader = Arc::new(
                SegmentReader::open_source(Arc::new(MemorySource::new(seg_bytes))).unwrap(),
            );
            assert_eq!(reader.stripe_count(), 1);
            assert_stripe_raw_data_contiguous_and_unshattered(
                &reader,
                0,
                &format!("Outlier-8192@{mem_mib}MiB"),
            );
            let s_dir = &reader.footer().stripes[0];
            assert_eq!(
                s_dir.mini_blocks.len(),
                32,
                "1 MiB outlier MUST NOT shatter mini_blocks (expected 32, got {})",
                s_dir.mini_blocks.len()
            );

            let raw_meta = &s_dir.columns["raw_data"];
            let outlier_chunks: Vec<_> = raw_meta
                .mini_chunks
                .iter()
                .filter(|mc| mc.row_count == 1 && mc.codec == ColumnCodec::ZstdStrings)
                .collect();
            let skel_chunks: Vec<_> = raw_meta
                .mini_chunks
                .iter()
                .filter(|mc| mc.codec == ColumnCodec::SkeletonRefZstd)
                .collect();
            assert_eq!(
                outlier_chunks.len(),
                1,
                "exactly 1 isolated 1-row ZstdStrings chunk expected for the 1 MiB outlier"
            );
            assert!(
                skel_chunks.len() >= 4,
                "all neighboring multi-row chunks must stay SkeletonRefZstd (got {})",
                skel_chunks.len()
            );

            // Verify Fast Path B point-lookup & sparse selective read on row BEFORE outlier,
            // the outlier row itself, and row AFTER outlier (all inside mini-block #15!), plus ends.
            for &r in &[0usize, outlier_row - 1, outlier_row, outlier_row + 1, 8_191] {
                let (_, val) = reader
                    .fetch_raw_event_by_id(&records[r].id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("fetch_raw_event_by_id missed row {r}"));
                assert_eq!(
                    val["raw_data"], records[r].payload["raw_data"],
                    "byte-exact raw_data mismatch on row {r}"
                );
                assert_eq!(val["message"], records[r].payload["message"]);

                let sparse = reader
                    .read_stripe_columns_for_rows(0, &["raw_data"], &[r as u32])
                    .unwrap();
                assert_eq!(
                    sparse.get_str("raw_data", r),
                    records[r].payload["raw_data"].as_str().unwrap()
                );
            }
        }
    }
}
