// SPDX-License-Identifier: AGPL-3.0-or-later

//! Binary `UuidZstd` Column Codec (`NAN-6529`):
//!
//! Clean-room, zero-`unsafe`, 100% byte-exact lossless binary encoding for UUID-dominated OCSF
//! string columns (`metadata.uid`, `actor.session.uid`, `process.uid` / Sysmon `{GUID}`,
//! `cloud.account.uid`, Entra `id` / `correlationId`, etc.):
//!
//! - **Exact Format Preservation:** Preserves original lowercase vs uppercase hex, hyphenation,
//!   and optional `{...}` braces across 6 canonical representations (`LowerHyphen`, `UpperHyphen`,
//!   `LowerBraced`, `UpperBraced`, `LowerCompact`, `UpperCompact`), collapsing uniform columns
//!   (including all-digit nil UUIDs like `{00000000-0000-0000-0000-000000000000}`) to a single
//!   1-byte format tag (0 bits/row!). Mixed-format columns use a compact 2-bit palette (up to 4
//!   formats) or 4-bit nibble tag (5–6 formats).
//! - **Verbatim Outlier Fallback:** Any non-UUID, mixed-case, empty, or malformed string sets
//!   `is_uuid = 0` in a 1-bit bitmap and is stored verbatim in a fallback UTF-8 string pool.
//! - **Adaptive Inner Encoding Race (Zstd-wrapped, strictly smallest wins):**
//!   - `Dict16`: When `0 < NDV <= 4,096` and `NDV < uuid_count`, stores frequency-sorted 16-lane
//!     byte-transposed binary dictionary (`16 * NDV` bytes) + compact `u8` / `varint` / `u16` row
//!     indices.
//!   - `Split16`: Transposes all `N` 16-byte UUIDs into 16 parallel byte planes (lane `0..15`) so
//!     shared timestamp, version, variant, and machine-prefix bytes compress tightly under Zstd.
//!   - Falls back to `Ok(None)` whenever the column is not UUID-dominated (`< 75%` of non-null
//!     rows) or does not strictly beat plain `ZstdStrings`.
//! - **Fast Binary Predicate Pushdown (`eval_uuid_eq_mask`):** Parses `target_str` into `[u8; 16]`
//!   and evaluates equality directly over binary lanes or the compact dictionary without
//!   formatting every UUID back to ASCII, matching brute-force string equality 100% (both
//!   case-sensitive and case-insensitive) across normal, braced, compact, mixed-case, and
//!   non-UUID outlier rows.
//! - **Strict CF4 Corrupt-Input Hardening:** Magic, version, reserved flag checks, pre-validated
//!   caps before every allocation, checked arithmetic, strict trailing-bit checks on bitmaps,
//!   exact end-of-buffer verification, and zero panics on malformed inputs.

use crate::storage::{
    zstd_decode_stream_bounded, zstd_decompress_bounded, zstd_pool, Result, StorageError,
    MAX_DECOMPRESSED_CHUNK_BYTES,
};
use std::collections::HashMap;

/// 4-byte magic header for binary `UuidZstd` column payloads.
pub const UUID_CODEC_MAGIC: [u8; 4] = *b"UUDZ";
/// Current wire format version for `UuidZstd`.
pub const UUID_CODEC_VERSION: u8 = 1;
/// Fixed uncompressed preamble length in bytes:
/// `[magic: 4B][version: 1B][flags: 1B][row_count: u32 LE][uncompressed_body_len: u32 LE]`.
pub const UUID_CODEC_HEADER_LEN: usize = 14;

/// Hard CF4 cap on rows per single encoded UUID column chunk.
pub const MAX_UUID_ROWS: usize = 1_048_576;
/// Maximum distinct 16-byte UUIDs eligible for `Dict16` inner encoding.
pub const MAX_UUID_DICT_ENTRIES: usize = 4_096;
/// Hard CF4 cap on uncompressed UUID codec body bytes (aligns with `MAX_DECOMPRESSED_CHUNK_BYTES`).
pub const MAX_UUID_UNCOMPRESSED_BYTES: usize = MAX_DECOMPRESSED_CHUNK_BYTES;

/// Fast sample size inspected by [`should_try_uuid_codec`].
const SAMPLE_NON_NULL_LIMIT: usize = 64;

// Flags byte layout:
// bits 0..=1: inner mode (0 = Split16, 1 = Dict16; 2..=3 reserved)
// bit  2:     FLAG_HAS_NULLS (presence bitmap present)
// bit  3:     FLAG_HAS_OUTLIERS (is_uuid bitmap + fallback string pool present)
// bit  4:     FLAG_COMPRESSED (body is Zstd-compressed)
// bits 5..=7: reserved (must be 0)
const MODE_MASK: u8 = 0b0000_0011;
const MODE_SPLIT16: u8 = 0;
const MODE_DICT16: u8 = 1;
const FLAG_HAS_NULLS: u8 = 1 << 2;
const FLAG_HAS_OUTLIERS: u8 = 1 << 3;
const FLAG_COMPRESSED: u8 = 1 << 4;
const KNOWN_FLAGS_MASK: u8 = MODE_MASK | FLAG_HAS_NULLS | FLAG_HAS_OUTLIERS | FLAG_COMPRESSED;

// Format-tag mode byte values:
// 0..=5: uniform single UuidFormat for all UUID rows
// 6:     2-bit palette (palette_len in 2..=4, palette bytes, 2-bit packed indices)
// 7:     4-bit nibble per UUID row (5..=6 distinct formats)
const FMT_MODE_PALETTE_2BIT: u8 = 6;
const FMT_MODE_NIBBLE_4BIT: u8 = 7;

// Dict16 index encoding tags:
const DICT_IDX_U8: u8 = 0;
const DICT_IDX_U16_LE: u8 = 1;
const DICT_IDX_VARINT: u8 = 2;

/// Inner binary encoding mode chosen by the adaptive race.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UuidInnerMode {
    /// 16 parallel byte planes (lane `0..15`), optimal for high-NDV / timestamp-prefixed UUIDs.
    Split16,
    /// Packed 16-lane binary dictionary (`<= 4,096` distinct 16B UUIDs) + compact row indices.
    Dict16,
}

/// Structural shape of a canonical UUID string (independent of hex casing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidShape {
    /// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (36 bytes)
    Hyphen,
    /// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` (38 bytes, Windows Sysmon `ProcessGuid`)
    Braced,
    /// `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` (32 bytes, no hyphens)
    Compact,
}

impl UuidShape {
    #[inline]
    pub const fn lower(self) -> UuidFormat {
        match self {
            Self::Hyphen => UuidFormat::LowerHyphen,
            Self::Braced => UuidFormat::LowerBraced,
            Self::Compact => UuidFormat::LowerCompact,
        }
    }

    #[inline]
    pub const fn upper(self) -> UuidFormat {
        match self {
            Self::Hyphen => UuidFormat::UpperHyphen,
            Self::Braced => UuidFormat::UpperBraced,
            Self::Compact => UuidFormat::UpperCompact,
        }
    }
}

/// Exact supported UUID string representations (losslessly round-tripped byte-for-byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum UuidFormat {
    LowerHyphen = 0,
    UpperHyphen = 1,
    LowerBraced = 2,
    UpperBraced = 3,
    LowerCompact = 4,
    UpperCompact = 5,
}

impl UuidFormat {
    #[inline]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::LowerHyphen),
            1 => Some(Self::UpperHyphen),
            2 => Some(Self::LowerBraced),
            3 => Some(Self::UpperBraced),
            4 => Some(Self::LowerCompact),
            5 => Some(Self::UpperCompact),
            _ => None,
        }
    }

    #[inline]
    pub const fn shape(self) -> UuidShape {
        match self {
            Self::LowerHyphen | Self::UpperHyphen => UuidShape::Hyphen,
            Self::LowerBraced | Self::UpperBraced => UuidShape::Braced,
            Self::LowerCompact | Self::UpperCompact => UuidShape::Compact,
        }
    }

    #[inline]
    pub const fn is_upper(self) -> bool {
        matches!(
            self,
            Self::UpperHyphen | Self::UpperBraced | Self::UpperCompact
        )
    }

    #[inline]
    pub const fn formatted_len(self) -> usize {
        match self.shape() {
            UuidShape::Compact => 32,
            UuidShape::Hyphen => 36,
            UuidShape::Braced => 38,
        }
    }
}

/// Observed hex letter casing while parsing a UUID string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedHexCasing {
    /// Contains only `'0'..='9'` (formats identically under lower and upper hex!).
    DigitsOnly,
    /// Contains at least one `'a'..='f'` and zero `'A'..='F'`.
    LowerOnly,
    /// Contains at least one `'A'..='F'` and zero `'a'..='f'`.
    UpperOnly,
    /// Contains both `'a'..='f'` and `'A'..='F'` (not representable by a uniform `UuidFormat`).
    Mixed,
}

#[inline]
fn decode_hex_nibble(b: u8, has_lower: &mut bool, has_upper: &mut bool) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => {
            *has_lower = true;
            Some(b - b'a' + 10)
        }
        b'A'..=b'F' => {
            *has_upper = true;
            Some(b - b'A' + 10)
        }
        _ => None,
    }
}

/// Parse a UUID string in any of the 3 canonical shapes (`Hyphen`, `Braced`, `Compact`) and any
/// hex casing (returning [`ParsedHexCasing::Mixed`] if both lower and upper hex digits occur).
///
/// Rejects leading/trailing whitespace, non-ASCII bytes, wrong hyphen positions, and wrong length.
pub fn parse_uuid_any_case(s: &str) -> Option<([u8; 16], UuidShape, ParsedHexCasing)> {
    let b = s.as_bytes();
    let (shape, hex_positions): (UuidShape, &[usize; 32]) = match b.len() {
        32 => {
            const POS: [usize; 32] = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            (UuidShape::Compact, &POS)
        }
        36 => {
            if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
                return None;
            }
            const POS: [usize; 32] = [
                0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 17, 19, 20, 21, 22, 24, 25, 26,
                27, 28, 29, 30, 31, 32, 33, 34, 35,
            ];
            (UuidShape::Hyphen, &POS)
        }
        38 => {
            if b[0] != b'{'
                || b[37] != b'}'
                || b[9] != b'-'
                || b[14] != b'-'
                || b[19] != b'-'
                || b[24] != b'-'
            {
                return None;
            }
            const POS: [usize; 32] = [
                1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 18, 20, 21, 22, 23, 25, 26, 27,
                28, 29, 30, 31, 32, 33, 34, 35, 36,
            ];
            (UuidShape::Braced, &POS)
        }
        _ => return None,
    };

    let mut out = [0u8; 16];
    let mut has_lower = false;
    let mut has_upper = false;
    let mut i = 0usize;
    while i < 16 {
        let hi = decode_hex_nibble(b[hex_positions[i * 2]], &mut has_lower, &mut has_upper)?;
        let lo = decode_hex_nibble(b[hex_positions[i * 2 + 1]], &mut has_lower, &mut has_upper)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    let casing = match (has_lower, has_upper) {
        (false, false) => ParsedHexCasing::DigitsOnly,
        (true, false) => ParsedHexCasing::LowerOnly,
        (false, true) => ParsedHexCasing::UpperOnly,
        (true, true) => ParsedHexCasing::Mixed,
    };
    Some((out, shape, casing))
}

/// Parse a UUID string strictly matching one of the 6 uniform [`UuidFormat`] representations.
///
/// Mixed-case strings return `None` so they are routed verbatim to the fallback outlier pool.
#[inline]
pub fn parse_uuid_exact(s: &str) -> Option<([u8; 16], UuidShape, ParsedHexCasing)> {
    let parsed = parse_uuid_any_case(s)?;
    if parsed.2 == ParsedHexCasing::Mixed {
        return None;
    }
    Some(parsed)
}

/// Format a 16-byte UUID back into its exact original string representation.
pub fn format_uuid(bytes: &[u8; 16], fmt: UuidFormat) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let hex = if fmt.is_upper() { HEX_UPPER } else { HEX_LOWER };

    let mut buf = [0u8; 38];
    let mut p = 0usize;
    let braced = fmt.shape() == UuidShape::Braced;
    let hyphenated = fmt.shape() != UuidShape::Compact;
    if braced {
        buf[p] = b'{';
        p += 1;
    }
    for (idx, &byte) in bytes.iter().enumerate() {
        if hyphenated && matches!(idx, 4 | 6 | 8 | 10) {
            buf[p] = b'-';
            p += 1;
        }
        buf[p] = hex[(byte >> 4) as usize];
        buf[p + 1] = hex[(byte & 0x0F) as usize];
        p += 2;
    }
    if braced {
        buf[p] = b'}';
        p += 1;
    }
    debug_assert_eq!(p, fmt.formatted_len());
    // Every written byte is strictly ASCII ('0'-'9', 'a'-'f', 'A'-'F', '-', '{', '}').
    String::from_utf8(buf[..p].to_vec()).expect("UUID formatting emits valid ASCII")
}

/// Fast strided sample heuristic: probes up to 64 evenly distributed buckets across `values`
/// (taking the first non-null value in each bucket) and returns `true` iff `>= 75%` of sampled
/// non-null values parse as exact formatted UUIDs.
///
/// Strided bucketing protects multi-source stripes sorted by `(source_type_id, event_time_ms, id)`
/// from falsely skipping `UuidZstd` when the leading source type stores non-UUID strings.
pub fn should_try_uuid_codec(values: &[Option<&str>]) -> bool {
    let n = values.len();
    if n == 0 {
        return false;
    }
    let buckets = SAMPLE_NON_NULL_LIMIT.min(n);
    let mut non_null = 0usize;
    let mut uuid_ok = 0usize;
    for b in 0..buckets {
        let start = b.saturating_mul(n) / buckets;
        let end = (b + 1).saturating_mul(n) / buckets;
        for v in &values[start..end] {
            if let Some(s) = *v {
                non_null += 1;
                if parse_uuid_exact(s).is_some() {
                    uuid_ok += 1;
                }
                break;
            }
        }
    }
    non_null > 0 && uuid_ok.saturating_mul(4) >= non_null.saturating_mul(3)
}

/// Inspect the inner encoding mode (`Split16` vs `Dict16`) of a `UuidZstd` payload header.
pub fn inspect_uuid_inner_mode(bytes: &[u8]) -> Result<UuidInnerMode> {
    let hdr = parse_header(bytes, None)?;
    Ok(hdr.mode)
}

#[inline]
pub(crate) const fn varint_u32_len(v: u32) -> usize {
    if v < (1 << 7) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 21) {
        3
    } else if v < (1 << 28) {
        4
    } else {
        5
    }
}

/// Compute exact uncompressed byte length for `ZstdStrings` baseline (matching
/// `writer.rs::write_presence` + `dedup_flag = 0` + varint lengths + UTF-8 payload) using checked
/// arithmetic BEFORE any heap allocation. Returns `None` if row count, string length, or total
/// bytes would exceed `MAX_UUID_UNCOMPRESSED_BYTES`.
pub(crate) fn encode_plain_zstd_strings_baseline_if_fits(
    values: &[Option<&str>],
    zstd_level: i32,
) -> Result<Option<Vec<u8>>> {
    let n = values.len();
    let Ok(n_u32) = u32::try_from(n) else {
        return Ok(None);
    };
    let present_count = values.iter().filter(|v| v.is_some()).count();
    let presence_mode: u8 = if present_count == n {
        1 // all_true
    } else if present_count == 0 {
        2 // all_false
    } else {
        0 // mixed bitmap follows
    };
    // `writer.rs::write_presence`: `[len: u32 LE][mode: u8][optional bitmap]` + `[dedup_flag: u8]`
    let mut raw_len: usize = 6;
    if presence_mode == 0 {
        let Some(next) = raw_len.checked_add(n.div_ceil(8)) else {
            return Ok(None);
        };
        raw_len = next;
    }
    for v in values {
        let len = v.map_or(0, str::len);
        let Ok(len_u32) = u32::try_from(len) else {
            return Ok(None);
        };
        let Some(next) = raw_len
            .checked_add(varint_u32_len(len_u32))
            .and_then(|s| s.checked_add(len))
        else {
            return Ok(None);
        };
        if next > MAX_UUID_UNCOMPRESSED_BYTES {
            return Ok(None);
        }
        raw_len = next;
    }

    let mut raw = Vec::with_capacity(raw_len);
    raw.extend_from_slice(&n_u32.to_le_bytes());
    raw.push(presence_mode);
    if presence_mode == 0 {
        let bm_start = raw.len();
        raw.resize(bm_start + n.div_ceil(8), 0);
        for (i, v) in values.iter().enumerate() {
            if v.is_some() {
                raw[bm_start + i / 8] |= 1u8 << (i % 8);
            }
        }
    }
    raw.push(0); // dedup_bm = None
    for v in values {
        write_varint_u32(v.map_or(0, str::len) as u32, &mut raw);
    }
    for v in values {
        if let Some(s) = *v {
            raw.extend_from_slice(s.as_bytes());
        }
    }
    debug_assert_eq!(raw.len(), raw_len);
    Ok(Some(zstd_pool::compress(&raw, zstd_level)?))
}

/// Encode a string column as plain length-prefixed UTF-8 + Zstd (exact wire-size equivalent of
/// `ColumnCodec::ZstdStrings` / `writer.rs::encode_plain_strings`) used as the race baseline for
/// [`encode_uuid_column`].
///
/// Pre-validates total uncompressed length with checked arithmetic before allocating, returning
/// `Err(StorageError::Corrupt)` if the uncompressed column exceeds `MAX_UUID_UNCOMPRESSED_BYTES`.
pub fn encode_plain_zstd_strings_baseline(
    values: &[Option<&str>],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    encode_plain_zstd_strings_baseline_if_fits(values, zstd_level)?.ok_or_else(|| {
        corrupt(format!(
            "baseline uncompressed size exceeds safety cap {MAX_UUID_UNCOMPRESSED_BYTES}"
        ))
    })
}

/// Encode a UUID-dominated string column using adaptive `UuidZstd` (`Dict16` vs `Split16` race).
///
/// Returns:
/// - `Ok(Some(bytes))` when `>= 75%` of non-null rows parse as formatted UUIDs AND the winning
///   binary encoding is strictly smaller than plain `ZstdStrings` at `zstd_level` (or when plain
///   `ZstdStrings` would exceed `MAX_DECOMPRESSED_CHUNK_BYTES` while `UuidZstd` fits cleanly).
/// - `Ok(None)` when the column is empty, all-null, not UUID-dominated (`< 75%`), or does not
///   strictly beat plain `ZstdStrings`.
pub fn encode_uuid_column(values: &[Option<&str>], zstd_level: i32) -> Result<Option<Vec<u8>>> {
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() > MAX_UUID_ROWS {
        return Err(corrupt(format!(
            "row count {} exceeds MAX_UUID_ROWS {}",
            values.len(),
            MAX_UUID_ROWS
        )));
    }
    if !should_try_uuid_codec(values) {
        return Ok(None);
    }

    let parsed = parse_column_rows(values);
    if parsed.uuid_count == 0
        || parsed.uuid_count.saturating_mul(4) < parsed.present_count.saturating_mul(3)
    {
        return Ok(None);
    }

    let best = encode_parsed_column_best(&parsed, zstd_level)?;
    match encode_plain_zstd_strings_baseline_if_fits(values, zstd_level)? {
        Some(baseline) if best.len() >= baseline.len() => Ok(None),
        Some(_) | None => Ok(Some(best)),
    }
}

/// Unconditionally encode any string column (including empty, all-null, or tiny test stripes)
/// into the `UuidZstd` wire format, running the `Dict16` vs `Split16` race when applicable.
pub fn encode_uuid_column_unconditional(
    values: &[Option<&str>],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    if values.len() > MAX_UUID_ROWS {
        return Err(corrupt(format!(
            "row count {} exceeds MAX_UUID_ROWS {}",
            values.len(),
            MAX_UUID_ROWS
        )));
    }
    let parsed = parse_column_rows(values);
    encode_parsed_column_best(&parsed, zstd_level)
}

/// Decode a `UuidZstd` payload back into exact `Vec<Option<String>>` preserving casing, hyphens,
/// `{...}` braces, nulls, and non-UUID outliers byte-for-byte.
pub fn decode_uuid_column(bytes: &[u8], expected_rows: usize) -> Result<Vec<Option<String>>> {
    let decoded = decode_envelope_and_body(bytes, expected_rows)?;
    let body = decoded.body.as_slice();
    let n = decoded.header.row_count;
    if n == 0 {
        if !body.is_empty() {
            return Err(corrupt("non-empty body for 0-row UUID column"));
        }
        return Ok(Vec::new());
    }

    let mut pos = 0usize;
    let presence = if decoded.header.has_nulls {
        Some(read_bitmap(body, &mut pos, n, "presence")?)
    } else {
        None
    };
    let present_count = match &presence {
        Some(bm) => count_bitmap_ones(bm, n),
        None => n,
    };

    let is_uuid = if decoded.header.has_outliers {
        Some(read_bitmap(body, &mut pos, present_count, "is_uuid")?)
    } else {
        None
    };
    let uuid_count = match &is_uuid {
        Some(bm) => count_bitmap_ones(bm, present_count),
        None => present_count,
    };
    let outlier_count = present_count.saturating_sub(uuid_count);

    let formats = if uuid_count > 0 {
        read_format_tags(body, &mut pos, uuid_count)?
    } else {
        DecodedFormats::Uniform(UuidFormat::LowerHyphen)
    };

    let uuid_strings = if uuid_count > 0 {
        match decoded.header.mode {
            UuidInnerMode::Split16 => decode_split16_strings(body, &mut pos, uuid_count, &formats)?,
            UuidInnerMode::Dict16 => decode_dict16_strings(body, &mut pos, uuid_count, &formats)?,
        }
    } else {
        Vec::new()
    };

    let outliers = if decoded.header.has_outliers {
        read_outlier_strings(body, &mut pos, outlier_count)?
    } else {
        Vec::new()
    };

    if pos != body.len() {
        return Err(corrupt(format!(
            "trailing garbage in UUID column body: consumed {pos} of {} bytes",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(n);
    let mut u_iter = uuid_strings.into_iter();
    let mut o_iter = outliers.into_iter();
    let mut p_idx = 0usize;
    for row in 0..n {
        let is_present = presence.as_ref().is_none_or(|bm| get_bit(bm, row));
        if !is_present {
            out.push(None);
            continue;
        }
        let row_is_uuid = is_uuid.as_ref().is_none_or(|bm| get_bit(bm, p_idx));
        p_idx += 1;
        if row_is_uuid {
            let s = u_iter
                .next()
                .ok_or_else(|| corrupt("internal UUID count mismatch"))?;
            out.push(Some(s));
        } else {
            let s = o_iter
                .next()
                .ok_or_else(|| corrupt("internal outlier count mismatch"))?;
            out.push(Some(s));
        }
    }
    Ok(out)
}

/// Fast binary equality predicate pushdown over an encoded `UuidZstd` column.
///
/// Parses `target_str` into `[u8; 16]` and scans packed binary UUID lanes / dictionary entries
/// directly without string-formatting every row. Matches brute-force string equality 100%
/// (both case-sensitive and ASCII case-insensitive) across lowercase, uppercase, braced `{...}`,
/// compact, mixed-case, null, and non-UUID outlier rows.
pub fn eval_uuid_eq_mask(
    bytes: &[u8],
    expected_rows: usize,
    target_str: &str,
    case_insensitive: bool,
) -> Result<Option<Vec<bool>>> {
    let decoded = decode_envelope_and_body(bytes, expected_rows)?;
    let body = decoded.body.as_slice();
    let n = decoded.header.row_count;
    if n == 0 {
        if !body.is_empty() {
            return Err(corrupt("non-empty body for 0-row UUID column"));
        }
        return Ok(Some(Vec::new()));
    }

    let mut pos = 0usize;
    let presence = if decoded.header.has_nulls {
        Some(read_bitmap(body, &mut pos, n, "presence")?)
    } else {
        None
    };
    let present_count = match &presence {
        Some(bm) => count_bitmap_ones(bm, n),
        None => n,
    };

    let is_uuid = if decoded.header.has_outliers {
        Some(read_bitmap(body, &mut pos, present_count, "is_uuid")?)
    } else {
        None
    };
    let uuid_count = match &is_uuid {
        Some(bm) => count_bitmap_ones(bm, present_count),
        None => present_count,
    };
    let outlier_count = present_count.saturating_sub(uuid_count);

    let formats = if uuid_count > 0 {
        read_format_tags(body, &mut pos, uuid_count)?
    } else {
        DecodedFormats::Uniform(UuidFormat::LowerHyphen)
    };

    // Determine whether any `is_uuid == 1` row can possibly match `target_str`.
    let binary_target: Option<([u8; 16], UuidShape, ParsedHexCasing)> =
        match parse_uuid_any_case(target_str) {
            Some((tb, shape, casing)) => {
                // Mixed-case target can NEVER match a uniform-case UUID row when case-sensitive.
                if !case_insensitive && casing == ParsedHexCasing::Mixed {
                    None
                } else if !formats.can_ever_match(shape, casing, case_insensitive) {
                    None
                } else {
                    Some((tb, shape, casing))
                }
            }
            None => None,
        };

    // Evaluate UUID section (still structurally validating every section for CF4 safety!).
    let uuid_matches: Vec<bool> = if uuid_count > 0 {
        match decoded.header.mode {
            UuidInnerMode::Split16 => eval_split16_eq(
                body,
                &mut pos,
                uuid_count,
                &formats,
                binary_target,
                case_insensitive,
            )?,
            UuidInnerMode::Dict16 => eval_dict16_eq(
                body,
                &mut pos,
                uuid_count,
                &formats,
                binary_target,
                case_insensitive,
            )?,
        }
    } else {
        Vec::new()
    };

    let outlier_matches: Vec<bool> = if decoded.header.has_outliers {
        eval_outliers_eq(body, &mut pos, outlier_count, target_str, case_insensitive)?
    } else {
        Vec::new()
    };

    if pos != body.len() {
        return Err(corrupt(format!(
            "trailing garbage in UUID column body: consumed {pos} of {} bytes",
            body.len()
        )));
    }

    let mut mask = vec![false; n];
    let mut u_idx = 0usize;
    let mut o_idx = 0usize;
    let mut p_idx = 0usize;
    for (row, slot) in mask.iter_mut().enumerate() {
        let is_present = presence.as_ref().is_none_or(|bm| get_bit(bm, row));
        if !is_present {
            continue;
        }
        let row_is_uuid = is_uuid.as_ref().is_none_or(|bm| get_bit(bm, p_idx));
        p_idx += 1;
        if row_is_uuid {
            *slot = uuid_matches[u_idx];
            u_idx += 1;
        } else {
            *slot = outlier_matches[o_idx];
            o_idx += 1;
        }
    }
    Ok(Some(mask))
}

// =============================================================================
// Internal Encoder Helpers
// =============================================================================

struct ParsedColumn<'a> {
    row_count: usize,
    has_nulls: bool,
    present_count: usize,
    presence: Vec<u8>,
    has_outliers: bool,
    is_uuid: Vec<u8>,
    uuid_count: usize,
    uuids: Vec<[u8; 16]>,
    resolved_formats: Vec<UuidFormat>,
    uniform_format: Option<UuidFormat>,
    outliers: Vec<&'a str>,
}

fn parse_column_rows<'a>(values: &[Option<&'a str>]) -> ParsedColumn<'a> {
    let row_count = values.len();
    let mut presence = vec![0u8; row_count.div_ceil(8)];
    let mut present_count = 0usize;
    let mut has_nulls = false;

    for (i, v) in values.iter().enumerate() {
        if v.is_some() {
            presence[i / 8] |= 1u8 << (i % 8);
            present_count += 1;
        } else {
            has_nulls = true;
        }
    }

    let mut is_uuid = vec![0u8; present_count.div_ceil(8)];
    let mut uuids = Vec::with_capacity(present_count);
    let mut raw_meta: Vec<(UuidShape, ParsedHexCasing)> = Vec::with_capacity(present_count);
    let mut outliers = Vec::new();
    let mut p_idx = 0usize;

    // Track dominant casing per shape so all-digit UUIDs (e.g. `{00000000-...}`) adopt the
    // column's dominant casing and preserve a uniform 1-byte format tag!
    let mut shape_lower = [0usize; 3];
    let mut shape_upper = [0usize; 3];

    for v in values {
        let Some(s) = *v else {
            continue;
        };
        if let Some((bytes, shape, casing)) = parse_uuid_exact(s) {
            is_uuid[p_idx / 8] |= 1u8 << (p_idx % 8);
            uuids.push(bytes);
            raw_meta.push((shape, casing));
            let si = match shape {
                UuidShape::Hyphen => 0,
                UuidShape::Braced => 1,
                UuidShape::Compact => 2,
            };
            match casing {
                ParsedHexCasing::LowerOnly => shape_lower[si] += 1,
                ParsedHexCasing::UpperOnly => shape_upper[si] += 1,
                ParsedHexCasing::DigitsOnly | ParsedHexCasing::Mixed => {}
            }
        } else {
            outliers.push(s);
        }
        p_idx += 1;
    }

    let mut resolved_formats = Vec::with_capacity(raw_meta.len());
    let mut first_fmt: Option<UuidFormat> = None;
    let mut all_same = true;
    for (shape, casing) in raw_meta {
        let si = match shape {
            UuidShape::Hyphen => 0,
            UuidShape::Braced => 1,
            UuidShape::Compact => 2,
        };
        let fmt = match casing {
            ParsedHexCasing::LowerOnly => shape.lower(),
            ParsedHexCasing::UpperOnly => shape.upper(),
            ParsedHexCasing::DigitsOnly => {
                if shape_upper[si] > shape_lower[si] {
                    shape.upper()
                } else {
                    shape.lower()
                }
            }
            ParsedHexCasing::Mixed => unreachable!("parse_uuid_exact rejects mixed case"),
        };
        match first_fmt {
            None => first_fmt = Some(fmt),
            Some(f) if f != fmt => all_same = false,
            _ => {}
        }
        resolved_formats.push(fmt);
    }

    let uuid_count = uuids.len();
    let has_outliers = !outliers.is_empty();
    let uniform_format = if all_same { first_fmt } else { None };

    ParsedColumn {
        row_count,
        has_nulls,
        present_count,
        presence,
        has_outliers,
        is_uuid,
        uuid_count,
        uuids,
        resolved_formats,
        uniform_format,
        outliers,
    }
}

fn encode_parsed_column_best(parsed: &ParsedColumn<'_>, zstd_level: i32) -> Result<Vec<u8>> {
    // 1. Build Split16 candidate (always valid, even for 0 rows or 0 UUIDs).
    let split_body = build_body_split16(parsed)?;
    let mut best = wrap_envelope(parsed, UuidInnerMode::Split16, &split_body, zstd_level)?;

    // 2. Race Dict16 candidate whenever 0 < NDV <= MAX_UUID_DICT_ENTRIES and NDV < uuid_count.
    if parsed.uuid_count > 1 {
        if let Some(dict_body) = try_build_body_dict16(parsed)? {
            let dict_wire = wrap_envelope(parsed, UuidInnerMode::Dict16, &dict_body, zstd_level)?;
            if dict_wire.len() < best.len() {
                best = dict_wire;
            }
        }
    }

    Ok(best)
}

fn write_common_prefix(parsed: &ParsedColumn<'_>, out: &mut Vec<u8>) {
    if parsed.has_nulls {
        out.extend_from_slice(&parsed.presence);
    }
    if parsed.has_outliers {
        out.extend_from_slice(&parsed.is_uuid);
    }
    if parsed.uuid_count > 0 {
        write_format_tags(parsed, out);
    }
}

fn write_format_tags(parsed: &ParsedColumn<'_>, out: &mut Vec<u8>) {
    if let Some(uniform) = parsed.uniform_format {
        out.push(uniform as u8);
        return;
    }
    // Collect distinct formats in deterministic ascending tag order.
    let mut seen = [false; 6];
    for &f in &parsed.resolved_formats {
        seen[f as usize] = true;
    }
    let mut palette = [0u8; 6];
    let mut palette_len = 0usize;
    let mut reverse_lut = [0u8; 6];
    for (tag, &is_present) in seen.iter().enumerate() {
        if is_present {
            reverse_lut[tag] = palette_len as u8;
            palette[palette_len] = tag as u8;
            palette_len += 1;
        }
    }

    if palette_len <= 4 {
        out.push(FMT_MODE_PALETTE_2BIT);
        out.push(palette_len as u8);
        out.extend_from_slice(&palette[..palette_len]);
        let packed_len = parsed.uuid_count.div_ceil(4);
        let start = out.len();
        out.resize(start + packed_len, 0);
        for (i, &f) in parsed.resolved_formats.iter().enumerate() {
            let code = reverse_lut[f as usize];
            out[start + i / 4] |= code << ((i % 4) * 2);
        }
    } else {
        out.push(FMT_MODE_NIBBLE_4BIT);
        let packed_len = parsed.uuid_count.div_ceil(2);
        let start = out.len();
        out.resize(start + packed_len, 0);
        for (i, &f) in parsed.resolved_formats.iter().enumerate() {
            let tag = f as u8;
            out[start + i / 2] |= tag << ((i % 2) * 4);
        }
    }
}

fn format_tags_encoded_len(parsed: &ParsedColumn<'_>) -> usize {
    if parsed.uuid_count == 0 {
        return 0;
    }
    if parsed.uniform_format.is_some() {
        return 1;
    }
    let mut seen = [false; 6];
    for &f in &parsed.resolved_formats {
        seen[f as usize] = true;
    }
    let palette_len = seen.iter().filter(|&&b| b).count();
    if palette_len <= 4 {
        2 + palette_len + parsed.uuid_count.div_ceil(4)
    } else {
        1 + parsed.uuid_count.div_ceil(2)
    }
}

fn common_prefix_encoded_len(parsed: &ParsedColumn<'_>) -> usize {
    let mut total = 0usize;
    if parsed.has_nulls {
        total += parsed.presence.len();
    }
    if parsed.has_outliers {
        total += parsed.is_uuid.len();
    }
    total + format_tags_encoded_len(parsed)
}

fn outliers_encoded_len(parsed: &ParsedColumn<'_>) -> Result<usize> {
    if !parsed.has_outliers {
        return Ok(0);
    }
    let mut total = 0usize;
    for s in &parsed.outliers {
        let len_u32 = u32::try_from(s.len()).map_err(|_| corrupt("outlier string exceeds u32"))?;
        total = total
            .checked_add(varint_u32_len(len_u32))
            .and_then(|v| v.checked_add(s.len()))
            .ok_or_else(|| corrupt("outlier pool length overflow"))?;
        ensure_body_within_cap(total)?;
    }
    Ok(total)
}

fn write_outliers(parsed: &ParsedColumn<'_>, out: &mut Vec<u8>) -> Result<()> {
    if !parsed.has_outliers {
        return Ok(());
    }
    let needed = outliers_encoded_len(parsed)?;
    let final_len = out
        .len()
        .checked_add(needed)
        .ok_or_else(|| corrupt("UUID body length overflow appending outliers"))?;
    ensure_body_within_cap(final_len)?;
    for s in &parsed.outliers {
        write_varint_u32(s.len() as u32, out);
    }
    for s in &parsed.outliers {
        out.extend_from_slice(s.as_bytes());
    }
    Ok(())
}

fn build_body_split16(parsed: &ParsedColumn<'_>) -> Result<Vec<u8>> {
    if parsed.row_count == 0 {
        return Ok(Vec::new());
    }
    let prefix_len = common_prefix_encoded_len(parsed);
    let planes_len = parsed
        .uuid_count
        .checked_mul(16)
        .ok_or_else(|| corrupt("Split16 plane size overflow"))?;
    let outlier_len = outliers_encoded_len(parsed)?;
    let exact_len = prefix_len
        .checked_add(planes_len)
        .and_then(|v| v.checked_add(outlier_len))
        .ok_or_else(|| corrupt("Split16 uncompressed body size overflow"))?;
    ensure_body_within_cap(exact_len)?;

    let mut body = Vec::with_capacity(exact_len);
    write_common_prefix(parsed, &mut body);

    // 16 parallel byte planes (lane 0..15).
    if parsed.uuid_count > 0 {
        for lane in 0..16 {
            for uuid in &parsed.uuids {
                body.push(uuid[lane]);
            }
        }
    }

    write_outliers(parsed, &mut body)?;
    debug_assert_eq!(body.len(), exact_len);
    Ok(body)
}

fn try_build_body_dict16(parsed: &ParsedColumn<'_>) -> Result<Option<Vec<u8>>> {
    let mut counts: HashMap<[u8; 16], usize> =
        HashMap::with_capacity(parsed.uuid_count.min(MAX_UUID_DICT_ENTRIES + 1));
    for &u in &parsed.uuids {
        if let Some(c) = counts.get_mut(&u) {
            *c += 1;
        } else {
            if counts.len() >= MAX_UUID_DICT_ENTRIES {
                return Ok(None);
            }
            counts.insert(u, 1);
        }
    }

    let ndv = counts.len();
    if ndv == 0 || ndv >= parsed.uuid_count {
        return Ok(None);
    }

    // Sort dictionary deterministically by (descending frequency, ascending bytes) so hot UUIDs
    // receive small codes `0..127` (1-byte varints on Zipfian workloads).
    let mut entries: Vec<([u8; 16], usize)> = counts.into_iter().collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut code_map: HashMap<[u8; 16], u16> = HashMap::with_capacity(ndv);
    for (idx, (u, _)) in entries.iter().enumerate() {
        code_map.insert(*u, idx as u16);
    }

    let mut codes = Vec::with_capacity(parsed.uuid_count);
    for u in &parsed.uuids {
        codes.push(code_map[u]);
    }

    let (idx_enc, codes_bytes_len) = if ndv <= 256 {
        (DICT_IDX_U8, codes.len())
    } else {
        let varint_bytes: usize = codes.iter().map(|&c| if c < 128 { 1 } else { 2 }).sum();
        let u16_bytes = codes
            .len()
            .checked_mul(2)
            .ok_or_else(|| corrupt("Dict16 u16 index size overflow"))?;
        if varint_bytes < u16_bytes {
            (DICT_IDX_VARINT, varint_bytes)
        } else {
            (DICT_IDX_U16_LE, u16_bytes)
        }
    };

    let prefix_len = common_prefix_encoded_len(parsed);
    let dict_bytes_len = ndv
        .checked_mul(16)
        .ok_or_else(|| corrupt("Dict16 dictionary byte size overflow"))?;
    let outlier_len = outliers_encoded_len(parsed)?;
    let exact_len = prefix_len
        .checked_add(varint_u32_len(ndv as u32))
        .and_then(|v| v.checked_add(dict_bytes_len))
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(codes_bytes_len))
        .and_then(|v| v.checked_add(outlier_len))
        .ok_or_else(|| corrupt("Dict16 uncompressed body size overflow"))?;
    ensure_body_within_cap(exact_len)?;

    let mut body = Vec::with_capacity(exact_len);
    write_common_prefix(parsed, &mut body);

    write_varint_u32(ndv as u32, &mut body);

    // Store dictionary transposed across 16 byte planes so shared prefixes/versions/variants in
    // dictionary entries also compress tightly under Zstd.
    for lane in 0..16 {
        for (u, _) in &entries {
            body.push(u[lane]);
        }
    }

    body.push(idx_enc);
    match idx_enc {
        DICT_IDX_U8 => {
            for &c in &codes {
                body.push(c as u8);
            }
        }
        DICT_IDX_VARINT => {
            for &c in &codes {
                write_varint_u32(u32::from(c), &mut body);
            }
        }
        DICT_IDX_U16_LE => {
            for &c in &codes {
                body.extend_from_slice(&c.to_le_bytes());
            }
        }
        _ => unreachable!(),
    }

    write_outliers(parsed, &mut body)?;
    debug_assert_eq!(body.len(), exact_len);
    Ok(Some(body))
}

fn wrap_envelope(
    parsed: &ParsedColumn<'_>,
    mode: UuidInnerMode,
    body: &[u8],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    ensure_body_within_cap(body.len())?;
    let row_count_u32 =
        u32::try_from(parsed.row_count).map_err(|_| corrupt("row count overflows u32"))?;
    let body_len_u32 =
        u32::try_from(body.len()).map_err(|_| corrupt("uncompressed body exceeds u32"))?;

    let (stored_body, is_compressed): (Vec<u8>, bool) = if body.is_empty() {
        (Vec::new(), false)
    } else {
        let compressed = zstd_pool::compress(body, zstd_level)?;
        if compressed.len() < body.len() {
            (compressed, true)
        } else {
            (body.to_vec(), false)
        }
    };

    let mut flags = match mode {
        UuidInnerMode::Split16 => MODE_SPLIT16,
        UuidInnerMode::Dict16 => MODE_DICT16,
    };
    if parsed.has_nulls {
        flags |= FLAG_HAS_NULLS;
    }
    if parsed.has_outliers {
        flags |= FLAG_HAS_OUTLIERS;
    }
    if is_compressed {
        flags |= FLAG_COMPRESSED;
    }

    let mut out = Vec::with_capacity(UUID_CODEC_HEADER_LEN + stored_body.len());
    out.extend_from_slice(&UUID_CODEC_MAGIC);
    out.push(UUID_CODEC_VERSION);
    out.push(flags);
    out.extend_from_slice(&row_count_u32.to_le_bytes());
    out.extend_from_slice(&body_len_u32.to_le_bytes());
    out.extend_from_slice(&stored_body);
    Ok(out)
}

// =============================================================================
// Internal Decoder & Predicate Evaluation Helpers (CF4-Hardened)
// =============================================================================

struct ParsedHeader {
    mode: UuidInnerMode,
    has_nulls: bool,
    has_outliers: bool,
    compressed: bool,
    row_count: usize,
    uncompressed_body_len: usize,
}

struct DecodedEnvelope {
    header: ParsedHeader,
    body: Vec<u8>,
}

fn parse_header(bytes: &[u8], expected_rows: Option<usize>) -> Result<ParsedHeader> {
    if bytes.len() < UUID_CODEC_HEADER_LEN {
        return Err(corrupt(format!(
            "truncated UUID codec header: {} < {UUID_CODEC_HEADER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..4] != UUID_CODEC_MAGIC {
        return Err(corrupt(format!(
            "invalid UUID codec magic: {:?}",
            &bytes[0..4]
        )));
    }
    let version = bytes[4];
    if version != UUID_CODEC_VERSION {
        return Err(StorageError::UnsupportedVersion(u32::from(version)));
    }
    let flags = bytes[5];
    if (flags & !KNOWN_FLAGS_MASK) != 0 {
        return Err(corrupt(format!(
            "unknown reserved flags in UUID codec header: {flags:#04x}"
        )));
    }
    let mode = match flags & MODE_MASK {
        MODE_SPLIT16 => UuidInnerMode::Split16,
        MODE_DICT16 => UuidInnerMode::Dict16,
        other => {
            return Err(corrupt(format!(
                "invalid UUID codec inner mode tag: {other}"
            )));
        }
    };
    let row_count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if row_count > MAX_UUID_ROWS {
        return Err(corrupt(format!(
            "UUID codec row count {row_count} exceeds cap {MAX_UUID_ROWS}"
        )));
    }
    if let Some(exp) = expected_rows {
        if row_count != exp {
            return Err(corrupt(format!(
                "UUID codec row count mismatch: header has {row_count}, caller expected {exp}"
            )));
        }
    }
    let uncompressed_body_len =
        u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    if uncompressed_body_len > MAX_UUID_UNCOMPRESSED_BYTES {
        return Err(corrupt(format!(
            "UUID codec uncompressed body len {uncompressed_body_len} exceeds cap {MAX_UUID_UNCOMPRESSED_BYTES}"
        )));
    }
    let has_nulls = (flags & FLAG_HAS_NULLS) != 0;
    let has_outliers = (flags & FLAG_HAS_OUTLIERS) != 0;
    let compressed = (flags & FLAG_COMPRESSED) != 0;
    if row_count == 0
        && (has_nulls
            || has_outliers
            || compressed
            || mode != UuidInnerMode::Split16
            || uncompressed_body_len != 0)
    {
        return Err(corrupt(
            "0-row UUID frame cannot set mode=Dict16, has_nulls, has_outliers, compressed, or non-zero body len",
        ));
    }
    Ok(ParsedHeader {
        mode,
        has_nulls,
        has_outliers,
        compressed,
        row_count,
        uncompressed_body_len,
    })
}

/// Zero-amplification CF4-checked Zstd decompression shared by `UUDZ`, `CLN1`, and `FDE1`.
///
/// Pre-validates the RFC 8878 Zstd frame header (`frameContentSize`) with zero allocation before
/// decompressing, and routes extreme-ratio large frames (`expected_len > 1 MiB` and
/// `expected_len > payload.len() * 64`) through bounded streaming decompression so even a forged
/// ~26-byte frame declaring matching `64 MiB` FCS cannot trigger a 64 MiB upfront `Vec` allocation.
pub(crate) fn zstd_decompress_exact_checked(
    kind: &'static str,
    payload: &[u8],
    expected_len: usize,
    cap: usize,
) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Err(StorageError::Corrupt {
            kind,
            detail: "compressed flag set with 0 uncompressed body len".into(),
        });
    }
    if expected_len > cap {
        return Err(StorageError::Corrupt {
            kind,
            detail: format!("declared uncompressed body len {expected_len} exceeds cap {cap}"),
        });
    }
    match zstd::zstd_safe::get_frame_content_size(payload) {
        Err(_) => {
            return Err(StorageError::Corrupt {
                kind,
                detail: "invalid or truncated Zstd frame header".into(),
            });
        }
        Ok(None) => {
            return Err(StorageError::Corrupt {
                kind,
                detail: "Zstd frame missing required content size".into(),
            });
        }
        Ok(Some(fcs)) => {
            if fcs != expected_len as u64 {
                return Err(StorageError::Corrupt {
                    kind,
                    detail: format!(
                        "Zstd frame content size {fcs} != declared uncompressed body len {expected_len}"
                    ),
                });
            }
        }
    }

    const STREAM_GUARD_MIN_BYTES: usize = 1024 * 1024;
    const STREAM_GUARD_MAX_RATIO: usize = 64;
    let decomp = if expected_len > STREAM_GUARD_MIN_BYTES
        && expected_len > payload.len().saturating_mul(STREAM_GUARD_MAX_RATIO)
    {
        zstd_decode_stream_bounded(payload, expected_len).map_err(|e| StorageError::Corrupt {
            kind,
            detail: format!("bounded streaming Zstd decode failed: {e}"),
        })?
    } else {
        zstd_decompress_bounded(payload, expected_len).map_err(|e| StorageError::Corrupt {
            kind,
            detail: format!("bounded bulk Zstd decode failed: {e}"),
        })?
    };

    if decomp.len() != expected_len {
        return Err(StorageError::Corrupt {
            kind,
            detail: format!(
                "decompressed body len {} != header declared {expected_len}",
                decomp.len()
            ),
        });
    }
    Ok(decomp)
}

fn decode_envelope_and_body(bytes: &[u8], expected_rows: usize) -> Result<DecodedEnvelope> {
    let header = parse_header(bytes, Some(expected_rows))?;
    let payload = &bytes[UUID_CODEC_HEADER_LEN..];
    let body = if header.compressed {
        zstd_decompress_exact_checked(
            "UuidZstd",
            payload,
            header.uncompressed_body_len,
            MAX_UUID_UNCOMPRESSED_BYTES,
        )?
    } else {
        if payload.len() != header.uncompressed_body_len {
            return Err(corrupt(format!(
                "raw UUID body len {} != header declared {}",
                payload.len(),
                header.uncompressed_body_len
            )));
        }
        payload.to_vec()
    };
    Ok(DecodedEnvelope { header, body })
}

enum DecodedFormats<'a> {
    Uniform(UuidFormat),
    Palette2Bit {
        palette: [UuidFormat; 4],
        palette_len: usize,
        packed: &'a [u8],
    },
    Nibble4Bit {
        packed: &'a [u8],
    },
}

impl<'a> DecodedFormats<'a> {
    #[inline]
    fn get(&self, idx: usize) -> UuidFormat {
        match self {
            Self::Uniform(f) => *f,
            Self::Palette2Bit { palette, packed, .. } => {
                let code = ((packed[idx / 4] >> ((idx % 4) * 2)) & 0x03) as usize;
                palette[code]
            }
            Self::Nibble4Bit { packed } => {
                let tag = (packed[idx / 2] >> ((idx % 2) * 4)) & 0x0F;
                UuidFormat::from_u8(tag).expect("pre-validated 4-bit UUID format nibble")
            }
        }
    }

    #[inline]
    fn matches_target(
        &self,
        idx: usize,
        target_shape: UuidShape,
        target_casing: ParsedHexCasing,
        case_insensitive: bool,
    ) -> bool {
        let row_fmt = self.get(idx);
        format_matches_target(row_fmt, target_shape, target_casing, case_insensitive)
    }

    #[inline]
    fn can_ever_match(
        &self,
        target_shape: UuidShape,
        target_casing: ParsedHexCasing,
        case_insensitive: bool,
    ) -> bool {
        match self {
            Self::Uniform(f) => {
                format_matches_target(*f, target_shape, target_casing, case_insensitive)
            }
            Self::Palette2Bit {
                palette,
                palette_len,
                ..
            } => palette[..*palette_len]
                .iter()
                .any(|&f| format_matches_target(f, target_shape, target_casing, case_insensitive)),
            Self::Nibble4Bit { .. } => true,
        }
    }
}

#[inline]
fn format_matches_target(
    row_fmt: UuidFormat,
    target_shape: UuidShape,
    target_casing: ParsedHexCasing,
    case_insensitive: bool,
) -> bool {
    if row_fmt.shape() != target_shape {
        return false;
    }
    if case_insensitive {
        return true;
    }
    match target_casing {
        ParsedHexCasing::DigitsOnly => true,
        ParsedHexCasing::LowerOnly => !row_fmt.is_upper(),
        ParsedHexCasing::UpperOnly => row_fmt.is_upper(),
        ParsedHexCasing::Mixed => false,
    }
}

fn read_format_tags<'a>(
    body: &'a [u8],
    pos: &mut usize,
    uuid_count: usize,
) -> Result<DecodedFormats<'a>> {
    let mode = read_u8(body, pos, "format mode")?;
    if let Some(uniform) = UuidFormat::from_u8(mode) {
        return Ok(DecodedFormats::Uniform(uniform));
    }
    match mode {
        FMT_MODE_PALETTE_2BIT => {
            let palette_len = read_u8(body, pos, "format palette len")? as usize;
            if !(2..=4).contains(&palette_len) {
                return Err(corrupt(format!(
                    "invalid 2-bit format palette len: {palette_len}"
                )));
            }
            let palette_slice = read_slice(body, pos, palette_len, "format palette")?;
            let mut palette = [UuidFormat::LowerHyphen; 4];
            for (i, &tag) in palette_slice.iter().enumerate() {
                palette[i] = UuidFormat::from_u8(tag)
                    .ok_or_else(|| corrupt(format!("invalid format tag {tag} in palette")))?;
            }
            let packed_len = uuid_count.div_ceil(4);
            let packed = read_slice(body, pos, packed_len, "2-bit format tags")?;
            // Validate every 2-bit entry is `< palette_len` and trailing unused bits are 0.
            for idx in 0..uuid_count {
                let code = ((packed[idx / 4] >> ((idx % 4) * 2)) & 0x03) as usize;
                if code >= palette_len {
                    return Err(corrupt(format!(
                        "2-bit format code {code} >= palette_len {palette_len}"
                    )));
                }
            }
            let rem = uuid_count % 4;
            if rem != 0 {
                let mask = (1u8 << (rem * 2)) - 1;
                if (packed[packed_len - 1] & !mask) != 0 {
                    return Err(corrupt("non-zero trailing bits in 2-bit format tags"));
                }
            }
            Ok(DecodedFormats::Palette2Bit {
                palette,
                palette_len,
                packed,
            })
        }
        FMT_MODE_NIBBLE_4BIT => {
            let packed_len = uuid_count.div_ceil(2);
            let packed = read_slice(body, pos, packed_len, "4-bit format tags")?;
            for idx in 0..uuid_count {
                let tag = (packed[idx / 2] >> ((idx % 2) * 4)) & 0x0F;
                if UuidFormat::from_u8(tag).is_none() {
                    return Err(corrupt(format!("invalid 4-bit format tag {tag}")));
                }
            }
            if uuid_count % 2 != 0 && (packed[packed_len - 1] & 0xF0) != 0 {
                return Err(corrupt("non-zero trailing nibble in 4-bit format tags"));
            }
            Ok(DecodedFormats::Nibble4Bit { packed })
        }
        other => Err(corrupt(format!("unknown UUID format mode tag: {other}"))),
    }
}

fn decode_split16_strings(
    body: &[u8],
    pos: &mut usize,
    uuid_count: usize,
    formats: &DecodedFormats<'_>,
) -> Result<Vec<String>> {
    let total_bytes = uuid_count
        .checked_mul(16)
        .ok_or_else(|| corrupt("Split16 byte length overflow"))?;
    let planes = read_slice(body, pos, total_bytes, "Split16 planes")?;
    let mut out = Vec::with_capacity(uuid_count);
    for i in 0..uuid_count {
        let mut u = [0u8; 16];
        for lane in 0..16 {
            u[lane] = planes[lane * uuid_count + i];
        }
        out.push(format_uuid(&u, formats.get(i)));
    }
    Ok(out)
}

fn decode_dict16_strings(
    body: &[u8],
    pos: &mut usize,
    uuid_count: usize,
    formats: &DecodedFormats<'_>,
) -> Result<Vec<String>> {
    let (dict, codes) = read_dict16_raw(body, pos, uuid_count)?;
    let mut out = Vec::with_capacity(uuid_count);
    for (i, &code) in codes.iter().enumerate() {
        out.push(format_uuid(&dict[code as usize], formats.get(i)));
    }
    Ok(out)
}

fn eval_split16_eq(
    body: &[u8],
    pos: &mut usize,
    uuid_count: usize,
    formats: &DecodedFormats<'_>,
    binary_target: Option<([u8; 16], UuidShape, ParsedHexCasing)>,
    case_insensitive: bool,
) -> Result<Vec<bool>> {
    let total_bytes = uuid_count
        .checked_mul(16)
        .ok_or_else(|| corrupt("Split16 byte length overflow"))?;
    let planes = read_slice(body, pos, total_bytes, "Split16 planes")?;

    let mut out = vec![false; uuid_count];
    let Some((tb, t_shape, t_casing)) = binary_target else {
        return Ok(out);
    };

    // Fast lane-0 pre-filter rejects ~255/256 non-matching rows in a single contiguous byte scan!
    let lane0 = &planes[..uuid_count];
    let b0 = tb[0];
    for (i, &v0) in lane0.iter().enumerate() {
        if v0 != b0 {
            continue;
        }
        let mut eq = true;
        for lane in 1..16 {
            if planes[lane * uuid_count + i] != tb[lane] {
                eq = false;
                break;
            }
        }
        if eq && formats.matches_target(i, t_shape, t_casing, case_insensitive) {
            out[i] = true;
        }
    }
    Ok(out)
}

fn eval_dict16_eq(
    body: &[u8],
    pos: &mut usize,
    uuid_count: usize,
    formats: &DecodedFormats<'_>,
    binary_target: Option<([u8; 16], UuidShape, ParsedHexCasing)>,
    case_insensitive: bool,
) -> Result<Vec<bool>> {
    let (dict, codes) = read_dict16_raw(body, pos, uuid_count)?;
    let mut out = vec![false; uuid_count];
    let Some((tb, t_shape, t_casing)) = binary_target else {
        return Ok(out);
    };

    // Find all matching dictionary entries in O(NDV) (<= 4,096).
    let mut matching_ids: Vec<u16> = Vec::new();
    for (idx, entry) in dict.iter().enumerate() {
        if *entry == tb {
            matching_ids.push(idx as u16);
        }
    }
    if matching_ids.is_empty() {
        return Ok(out);
    }

    if matching_ids.len() == 1 {
        let target_id = matching_ids[0];
        for (i, &code) in codes.iter().enumerate() {
            if code == target_id && formats.matches_target(i, t_shape, t_casing, case_insensitive) {
                out[i] = true;
            }
        }
    } else {
        for (i, &code) in codes.iter().enumerate() {
            if matching_ids.contains(&code)
                && formats.matches_target(i, t_shape, t_casing, case_insensitive)
            {
                out[i] = true;
            }
        }
    }
    Ok(out)
}

fn read_dict16_raw(
    body: &[u8],
    pos: &mut usize,
    uuid_count: usize,
) -> Result<(Vec<[u8; 16]>, Vec<u16>)> {
    let ndv = read_varint_u32(body, pos)? as usize;
    if ndv == 0 || ndv > MAX_UUID_DICT_ENTRIES || ndv > uuid_count {
        return Err(corrupt(format!(
            "invalid Dict16 ndv {ndv} (uuid_count={uuid_count}, cap={MAX_UUID_DICT_ENTRIES})"
        )));
    }
    let dict_bytes_len = ndv
        .checked_mul(16)
        .ok_or_else(|| corrupt("Dict16 dictionary byte length overflow"))?;
    let dict_planes = read_slice(body, pos, dict_bytes_len, "Dict16 dictionary")?;

    let mut dict = Vec::with_capacity(ndv);
    for k in 0..ndv {
        let mut u = [0u8; 16];
        for lane in 0..16 {
            u[lane] = dict_planes[lane * ndv + k];
        }
        dict.push(u);
    }

    let idx_enc = read_u8(body, pos, "Dict16 index encoding")?;
    let codes = match idx_enc {
        DICT_IDX_U8 => {
            if ndv > 256 {
                return Err(corrupt(format!(
                    "Dict16 u8 index mode invalid for ndv={ndv} > 256"
                )));
            }
            let raw_codes = read_slice(body, pos, uuid_count, "Dict16 u8 codes")?;
            let mut codes = Vec::with_capacity(uuid_count);
            for &c in raw_codes {
                if usize::from(c) >= ndv {
                    return Err(corrupt(format!("Dict16 u8 code {c} >= ndv {ndv}")));
                }
                codes.push(u16::from(c));
            }
            codes
        }
        DICT_IDX_U16_LE => {
            let need = uuid_count
                .checked_mul(2)
                .ok_or_else(|| corrupt("Dict16 u16 code byte length overflow"))?;
            let raw_codes = read_slice(body, pos, need, "Dict16 u16 codes")?;
            let mut codes = Vec::with_capacity(uuid_count);
            for chunk in raw_codes.chunks_exact(2) {
                let c = u16::from_le_bytes([chunk[0], chunk[1]]);
                if usize::from(c) >= ndv {
                    return Err(corrupt(format!("Dict16 u16 code {c} >= ndv {ndv}")));
                }
                codes.push(c);
            }
            codes
        }
        DICT_IDX_VARINT => {
            if uuid_count > body.len().saturating_sub(*pos) {
                return Err(corrupt(
                    "Dict16 varint code count exceeds remaining body bytes",
                ));
            }
            let mut codes = Vec::with_capacity(uuid_count);
            for _ in 0..uuid_count {
                let c = read_varint_u32(body, pos)?;
                if (c as usize) >= ndv {
                    return Err(corrupt(format!("Dict16 varint code {c} >= ndv {ndv}")));
                }
                codes.push(c as u16);
            }
            codes
        }
        other => {
            return Err(corrupt(format!("unknown Dict16 index encoding: {other}")));
        }
    };

    Ok((dict, codes))
}

fn read_outlier_strings(
    body: &[u8],
    pos: &mut usize,
    outlier_count: usize,
) -> Result<Vec<String>> {
    if outlier_count == 0 {
        return Err(corrupt("FLAG_HAS_OUTLIERS set with 0 outlier rows"));
    }
    if outlier_count > body.len().saturating_sub(*pos) {
        return Err(corrupt(format!(
            "outlier count {outlier_count} exceeds remaining bytes {}",
            body.len().saturating_sub(*pos)
        )));
    }
    let mut lens = Vec::with_capacity(outlier_count);
    let mut total_str_bytes = 0usize;
    for _ in 0..outlier_count {
        let l = read_varint_u32(body, pos)? as usize;
        total_str_bytes = total_str_bytes
            .checked_add(l)
            .ok_or_else(|| corrupt("outlier string byte length overflow"))?;
        lens.push(l);
    }
    if total_str_bytes > body.len().saturating_sub(*pos) {
        return Err(corrupt("truncated outlier string pool"));
    }
    let mut out = Vec::with_capacity(outlier_count);
    for l in lens {
        let slice = read_slice(body, pos, l, "outlier UTF-8 string")?;
        let s = std::str::from_utf8(slice)
            .map_err(|e| corrupt(format!("invalid UTF-8 in outlier string: {e}")))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn eval_outliers_eq(
    body: &[u8],
    pos: &mut usize,
    outlier_count: usize,
    target_str: &str,
    case_insensitive: bool,
) -> Result<Vec<bool>> {
    if outlier_count == 0 {
        return Err(corrupt("FLAG_HAS_OUTLIERS set with 0 outlier rows"));
    }
    if outlier_count > body.len().saturating_sub(*pos) {
        return Err(corrupt(format!(
            "outlier count {outlier_count} exceeds remaining bytes {}",
            body.len().saturating_sub(*pos)
        )));
    }
    let mut lens = Vec::with_capacity(outlier_count);
    let mut total_str_bytes = 0usize;
    for _ in 0..outlier_count {
        let l = read_varint_u32(body, pos)? as usize;
        total_str_bytes = total_str_bytes
            .checked_add(l)
            .ok_or_else(|| corrupt("outlier string byte length overflow"))?;
        lens.push(l);
    }
    if total_str_bytes > body.len().saturating_sub(*pos) {
        return Err(corrupt("truncated outlier string pool"));
    }
    let target_lower = case_insensitive.then(|| target_str.to_lowercase());
    let target_is_ascii = target_str.is_ascii();
    let mut out = Vec::with_capacity(outlier_count);
    for l in lens {
        let slice = read_slice(body, pos, l, "outlier UTF-8 string")?;
        let s = std::str::from_utf8(slice)
            .map_err(|e| corrupt(format!("invalid UTF-8 in outlier string: {e}")))?;
        let matched = if case_insensitive {
            if target_is_ascii && s.is_ascii() {
                s.eq_ignore_ascii_case(target_str)
            } else {
                s.to_lowercase() == *target_lower.as_deref().unwrap_or("")
            }
        } else {
            s == target_str
        };
        out.push(matched);
    }
    Ok(out)
}

// =============================================================================
// Low-Level CF4-Checked Binary Primitives
// =============================================================================

#[inline]
fn corrupt(detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind: "UuidZstd",
        detail: detail.into(),
    }
}

#[inline]
fn ensure_body_within_cap(len: usize) -> Result<()> {
    if len > MAX_UUID_UNCOMPRESSED_BYTES {
        return Err(corrupt(format!(
            "UUID uncompressed body {len} exceeds safety cap {MAX_UUID_UNCOMPRESSED_BYTES}"
        )));
    }
    Ok(())
}

#[inline]
fn get_bit(bm: &[u8], idx: usize) -> bool {
    (bm[idx / 8] & (1u8 << (idx % 8))) != 0
}

fn count_bitmap_ones(bm: &[u8], bit_len: usize) -> usize {
    let full = bit_len / 8;
    let mut ones = 0usize;
    for &b in &bm[..full] {
        ones += b.count_ones() as usize;
    }
    let rem = bit_len % 8;
    if rem > 0 {
        let mask = (1u8 << rem) - 1;
        ones += (bm[full] & mask).count_ones() as usize;
    }
    ones
}

fn read_bitmap<'a>(
    body: &'a [u8],
    pos: &mut usize,
    bit_len: usize,
    label: &str,
) -> Result<&'a [u8]> {
    let byte_len = bit_len.div_ceil(8);
    let slice = read_slice(body, pos, byte_len, label)?;
    let rem = bit_len % 8;
    if rem != 0 {
        let mask = (1u8 << rem) - 1;
        if (slice[byte_len - 1] & !mask) != 0 {
            return Err(corrupt(format!("non-zero trailing bits in {label} bitmap")));
        }
    }
    Ok(slice)
}

#[inline]
fn read_u8(body: &[u8], pos: &mut usize, label: &str) -> Result<u8> {
    let b = *body
        .get(*pos)
        .ok_or_else(|| corrupt(format!("truncated {label}")))?;
    *pos += 1;
    Ok(b)
}

#[inline]
fn read_slice<'a>(body: &'a [u8], pos: &mut usize, len: usize, label: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| corrupt(format!("offset overflow reading {label}")))?;
    if end > body.len() {
        return Err(corrupt(format!(
            "truncated {label}: need {len} bytes at offset {}, body len {}",
            *pos,
            body.len()
        )));
    }
    let slice = &body[*pos..end];
    *pos = end;
    Ok(slice)
}

#[inline]
pub(crate) fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

#[inline]
pub(crate) fn read_varint_u32_with_kind(
    buf: &[u8],
    pos: &mut usize,
    kind: &'static str,
) -> Result<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or_else(|| StorageError::Corrupt {
            kind,
            detail: "truncated varint_u32".into(),
        })?;
        *pos += 1;
        if shift == 28 && b > 0x0F {
            return Err(StorageError::Corrupt {
                kind,
                detail: "varint_u32 overflows u32".into(),
            });
        }
        val |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err(StorageError::Corrupt {
                kind,
                detail: "overlong varint_u32".into(),
            });
        }
    }
}

#[inline]
pub(crate) fn read_varint_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    read_varint_u32_with_kind(buf, pos, "UuidZstd")
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn make_random_uuid_bytes(rng: &mut StdRng) -> [u8; 16] {
        let mut b = [0u8; 16];
        rng.fill(&mut b);
        // Set RFC 4122 UUIDv4 version & variant bits.
        b[6] = (b[6] & 0x0F) | 0x40;
        b[8] = (b[8] & 0x3F) | 0x80;
        b
    }

    fn make_uuidv7_bytes(ts_ms: u64, seq: u16, rng: &mut StdRng) -> [u8; 16] {
        let mut b = [0u8; 16];
        rng.fill(&mut b[8..]);
        let ts_be = ts_ms.to_be_bytes();
        b[0..6].copy_from_slice(&ts_be[2..8]);
        b[6] = 0x70 | ((seq >> 8) as u8 & 0x0F);
        b[7] = (seq & 0xFF) as u8;
        b[8] = (b[8] & 0x3F) | 0x80;
        b
    }

    fn brute_force_eq(values: &[Option<&str>], target: &str, ci: bool) -> Vec<bool> {
        values
            .iter()
            .map(|v| match v {
                Some(s) => {
                    if ci {
                        s.eq_ignore_ascii_case(target)
                    } else {
                        *s == target
                    }
                }
                None => false,
            })
            .collect()
    }

    #[test]
    fn test_parse_and_format_all_six_canonical_representations() {
        let raw: [u8; 16] = [
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ];
        let cases = [
            (
                UuidFormat::LowerHyphen,
                "550e8400-e29b-41d4-a716-446655440000",
            ),
            (
                UuidFormat::UpperHyphen,
                "550E8400-E29B-41D4-A716-446655440000",
            ),
            (
                UuidFormat::LowerBraced,
                "{550e8400-e29b-41d4-a716-446655440000}",
            ),
            (
                UuidFormat::UpperBraced,
                "{550E8400-E29B-41D4-A716-446655440000}",
            ),
            (
                UuidFormat::LowerCompact,
                "550e8400e29b41d4a716446655440000",
            ),
            (
                UuidFormat::UpperCompact,
                "550E8400E29B41D4A716446655440000",
            ),
        ];

        for (fmt, s) in cases {
            let (parsed, shape, casing) = parse_uuid_exact(s).expect("should parse");
            assert_eq!(parsed, raw);
            assert_eq!(shape, fmt.shape());
            assert_eq!(
                casing,
                if fmt.is_upper() {
                    ParsedHexCasing::UpperOnly
                } else {
                    ParsedHexCasing::LowerOnly
                }
            );
            assert_eq!(format_uuid(&parsed, fmt), s);
        }

        // Mixed-case, malformed, whitespace, and non-UUIDs MUST be rejected by `parse_uuid_exact`.
        for outlier in [
            "550e8400-E29B-41d4-a716-446655440000",
            "{550e8400-E29B-41d4-a716-446655440000}",
            "550e8400E29B41d4a716446655440000",
            " 550e8400-e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-446655440000 ",
            "{550e8400e29b41d4a716446655440000}",
            "550e8400-e29b-41d4-a716-44665544000g",
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
            "",
            "not-a-uuid",
        ] {
            assert!(
                parse_uuid_exact(outlier).is_none(),
                "expected outlier rejected: {outlier:?}"
            );
        }

        // All-digit nil UUID parses as DigitsOnly so it merges with either casing.
        let (nil, shape, casing) =
            parse_uuid_exact("{00000000-0000-0000-0000-000000000000}").unwrap();
        assert_eq!(nil, [0u8; 16]);
        assert_eq!(shape, UuidShape::Braced);
        assert_eq!(casing, ParsedHexCasing::DigitsOnly);
    }

    #[test]
    fn test_empty_and_all_null_stripes() {
        assert!(!should_try_uuid_codec(&[]));
        assert!(encode_uuid_column(&[], 6).unwrap().is_none());

        let empty_wire = encode_uuid_column_unconditional(&[], 6).unwrap();
        assert_eq!(decode_uuid_column(&empty_wire, 0).unwrap(), Vec::<Option<String>>::new());
        assert_eq!(
            eval_uuid_eq_mask(&empty_wire, 0, "550e8400-e29b-41d4-a716-446655440000", false)
                .unwrap(),
            Some(Vec::new())
        );

        let all_nulls: Vec<Option<&str>> = vec![None; 128];
        assert!(!should_try_uuid_codec(&all_nulls));
        assert!(encode_uuid_column(&all_nulls, 6).unwrap().is_none());
        let null_wire = encode_uuid_column_unconditional(&all_nulls, 6).unwrap();
        assert_eq!(decode_uuid_column(&null_wire, 128).unwrap(), vec![None; 128]);
        assert_eq!(
            eval_uuid_eq_mask(&null_wire, 128, "", true).unwrap(),
            Some(vec![false; 128])
        );
    }

    #[test]
    fn test_roundtrip_all_formats_outliers_nulls_and_fast_eq_mask() {
        let mut rng = StdRng::seed_from_u64(0x55AA_1234);
        let shared_bytes: [u8; 16] = [
            0xa1, 0xb2, 0xc3, 0xd4, 0x11, 0x22, 0x43, 0x34, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
            0x45, 0x67,
        ];
        let digits_only: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67,
            0x89, 0x01,
        ];

        // Build a challenging 512-row stripe containing:
        // - all 6 canonical UUID formats (exercises 4-bit nibble format tags!)
        // - same 16B UUID stored in multiple different formats (lower, upper, braced, compact)
        // - all-digit UUIDs
        // - mixed-case UUID outlier with SAME 16B bytes as `shared_bytes`!
        // - empty string "", ASCII outlier, non-ASCII UTF-8 outlier, and None nulls.
        let mut owned: Vec<Option<String>> = Vec::with_capacity(512);
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::LowerHyphen)));
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::UpperHyphen)));
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::LowerBraced)));
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::UpperBraced)));
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::LowerCompact)));
        owned.push(Some(format_uuid(&shared_bytes, UuidFormat::UpperCompact)));
        owned.push(Some("a1b2c3d4-1122-4334-89AB-cdef01234567".to_string())); // mixed-case outlier!
        owned.push(Some("{A1b2c3d4-1122-4334-89ab-cdef01234567}".to_string())); // mixed-case braced outlier!
        owned.push(Some(format_uuid(&digits_only, UuidFormat::LowerHyphen)));
        owned.push(Some(format_uuid(&digits_only, UuidFormat::UpperBraced)));
        owned.push(Some(String::new()));
        owned.push(Some("SYSTEM-OUTLIER".to_string()));
        owned.push(Some("🔥utf8-outlier".to_string()));
        owned.push(None);

        let all_fmts = [
            UuidFormat::LowerHyphen,
            UuidFormat::UpperHyphen,
            UuidFormat::LowerBraced,
            UuidFormat::UpperBraced,
            UuidFormat::LowerCompact,
            UuidFormat::UpperCompact,
        ];
        while owned.len() < 512 {
            let idx = owned.len();
            if idx % 29 == 0 {
                owned.push(None);
            } else if idx % 37 == 0 {
                owned.push(Some(format!("outlier-{idx}")));
            } else {
                let u = make_random_uuid_bytes(&mut rng);
                owned.push(Some(format_uuid(&u, all_fmts[idx % all_fmts.len()])));
            }
        }

        let refs: Vec<Option<&str>> = owned.iter().map(|o| o.as_deref()).collect();
        assert!(should_try_uuid_codec(&refs));

        let encoded = encode_uuid_column(&refs, 6)
            .unwrap()
            .expect("UUID-dominated column should beat ZstdStrings");
        let decoded = decode_uuid_column(&encoded, refs.len()).unwrap();
        assert_eq!(decoded, owned);

        // Exhaustively verify `eval_uuid_eq_mask` matches brute-force equality 100% for both
        // case-sensitive and case-insensitive queries across every kind of target!
        let targets = [
            format_uuid(&shared_bytes, UuidFormat::LowerHyphen),
            format_uuid(&shared_bytes, UuidFormat::UpperHyphen),
            format_uuid(&shared_bytes, UuidFormat::LowerBraced),
            format_uuid(&shared_bytes, UuidFormat::UpperBraced),
            format_uuid(&shared_bytes, UuidFormat::LowerCompact),
            format_uuid(&shared_bytes, UuidFormat::UpperCompact),
            "a1b2c3d4-1122-4334-89AB-cdef01234567".to_string(),
            "{A1b2c3d4-1122-4334-89ab-cdef01234567}".to_string(),
            format_uuid(&digits_only, UuidFormat::LowerHyphen),
            format_uuid(&digits_only, UuidFormat::UpperBraced),
            "".to_string(),
            "SYSTEM-OUTLIER".to_string(),
            "system-outlier".to_string(),
            "🔥utf8-outlier".to_string(),
            "00000000-0000-0000-0000-000000000000".to_string(),
            "definitely-missing".to_string(),
        ];

        for target in &targets {
            for ci in [false, true] {
                let got = eval_uuid_eq_mask(&encoded, refs.len(), target, ci)
                    .unwrap()
                    .expect("fast eq mask should evaluate");
                let expected = brute_force_eq(&refs, target, ci);
                assert_eq!(
                    got, expected,
                    "eval_uuid_eq_mask mismatch for target={target:?}, ci={ci}"
                );
            }
        }
    }

    #[test]
    fn test_2bit_palette_mode_and_dict16_mode_with_outliers() {
        let mut rng = StdRng::seed_from_u64(0xD1C7_2027);
        // 32 distinct repeated UUIDs across 2,048 rows -> guaranteed Dict16 win!
        // Use 3 distinct formats -> exercises FMT_MODE_PALETTE_2BIT!
        let pool: Vec<[u8; 16]> = (0..32).map(|_| make_random_uuid_bytes(&mut rng)).collect();
        let fmts = [
            UuidFormat::LowerHyphen,
            UuidFormat::UpperBraced,
            UuidFormat::LowerCompact,
        ];

        let mut owned = Vec::with_capacity(2_048);
        for i in 0..2_048 {
            if i % 41 == 0 {
                owned.push(None);
            } else if i % 53 == 0 {
                owned.push(Some(format!("mixed-outlier-{}", i % 7)));
            } else {
                let u = pool[i % pool.len()];
                owned.push(Some(format_uuid(&u, fmts[i % fmts.len()])));
            }
        }
        let refs: Vec<Option<&str>> = owned.iter().map(|o| o.as_deref()).collect();

        let encoded = encode_uuid_column(&refs, 6).unwrap().unwrap();
        assert_eq!(
            inspect_uuid_inner_mode(&encoded).unwrap(),
            UuidInnerMode::Dict16
        );
        assert_eq!(decode_uuid_column(&encoded, refs.len()).unwrap(), owned);

        // Verify fast eq pushdown in Dict16 mode across matching + absent + outlier targets.
        let targets = [
            format_uuid(&pool[0], UuidFormat::LowerHyphen),
            format_uuid(&pool[0], UuidFormat::UpperHyphen),
            format_uuid(&pool[0], UuidFormat::UpperBraced),
            format_uuid(&pool[0], UuidFormat::LowerBraced),
            format_uuid(&pool[0], UuidFormat::LowerCompact),
            format_uuid(&make_random_uuid_bytes(&mut rng), UuidFormat::LowerHyphen),
            "MIXED-OUTLIER-3".to_string(),
        ];
        for t in &targets {
            for ci in [false, true] {
                let got = eval_uuid_eq_mask(&encoded, refs.len(), t, ci)
                    .unwrap()
                    .unwrap();
                assert_eq!(got, brute_force_eq(&refs, t, ci));
            }
        }
    }

    #[test]
    fn test_8192_stripe_savings_uuidv4_uuidv7_sysmon_and_dict16() {
        let mut rng = StdRng::seed_from_u64(0x8192_BEEF);

        // 1. 8,192 random UUIDv4 (worst-case pure entropy: Shannon bound vs ZstdStrings is ~19.5%;
        //    Split16 achieves ~15.5% savings with 0 decompression CPU!).
        let v4_owned: Vec<Option<String>> = (0..8_192)
            .map(|_| Some(format_uuid(&make_random_uuid_bytes(&mut rng), UuidFormat::LowerHyphen)))
            .collect();
        let v4_refs: Vec<Option<&str>> = v4_owned.iter().map(|o| o.as_deref()).collect();
        let v4_base = encode_plain_zstd_strings_baseline(&v4_refs, 6).unwrap();
        let v4_enc = encode_uuid_column(&v4_refs, 6).unwrap().unwrap();
        assert_eq!(
            inspect_uuid_inner_mode(&v4_enc).unwrap(),
            UuidInnerMode::Split16
        );
        assert_eq!(decode_uuid_column(&v4_enc, 8_192).unwrap(), v4_owned);
        let v4_savings_pct = 100.0 * (1.0 - (v4_enc.len() as f64 / v4_base.len() as f64));
        assert!(
            v4_savings_pct >= 15.0,
            "UUIDv4 Split16 savings {v4_savings_pct:.2}% < 15% (base={} B, enc={} B)",
            v4_base.len(),
            v4_enc.len()
        );

        // 2. 8,192 Sysmon UpperBraced GUIDs with shared machine prefix + nil GUIDs!
        let mut machine_prefix = [0u8; 8];
        rng.fill(&mut machine_prefix);
        let sysmon_owned: Vec<Option<String>> = (0..8_192)
            .map(|i| {
                if i % 64 == 0 {
                    Some("{00000000-0000-0000-0000-000000000000}".to_string())
                } else {
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&machine_prefix);
                    let ctr = (1_760_000_000u64 + (i as u64)).to_be_bytes();
                    b[8..16].copy_from_slice(&ctr);
                    Some(format_uuid(&b, UuidFormat::UpperBraced))
                }
            })
            .collect();
        let sysmon_refs: Vec<Option<&str>> = sysmon_owned.iter().map(|o| o.as_deref()).collect();
        let sysmon_base = encode_plain_zstd_strings_baseline(&sysmon_refs, 6).unwrap();
        let sysmon_enc = encode_uuid_column(&sysmon_refs, 6).unwrap().unwrap();
        assert_eq!(decode_uuid_column(&sysmon_enc, 8_192).unwrap(), sysmon_owned);
        let sysmon_savings_pct =
            100.0 * (1.0 - (sysmon_enc.len() as f64 / sysmon_base.len() as f64));
        assert!(
            sysmon_savings_pct >= 25.0,
            "Sysmon UpperBraced savings {sysmon_savings_pct:.2}% < 25% (base={} B, enc={} B)",
            sysmon_base.len(),
            sysmon_enc.len()
        );

        // 3. 8,192 UUIDv7 (shared timestamp lanes -> Split16 huge win!).
        let v7_owned: Vec<Option<String>> = (0..8_192)
            .map(|i| {
                let u = make_uuidv7_bytes(1_760_000_000_000 + (i as u64 / 32), (i % 32) as u16, &mut rng);
                Some(format_uuid(&u, UuidFormat::LowerHyphen))
            })
            .collect();
        let v7_refs: Vec<Option<&str>> = v7_owned.iter().map(|o| o.as_deref()).collect();
        let v7_base = encode_plain_zstd_strings_baseline(&v7_refs, 6).unwrap();
        let v7_enc = encode_uuid_column(&v7_refs, 6).unwrap().unwrap();
        assert_eq!(decode_uuid_column(&v7_enc, 8_192).unwrap(), v7_owned);
        let v7_savings_pct = 100.0 * (1.0 - (v7_enc.len() as f64 / v7_base.len() as f64));
        assert!(
            v7_savings_pct >= 25.0,
            "UUIDv7 Split16 savings {v7_savings_pct:.2}% < 25% (base={} B, enc={} B)",
            v7_base.len(),
            v7_enc.len()
        );

        // 4. 8,192 realistic RNG-sampled Zipfian principal UUIDs (NDV = 512 -> Dict16 varint mode!).
        let principals: Vec<[u8; 16]> = (0..512)
            .map(|_| make_random_uuid_bytes(&mut rng))
            .collect();
        let dict_owned: Vec<Option<String>> = (0..8_192)
            .map(|_| {
                // Realistic non-periodic Zipf skew: 70% hit top 32 principals, 30% spread across 512.
                let idx = if rng.gen_range(0..10) < 7 {
                    rng.gen_range(0..32)
                } else {
                    rng.gen_range(0..512)
                };
                Some(format_uuid(&principals[idx], UuidFormat::LowerHyphen))
            })
            .collect();
        let dict_refs: Vec<Option<&str>> = dict_owned.iter().map(|o| o.as_deref()).collect();
        let dict_base = encode_plain_zstd_strings_baseline(&dict_refs, 6).unwrap();
        let dict_enc = encode_uuid_column(&dict_refs, 6).unwrap().unwrap();
        assert_eq!(
            inspect_uuid_inner_mode(&dict_enc).unwrap(),
            UuidInnerMode::Dict16
        );
        assert_eq!(decode_uuid_column(&dict_enc, 8_192).unwrap(), dict_owned);
        let dict_savings_pct = 100.0 * (1.0 - (dict_enc.len() as f64 / dict_base.len() as f64));
        assert!(
            dict_savings_pct >= 25.0,
            "Zipfian Dict16 savings {dict_savings_pct:.2}% < 25% (base={} B, enc={} B)",
            dict_base.len(),
            dict_enc.len()
        );

        eprintln!(
            "[NAN-6529 UuidZstd 8192-row savings] UUIDv4={v4_savings_pct:.1}% ({}->{}B) | SysmonBraced={sysmon_savings_pct:.1}% ({}->{}B) | UUIDv7={v7_savings_pct:.1}% ({}->{}B) | Dict16(512)={dict_savings_pct:.1}% ({}->{}B)",
            v4_base.len(), v4_enc.len(),
            sysmon_base.len(), sysmon_enc.len(),
            v7_base.len(), v7_enc.len(),
            dict_base.len(), dict_enc.len()
        );
    }

    #[test]
    fn test_non_uuid_columns_return_none_and_strided_multi_source_passes() {
        let prose: Vec<Option<&str>> = (0..128)
            .map(|i| {
                if i < 64 {
                    Some("hello world not a uuid")
                } else {
                    Some("550e8400-e29b-41d4-a716-446655440000")
                }
            })
            .collect();
        assert!(!should_try_uuid_codec(&prose));
        assert!(encode_uuid_column(&prose, 6).unwrap().is_none());

        // Strided sampling immediately rejects leading-64-UUID / trailing-200-prose columns!
        let deceptive: Vec<Option<&str>> = (0..264)
            .map(|i| {
                if i < 64 {
                    Some("550e8400-e29b-41d4-a716-446655440000")
                } else {
                    Some("plain log line")
                }
            })
            .collect();
        assert!(!should_try_uuid_codec(&deceptive));
        assert!(encode_uuid_column(&deceptive, 6).unwrap().is_none());

        // Multi-source stripe sorted by source_type_id: first 128 rows are non-UUID from source A,
        // remaining 4,096 rows are UUIDs from source B (97% UUIDs!). Strided sampling MUST detect
        // it and encode cleanly!
        let mut rng = StdRng::seed_from_u64(0x57A1_DE01);
        let mut multi_owned: Vec<Option<String>> = (0..128)
            .map(|i| Some(format!("source-a-session-{i}")))
            .collect();
        for _ in 0..4_096 {
            multi_owned.push(Some(format_uuid(
                &make_random_uuid_bytes(&mut rng),
                UuidFormat::LowerHyphen,
            )));
        }
        let multi_refs: Vec<Option<&str>> = multi_owned.iter().map(|o| o.as_deref()).collect();
        assert!(should_try_uuid_codec(&multi_refs));
        let enc = encode_uuid_column(&multi_refs, 6)
            .unwrap()
            .expect("multi-source 97% UUID stripe must encode");
        assert_eq!(decode_uuid_column(&enc, multi_refs.len()).unwrap(), multi_owned);
    }

    #[test]
    fn test_cf4_corrupt_inputs_never_panic() {
        // 1. Truncated headers, bad magic, bad version, reserved flags, oversized row/body caps.
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"UUD".to_vec(),
            b"NOPE\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Unsupported version 99
            b"UUDZ\x63\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Reserved flag bit 7 set
            b"UUDZ\x01\x80\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Invalid mode = 3
            b"UUDZ\x01\x03\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // row_count > MAX_UUID_ROWS (0x7FFF_FFFF)
            b"UUDZ\x01\x00\xFF\xFF\xFF\x7F\x00\x00\x00\x00".to_vec(),
            // uncompressed_body_len > MAX_UUID_UNCOMPRESSED_BYTES (0x7FFF_FFFF)
            b"UUDZ\x01\x00\x01\x00\x00\x00\xFF\xFF\xFF\x7F".to_vec(),
            // Compressed flag with garbage Zstd frame
            b"UUDZ\x01\x10\x01\x00\x00\x00\x20\x00\x00\x00garbage".to_vec(),
            // Compressed flag with 0 uncompressed_body_len
            b"UUDZ\x01\x10\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Raw body length mismatch
            b"UUDZ\x01\x00\x01\x00\x00\x00\x11\x00\x00\x00\x00\x01\x02".to_vec(),
            // 0 rows with trailing body byte
            b"UUDZ\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\xFF".to_vec(),
            // 0 rows with disallowed flags (has_nulls, has_outliers, Dict16)
            b"UUDZ\x01\x04\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            b"UUDZ\x01\x08\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            b"UUDZ\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // P1-2: ~18-byte corrupt compressed UUDZ claiming 64 MiB uncompressed + 4B garbage
            {
                let mut v = Vec::new();
                v.extend_from_slice(b"UUDZ");
                v.push(1);
                v.push(MODE_SPLIT16 | FLAG_COMPRESSED);
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&(MAX_UUID_UNCOMPRESSED_BYTES as u32).to_le_bytes());
                v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
                v
            },
            // P1-2: Forged Zstd frame header declaring matching 64 MiB FCS + garbage block
            {
                let mut v = Vec::new();
                v.extend_from_slice(b"UUDZ");
                v.push(1);
                v.push(MODE_SPLIT16 | FLAG_COMPRESSED);
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&(MAX_UUID_UNCOMPRESSED_BYTES as u32).to_le_bytes());
                v.extend_from_slice(&0xFD2F_B528u32.to_le_bytes()); // Zstd magic
                v.push(0xA0); // FCS_Flag=2 (4B), Single_Segment=1
                v.extend_from_slice(&(MAX_UUID_UNCOMPRESSED_BYTES as u32).to_le_bytes());
                v.extend_from_slice(&[0xFF, 0xFF, 0xFF]); // corrupt block header
                v
            },
            // P1-2: Valid Zstd frame with mismatched FCS (header declares 32B, Zstd FCS = 4B)
            {
                let tiny = zstd_pool::compress(b"abcd", 1).unwrap();
                let mut v = Vec::new();
                v.extend_from_slice(b"UUDZ");
                v.push(1);
                v.push(MODE_SPLIT16 | FLAG_COMPRESSED);
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&32u32.to_le_bytes());
                v.extend_from_slice(&tiny);
                v
            },
            // Non-zero trailing bit in presence bitmap for 1 row
            b"UUDZ\x01\x04\x01\x00\x00\x00\x01\x00\x00\x00\x80".to_vec(),
            // Invalid format mode = 99
            b"UUDZ\x01\x00\x01\x00\x00\x00\x11\x00\x00\x00\x63\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Dict16 with ndv = 0
            b"UUDZ\x01\x01\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00".to_vec(),
            // Dict16 with ndv = 5000 (> MAX_UUID_DICT_ENTRIES)
            b"UUDZ\x01\x01\x01\x00\x00\x00\x03\x00\x00\x00\x00\x88\x27".to_vec(),
            // Dict16 with invalid code >= ndv (row_count=2, uniform LowerHyphen, ndv=1, 16B dict, u8 mode, codes=[0, 1])
            {
                let mut v = Vec::new();
                v.extend_from_slice(b"UUDZ");
                v.push(1); // version
                v.push(MODE_DICT16); // raw Dict16
                v.extend_from_slice(&2u32.to_le_bytes()); // row_count=2
                let mut body = vec![0u8]; // LowerHyphen
                body.push(1u8); // ndv=1
                body.extend_from_slice(&[0u8; 16]); // 16B dict
                body.push(DICT_IDX_U8);
                body.extend_from_slice(&[0u8, 1u8]); // code 1 >= ndv=1!
                v.extend_from_slice(&(body.len() as u32).to_le_bytes());
                v.extend_from_slice(&body);
                v
            },
            // Outlier pool with invalid UTF-8
            {
                let mut v = Vec::new();
                v.extend_from_slice(b"UUDZ");
                v.push(1);
                v.push(MODE_SPLIT16 | FLAG_HAS_OUTLIERS);
                v.extend_from_slice(&1u32.to_le_bytes());
                let body = vec![0u8, 2u8, 0xFF, 0xFE]; // is_uuid=[0], len=2, invalid UTF-8
                v.extend_from_slice(&(body.len() as u32).to_le_bytes());
                v.extend_from_slice(&body);
                v
            },
        ];

        for (idx, bad) in cases.iter().enumerate() {
            for exp in [0usize, 1, 2] {
                assert!(
                    decode_uuid_column(bad, exp).is_err(),
                    "corrupt case {idx} unexpectedly decoded with expected_rows={exp}"
                );
                assert!(
                    eval_uuid_eq_mask(bad, exp, "550e8400-e29b-41d4-a716-446655440000", false)
                        .is_err(),
                    "corrupt case {idx} unexpectedly evaluated with expected_rows={exp}"
                );
            }
        }

        // 2. Systematic truncation and bit-flip fuzzing on a valid encoded column.
        let sample: Vec<Option<&str>> = vec![
            Some("550e8400-e29b-41d4-a716-446655440000"),
            Some("{550E8400-E29B-41D4-A716-446655440000}"),
            Some("outlier"),
            None,
            Some("550e8400-e29b-41d4-a716-446655440000"),
        ];
        let valid = encode_uuid_column_unconditional(&sample, 6).unwrap();
        // Wrong expected_rows fails cleanly.
        assert!(decode_uuid_column(&valid, 4).is_err());
        assert!(decode_uuid_column(&valid, 6).is_err());
        // Every prefix truncation fails cleanly.
        for cut in 0..valid.len() {
            assert!(decode_uuid_column(&valid[..cut], sample.len()).is_err());
            assert!(eval_uuid_eq_mask(&valid[..cut], sample.len(), "outlier", false).is_err());
        }
        // Trailing byte fails cleanly.
        let mut extended = valid.clone();
        extended.push(0);
        assert!(decode_uuid_column(&extended, sample.len()).is_err());

        // P1-2: Verify 18-byte 64 MiB amplification frame specifically returns StorageError::Corrupt("UuidZstd").
        let mut amp = Vec::new();
        amp.extend_from_slice(b"UUDZ");
        amp.push(1);
        amp.push(MODE_SPLIT16 | FLAG_COMPRESSED);
        amp.extend_from_slice(&1u32.to_le_bytes());
        amp.extend_from_slice(&(MAX_UUID_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        amp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(
            decode_uuid_column(&amp, 1),
            Err(StorageError::Corrupt {
                kind: "UuidZstd",
                ..
            })
        ));
    }

    #[test]
    fn test_dict16_cap_boundary_and_u16_le_wire_mode() {
        let mut rng = StdRng::seed_from_u64(0x4096_4097);

        // 1. Tight cap boundary: NDV = 4,096 across 12,288 RNG-sampled rows -> Dict16 eligible & wins!
        let pool_4096: Vec<String> = (0..MAX_UUID_DICT_ENTRIES)
            .map(|_| format_uuid(&make_random_uuid_bytes(&mut rng), UuidFormat::LowerHyphen))
            .collect();
        let mut idx_4096: Vec<usize> = (0..MAX_UUID_DICT_ENTRIES).collect();
        for _ in 0..8_192 {
            idx_4096.push(rng.gen_range(0..MAX_UUID_DICT_ENTRIES));
        }
        // Shuffle so repeats are non-periodic (realistic multi-host / principal stripe).
        for i in (1..idx_4096.len()).rev() {
            let j = rng.gen_range(0..=i);
            idx_4096.swap(i, j);
        }
        let rows_4096: Vec<Option<&str>> = idx_4096
            .iter()
            .map(|&idx| Some(pool_4096[idx].as_str()))
            .collect();
        let enc_4096 = encode_uuid_column(&rows_4096, 6).unwrap().unwrap();
        assert_eq!(
            inspect_uuid_inner_mode(&enc_4096).unwrap(),
            UuidInnerMode::Dict16
        );
        let dec_4096 = decode_uuid_column(&enc_4096, rows_4096.len()).unwrap();
        assert_eq!(
            dec_4096.iter().map(|o| o.as_deref()).collect::<Vec<_>>(),
            rows_4096
        );

        // 2. NDV = 4,097 (> MAX_UUID_DICT_ENTRIES):
        //    - Unconditional encode skips Dict16 cleanly and selects Split16 (round-trips 100%).
        //    - For 4,097 unique UUIDs, adaptive `encode_uuid_column` picks Split16 & beats ZstdStrings.
        let mut pool_4097 = pool_4096;
        pool_4097.push(format_uuid(
            &make_random_uuid_bytes(&mut rng),
            UuidFormat::LowerHyphen,
        ));
        let mut idx_4097: Vec<usize> = (0..=MAX_UUID_DICT_ENTRIES).collect();
        for _ in 0..8_192 {
            idx_4097.push(rng.gen_range(0..=MAX_UUID_DICT_ENTRIES));
        }
        let rows_4097_rep: Vec<Option<&str>> = idx_4097
            .iter()
            .map(|&idx| Some(pool_4097[idx].as_str()))
            .collect();
        let enc_4097_rep = encode_uuid_column_unconditional(&rows_4097_rep, 6).unwrap();
        assert_eq!(
            inspect_uuid_inner_mode(&enc_4097_rep).unwrap(),
            UuidInnerMode::Split16
        );
        let dec_4097_rep = decode_uuid_column(&enc_4097_rep, rows_4097_rep.len()).unwrap();
        assert_eq!(
            dec_4097_rep.iter().map(|o| o.as_deref()).collect::<Vec<_>>(),
            rows_4097_rep
        );

        let rows_4097_unique: Vec<Option<&str>> =
            pool_4097.iter().map(|s| Some(s.as_str())).collect();
        let enc_4097_unique = encode_uuid_column(&rows_4097_unique, 6)
            .unwrap()
            .expect("4,097 unique UUIDs should beat ZstdStrings via Split16");
        assert_eq!(
            inspect_uuid_inner_mode(&enc_4097_unique).unwrap(),
            UuidInnerMode::Split16
        );
        let dec_4097_unique = decode_uuid_column(&enc_4097_unique, rows_4097_unique.len()).unwrap();
        assert_eq!(
            dec_4097_unique
                .iter()
                .map(|o| o.as_deref())
                .collect::<Vec<_>>(),
            rows_4097_unique
        );

        // 3. Explicit DICT_IDX_U16_LE wire decode + eval_uuid_eq_mask coverage (ndv = 300, rows = 305).
        let dict_entries: Vec<[u8; 16]> = (0..300)
            .map(|_| make_random_uuid_bytes(&mut rng))
            .collect();
        let mut code_seq: Vec<u16> = (0..300u16).collect();
        code_seq.extend_from_slice(&[299, 150, 299, 42, 0]);
        let mut body = Vec::new();
        body.push(UuidFormat::UpperHyphen as u8);
        write_varint_u32(dict_entries.len() as u32, &mut body);
        for lane in 0..16 {
            for e in &dict_entries {
                body.push(e[lane]);
            }
        }
        body.push(DICT_IDX_U16_LE);
        for &c in &code_seq {
            body.extend_from_slice(&c.to_le_bytes());
        }
        let mut wire = Vec::with_capacity(UUID_CODEC_HEADER_LEN + body.len());
        wire.extend_from_slice(&UUID_CODEC_MAGIC);
        wire.push(UUID_CODEC_VERSION);
        wire.push(MODE_DICT16);
        wire.extend_from_slice(&(code_seq.len() as u32).to_le_bytes());
        wire.extend_from_slice(&(body.len() as u32).to_le_bytes());
        wire.extend_from_slice(&body);

        let expected: Vec<Option<String>> = code_seq
            .iter()
            .map(|&c| Some(format_uuid(&dict_entries[c as usize], UuidFormat::UpperHyphen)))
            .collect();
        assert_eq!(decode_uuid_column(&wire, code_seq.len()).unwrap(), expected);

        let target_upper = format_uuid(&dict_entries[299], UuidFormat::UpperHyphen);
        let target_lower = format_uuid(&dict_entries[299], UuidFormat::LowerHyphen);
        let expected_hits: Vec<bool> = code_seq.iter().map(|&c| c == 299).collect();
        assert_eq!(
            eval_uuid_eq_mask(&wire, code_seq.len(), &target_upper, false).unwrap(),
            Some(expected_hits.clone())
        );
        assert_eq!(
            eval_uuid_eq_mask(&wire, code_seq.len(), &target_lower, false).unwrap(),
            Some(vec![false; code_seq.len()])
        );
        assert_eq!(
            eval_uuid_eq_mask(&wire, code_seq.len(), &target_lower, true).unwrap(),
            Some(expected_hits)
        );
    }
}
