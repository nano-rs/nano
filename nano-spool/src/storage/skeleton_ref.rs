// SPDX-License-Identifier: AGPL-3.0-or-later

//! Clean-room byte-exact `SkeletonRefZstd` codec for JSON and non-JSON `raw_data` & multiline
//! `message` columns (`NAN-6528`, designed for L2/cold compaction).
//!
//! # Key Guarantees
//! 1. **100% clean-room AGPL-3.0-or-later Rust with `#![forbid(unsafe_code)]`** and zero external
//!    dependencies beyond crates already in `nano-spool/Cargo.toml`.
//! 2. **100% byte-exact lossless reconstruction:** never strips or canonicalizes whitespace, key
//!    ordering, escape sequences, Unicode, trailing newlines, duplicate keys, or non-JSON text.
//!    Verified via [`verify_round_trip_sha256`].
//! 3. **Unified three-mode adaptive per-row dispatcher inside a single Zstd frame:**
//!    - **Mode A (JSON Skeleton + Per-Path Leaf Streams + `COL_REF`):** Single-pass zero-copy
//!      iterative JSON tokenizer preserving every exact byte of syntax/whitespace/key order in a
//!      deduplicated skeleton table, grouping leaf values column-wise by `(skeleton_id, slot_idx)`.
//!    - **Mode B (Non-JSON Template + Typed Variable Slots + Suffix-Clone):** Clean-room template
//!      extractor for BSD/RFC5424 syslog, Linux `auditd`, Windows Event text/XML, multiline
//!      messages, CEF/LEEF, CSV, and KV logs, with exact suffix-clone against `message` and
//!      column-wise variable slot grouping.
//!    - **Mode C (Plain Verbatim Fallback):** Rows exceeding depth/slot/template caps or lacking
//!      structure store verbatim in a bounded fallback stream.
//! 4. **Column References (`COL_REF`) & Intra-Row Clones:** Leaf streams matching already-stored
//!    promoted OCSF / `unmapped` columns (`>= 50%` match; exact, JSON-escaped, case-folded, braced
//!    GUID, or RFC 4648 Base64 such as Entra `uniqueTokenIdentifier == base64(id)`) or matching an
//!    earlier slot in the same row emit compact hit bitmaps + residuals only. Referenced columns
//!    are capped (`default 64` per stripe) so decode materializes only the minimal column subset.
//! 5. **Never expands & strict CF4 corrupt-input hardening:** Races against plain length-prefixed
//!    Zstd at the same level (returning [`EncodeOutcome::FallbackPlain`] if larger), validates
//!    magic, version, flags, `xxh3_64` checksum, hard caps, bounds, UTF-8, and checked arithmetic
//!    before every allocation with zero panics.

#![forbid(unsafe_code)]

use crate::storage::dremel::Xxh3BuildHasher;
use crate::storage::{
    hex_encode, zstd_decompress_bounded, zstd_pool, Result, Sha256Hasher, StorageError,
    MAX_DECOMPRESSED_CHUNK_BYTES,
};
use std::collections::{HashMap, HashSet};
use xxhash_rust::xxh3::{xxh3_64_with_seed, Xxh3};

// =============================================================================
// Format Constants & Safety Caps
// =============================================================================

/// 4-byte magic prefix for `SkeletonRefZstd` (`SKR1`) envelopes (disjoint from Zstd magic).
pub const SKELETON_REF_MAGIC: [u8; 4] = *b"SKR1";
/// Current wire format version.
pub const SKELETON_REF_FORMAT_VERSION: u8 = 1;
/// Fixed length of the outer envelope header in bytes.
pub const SKELETON_REF_HEADER_LEN: usize = 20;

/// Outer header flag: inner body is Zstd-compressed.
const FLAG_ZSTD_COMPRESSED: u8 = 1 << 0;
const KNOWN_FLAGS_MASK: u8 = FLAG_ZSTD_COMPRESSED;

/// Domain-separated `xxh3_64` seed for outer envelope integrity verification.
const SKR1_BODY_SEED: u64 = 0x534B_5231_424F_4459; // "SKR1BODY"

/// Escaped skeleton/template slot placeholder and escape prefix bytes.
const SKEL_SLOT_MARKER: u8 = 0x00;
const SKEL_ESC_MARKER: u8 = 0x01;

/// Default cap on distinct referenced promoted OCSF columns per stripe.
pub const DEFAULT_MAX_COL_REFS: usize = 64;
/// Hard decode safety cap on referenced columns per stripe.
pub const MAX_COL_REFS_HARD_CAP: usize = 256;
/// Hard decode safety cap on a single column path string length.
pub const MAX_COL_PATH_BYTES: usize = 1_024;
/// Default max nesting depth for Mode A JSON skeleton extraction.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 16;
/// Default max slots per JSON skeleton or non-JSON template.
pub const DEFAULT_MAX_SLOTS_PER_TEMPLATE: usize = 512;
/// Hard decode cap on slots per template.
pub const MAX_SLOTS_PER_TEMPLATE_HARD_CAP: usize = 512;
/// Default max deduplicated JSON skeletons per stripe.
pub const DEFAULT_MAX_JSON_SKELETONS: usize = 512;
/// Default max deduplicated non-JSON templates per stripe.
pub const DEFAULT_MAX_NON_JSON_TEMPLATES: usize = 512;
/// Hard decode cap on total templates (Mode A + Mode B) per stripe.
pub const MAX_TEMPLATES_HARD_CAP: usize = 2_048;
/// Default max total raw bytes across all templates/skeletons in one stripe.
pub const DEFAULT_MAX_TEMPLATE_TABLE_BYTES: usize = 2 * 1024 * 1024;
/// Hard decode cap on total bytes across all templates in one stripe.
pub const MAX_TOTAL_TEMPLATE_BYTES_HARD_CAP: usize = 16 * 1024 * 1024;
/// Default max raw bytes for a single skeleton or template.
pub const DEFAULT_MAX_SINGLE_TEMPLATE_BYTES: usize = 64 * 1024;
/// Hard decode cap on a single template's byte length.
pub const MAX_SINGLE_TEMPLATE_BYTES_HARD_CAP: usize = 128 * 1024;
/// Default max array elements expanded inline in Mode A JSON skeletons before treating the array
/// as a single opaque slot (prevents skeleton explosion on variable-length arrays).
pub const DEFAULT_MAX_EXPAND_ARRAY_ELEMS: usize = 8;
/// Hard decode cap on rows per stripe (32× `DEFAULT_STRIPE_ROWS`, bounds metadata RAM on crafted
/// 0-slot uniform-dispatch inputs).
pub const MAX_SKELETON_REF_ROWS: usize = 262_144;
/// Default anti-amplification ceiling on total reconstructed UTF-8 output bytes in
/// [`PreparedSkeletonRef::decode_all`] (prevents crafted blobs from amplifying into OOM).
pub const MAX_DECODE_OUTPUT_BYTES: usize = 256 * 1024 * 1024;
/// Default per-row anti-amplification ceiling in [`PreparedSkeletonRef::decode_row`] (matches
/// `writer.rs::MAX_SINGLE_ROW_ESTIMATED_BYTES` = 32 MiB).
pub const MAX_SINGLE_ROW_DECODE_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on chained `IntraSlotRef` hop depth per template (blocks exponential `2^k` / `(4/3)^k`
/// transform-chain bombs in O(1) inside `open()`).
pub const MAX_INTRA_TRANSFORM_CHAIN_DEPTH: u8 = 4;
/// Hard decode cap on cumulative metadata/index heap allocations inside [`PreparedSkeletonRef::open`]
/// (prevents a small Zstd blob from amplifying 1-byte varints into hundreds of MiB of `Vec<i64>`/`Vec<u32>`).
pub const MAX_OPEN_METADATA_BYTES: usize = 64 * 1024 * 1024;
/// Hard decode cap on total populated leaf streams across all templates in a single stripe.
pub const MAX_TOTAL_POPULATED_SLOTS: usize = 32_768;
/// Max dictionary entries per leaf stream.
const MAX_LEAF_DICT_ENTRIES: usize = 4_096;
/// Max hex decoded byte length per value in `HexPacked` (256 hex chars = 128 binary bytes).
const MAX_HEX_BINARY_LEN: usize = 128;
/// Max fixed width eligible for byte-transposition in `FixedWidthStripped`.
const MAX_TRANSPOSE_WIDTH: usize = 32;
/// Number of sample rows probed when screening `COL_REF` / `IntraSlotRef` candidates.
const REF_PROBE_SAMPLES: usize = 24;

// Presence modes in inner body.
const PRESENCE_ALL_ABSENT: u8 = 0;
const PRESENCE_ALL_PRESENT: u8 = 1;
const PRESENCE_BITMAP: u8 = 2;

// Per-row dispatch modes.
const DISPATCH_UNIFORM: u8 = 0;
const DISPATCH_DENSE_U8: u8 = 1;
const DISPATCH_DENSE_U16_TRANSPOSED: u8 = 2;

// Leaf encoding wire tags.
const LEAF_CONSTANT: u8 = 0;
const LEAF_COL_REF: u8 = 1;
const LEAF_INTRA_REF: u8 = 2;
const LEAF_DELTA_I64: u8 = 3;
const LEAF_IPV4: u8 = 4;
const LEAF_HEX_PACKED: u8 = 5;
const LEAF_DICT: u8 = 6;
const LEAF_FIXED_WIDTH: u8 = 7;
const LEAF_PLAIN_STRINGS: u8 = 8;

// HexPacked flag bits.
const HEX_FLAG_QUOTED: u8 = 1 << 0;
const HEX_FLAG_UPPER: u8 = 1 << 1;
const HEX_FLAG_PREFIX_0X_LOWER: u8 = 1 << 2;
const HEX_FLAG_PREFIX_0X_UPPER: u8 = 1 << 3;
const HEX_FLAG_FIXED_LEN: u8 = 1 << 4;
const HEX_KNOWN_FLAGS: u8 = HEX_FLAG_QUOTED
    | HEX_FLAG_UPPER
    | HEX_FLAG_PREFIX_0X_LOWER
    | HEX_FLAG_PREFIX_0X_UPPER
    | HEX_FLAG_FIXED_LEN;

// =============================================================================
// Public API Types
// =============================================================================

/// Read-only view of already-stored promoted OCSF / `unmapped` columns in the same stripe.
///
/// Implementations should borrow directly from decoded columnar buffers where possible so both
/// encode probing and decode reconstruction stay zero-allocation on the hot path.
pub trait ColRefLookup {
    /// Total number of columns exposed by this lookup.
    fn column_count(&self) -> usize;

    /// Canonical dotted OCSF path of column `col_idx` (e.g. `"device.hostname"`), or `None` for
    /// an anonymous positional decode lookup aligned with [`ColRefTable::paths`].
    fn column_path(&self, col_idx: usize) -> Option<&str>;

    /// Borrow the string representation of column `col_idx` at `row_idx`, if present.
    fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str>;
}

/// Zero-column [`ColRefLookup`] for standalone encoding/decoding without promoted column refs.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyColRefLookup;

impl ColRefLookup for EmptyColRefLookup {
    #[inline]
    fn column_count(&self) -> usize {
        0
    }

    #[inline]
    fn column_path(&self, _col_idx: usize) -> Option<&str> {
        None
    }

    #[inline]
    fn get_col_value(&self, _col_idx: usize, _row_idx: usize) -> Option<&str> {
        None
    }
}

/// In-memory columnar table implementing [`ColRefLookup`], convenient for compactor integration
/// and unit tests.
#[derive(Debug, Default, Clone)]
pub struct ColumnTableLookup {
    columns: Vec<(String, Vec<Option<String>>)>,
}

impl ColumnTableLookup {
    pub fn new() -> Self {
        Self {
            columns: Vec::new(),
        }
    }

    pub fn add_column(&mut self, path: impl Into<String>, values: Vec<Option<String>>) -> &mut Self {
        self.columns.push((path.into(), values));
        self
    }

    pub fn add_present_column(
        &mut self,
        path: impl Into<String>,
        values: Vec<String>,
    ) -> &mut Self {
        self.columns
            .push((path.into(), values.into_iter().map(Some).collect()));
        self
    }

    /// Project this table down to ONLY the referenced columns in `table` (matching exact order),
    /// simulating a reader that materializes only the minimal OCSF column subset on `raw_data`
    /// decode.
    pub fn project(&self, table: &ColRefTable) -> Result<Self> {
        let mut out = Vec::with_capacity(table.paths.len());
        for path in &table.paths {
            let found = self
                .columns
                .iter()
                .find(|(p, _)| p == path)
                .ok_or_else(|| {
                    corrupt(
                        "SkeletonRefZstd",
                        format!("cannot project missing referenced column {path:?}"),
                    )
                })?;
            out.push((found.0.clone(), found.1.clone()));
        }
        Ok(Self { columns: out })
    }
}

impl ColRefLookup for ColumnTableLookup {
    #[inline]
    fn column_count(&self) -> usize {
        self.columns.len()
    }

    #[inline]
    fn column_path(&self, col_idx: usize) -> Option<&str> {
        self.columns.get(col_idx).map(|(p, _)| p.as_str())
    }

    #[inline]
    fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str> {
        self.columns
            .get(col_idx)
            .and_then(|(_, vals)| vals.get(row_idx))
            .and_then(|v| v.as_deref())
    }
}

/// Ordered list of promoted OCSF / `unmapped` column paths referenced by a `SkeletonRefZstd` blob.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ColRefTable {
    pub paths: Vec<String>,
}

impl ColRefTable {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.paths.len()
    }
}

/// Deterministic byte-exact transformation from a promoted column value to a raw leaf token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ColRefTransform {
    /// Exact verbatim bytes (`col_val`).
    Exact = 0,
    /// RFC 8259 JSON-escaped string enclosed in double quotes (`"..."`).
    JsonQuoted = 1,
    /// Go-style JSON-escaped string (`<`, `>`, `&` escaped as `\u003c`, `\u003e`, `\u0026`).
    JsonQuotedHtmlEscaped = 2,
    /// JSON-escaped ASCII-uppercase value enclosed in double quotes.
    JsonQuotedUpper = 3,
    /// JSON-escaped ASCII-lowercase value enclosed in double quotes.
    JsonQuotedLower = 4,
    /// Unquoted ASCII-uppercase value.
    Upper = 5,
    /// Unquoted ASCII-lowercase value.
    Lower = 6,
    /// Unquoted RFC 4648 standard Base64 with `=` padding.
    Base64 = 7,
    /// Unquoted RFC 4648 standard Base64 without padding.
    Base64NoPad = 8,
    /// Double-quoted RFC 4648 standard Base64 with `=` padding (e.g. Entra `uniqueTokenIdentifier`).
    JsonQuotedBase64 = 9,
    /// Double-quoted RFC 4648 standard Base64 without padding.
    JsonQuotedBase64NoPad = 10,
    /// Double-quoted braced uppercase GUID (`"{...}"`, e.g. Sysmon `ProcessGuid`).
    JsonQuotedBracedUpper = 11,
    /// Double-quoted braced lowercase GUID (`"{...}"`).
    JsonQuotedBracedLower = 12,
    /// Unquoted braced uppercase GUID (`{...}`, e.g. Windows Event XML).
    BracedUpper = 13,
    /// Unquoted braced lowercase GUID (`{...}`).
    BracedLower = 14,
}

impl ColRefTransform {
    fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Exact),
            1 => Ok(Self::JsonQuoted),
            2 => Ok(Self::JsonQuotedHtmlEscaped),
            3 => Ok(Self::JsonQuotedUpper),
            4 => Ok(Self::JsonQuotedLower),
            5 => Ok(Self::Upper),
            6 => Ok(Self::Lower),
            7 => Ok(Self::Base64),
            8 => Ok(Self::Base64NoPad),
            9 => Ok(Self::JsonQuotedBase64),
            10 => Ok(Self::JsonQuotedBase64NoPad),
            11 => Ok(Self::JsonQuotedBracedUpper),
            12 => Ok(Self::JsonQuotedBracedLower),
            13 => Ok(Self::BracedUpper),
            14 => Ok(Self::BracedLower),
            other => Err(corrupt(
                "SkeletonRefZstd",
                format!("unknown ColRefTransform tag {other}"),
            )),
        }
    }
}

/// Deterministic byte-exact transformation from an earlier slot `prev_slot < slot_idx` in the
/// same row to the current slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IntraTransform {
    /// Exact byte-for-byte copy of the earlier slot.
    Exact = 0,
    /// Earlier slot is a JSON string `"x"`; current slot is `"base64(unescape(x))"`.
    JsonQuotedBase64OfUnquoted = 1,
    /// Earlier slot is a JSON string `"x"`; current slot is `"base64_nopad(unescape(x))"`.
    JsonQuotedBase64NoPadOfUnquoted = 2,
    /// Earlier slot is unquoted `x`; current slot is `"json_escape(x)"`.
    JsonQuote = 3,
    /// Earlier slot is JSON string `"x"` (unescaped or escaped); current slot is unquoted `x`.
    JsonUnquote = 4,
}

impl IntraTransform {
    fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Exact),
            1 => Ok(Self::JsonQuotedBase64OfUnquoted),
            2 => Ok(Self::JsonQuotedBase64NoPadOfUnquoted),
            3 => Ok(Self::JsonQuote),
            4 => Ok(Self::JsonUnquote),
            other => Err(corrupt(
                "SkeletonRefZstd",
                format!("unknown IntraTransform tag {other}"),
            )),
        }
    }
}

/// Classification of each template table entry on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TemplateKind {
    JsonSkeleton = 0,
    NonJsonTemplate = 1,
}

impl TemplateKind {
    fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::JsonSkeleton),
            1 => Ok(Self::NonJsonTemplate),
            other => Err(corrupt(
                "SkeletonRefZstd",
                format!("unknown TemplateKind tag {other}"),
            )),
        }
    }
}

/// Tuning & safety-cap configuration for `SkeletonRefZstd` encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkeletonRefConfig {
    /// Zstd compression level (`9` for L2 compaction, `19` for cold archival).
    pub zstd_level: i32,
    /// Maximum distinct promoted OCSF columns referenced per stripe (`<= MAX_COL_REFS_HARD_CAP`).
    pub max_col_refs: usize,
    /// Maximum JSON nesting depth for Mode A (deeper JSON falls back cleanly to Mode C).
    pub max_json_depth: usize,
    /// Maximum variable slots per JSON skeleton or non-JSON template.
    pub max_slots_per_template: usize,
    /// Maximum deduplicated Mode A JSON skeletons retained per stripe.
    pub max_json_skeletons: usize,
    /// Maximum deduplicated Mode B non-JSON templates retained per stripe.
    pub max_non_json_templates: usize,
    /// Maximum cumulative bytes across all retained skeletons/templates in one stripe.
    pub max_template_table_bytes: usize,
    /// Maximum raw bytes for a single skeleton or template.
    pub max_single_template_bytes: usize,
    /// Maximum elements expanded inline for a Mode A JSON array before emitting it as one slot.
    pub max_expand_array_elems: usize,
    /// Minimum percentage (`1..=100`, default `50`) of rows matching a column/intra ref to emit it.
    pub col_ref_min_match_pct: u8,
    /// When `true` (default), race against plain length-prefixed Zstd at `zstd_level` and return
    /// [`EncodeOutcome::FallbackPlain`] whenever `SkeletonRefZstd` does not strictly shrink.
    pub race_against_plain: bool,
}

impl Default for SkeletonRefConfig {
    fn default() -> Self {
        Self::l2_default()
    }
}

impl SkeletonRefConfig {
    /// L2 compactor default (`zstd_level = 9`, `max_col_refs = 64`, plain-Zstd race enabled).
    pub fn l2_default() -> Self {
        Self {
            zstd_level: 9,
            max_col_refs: DEFAULT_MAX_COL_REFS,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            max_slots_per_template: DEFAULT_MAX_SLOTS_PER_TEMPLATE,
            max_json_skeletons: DEFAULT_MAX_JSON_SKELETONS,
            max_non_json_templates: DEFAULT_MAX_NON_JSON_TEMPLATES,
            max_template_table_bytes: DEFAULT_MAX_TEMPLATE_TABLE_BYTES,
            max_single_template_bytes: DEFAULT_MAX_SINGLE_TEMPLATE_BYTES,
            max_expand_array_elems: DEFAULT_MAX_EXPAND_ARRAY_ELEMS,
            col_ref_min_match_pct: 50,
            race_against_plain: true,
        }
    }

    /// Cold-tier compaction default (`zstd_level = 19`, `max_col_refs = 64`, plain-Zstd race enabled).
    pub fn cold_default() -> Self {
        Self {
            zstd_level: 19,
            ..Self::l2_default()
        }
    }

    fn effective_max_col_refs(&self) -> usize {
        self.max_col_refs.min(MAX_COL_REFS_HARD_CAP)
    }

    fn effective_max_slots(&self) -> usize {
        self.max_slots_per_template
            .min(MAX_SLOTS_PER_TEMPLATE_HARD_CAP)
    }

    fn effective_max_single_template_bytes(&self) -> usize {
        self.max_single_template_bytes
            .min(MAX_SINGLE_TEMPLATE_BYTES_HARD_CAP)
    }

    fn effective_max_template_table_bytes(&self) -> usize {
        self.max_template_table_bytes
            .min(MAX_TOTAL_TEMPLATE_BYTES_HARD_CAP)
    }

    fn effective_min_match_pct(&self) -> usize {
        usize::from(self.col_ref_min_match_pct.clamp(1, 100))
    }
}

/// Conservative worst-case encoder scratch memory estimate (bytes) for budget accounting in
/// `nano-spool/src/sizing.rs::worst_case_total_budgeted_mib()`.
///
/// Accounts for all peak co-resident allocations across encoder phases:
/// - Pass 1–3: per-row extracted `&str` slot slices (`rows * max_slots * 16 B`, plus per-row
///   dispatch/index metadata `rows * 48 B`) + bounded candidate template table (`2 * max_template_table_bytes`).
/// - Pass 4 / finalize: serialized uncompressed body (`<= max_chunk_bytes`) co-resident
///   with either `tpl_slot_vals` (during Pass 4) or compressed `envelope` (during `finalize_envelope`).
/// - Optional plain-Zstd race (`race_against_plain = true`): `encoded.bytes` + plain uncompressed
///   staging buffer + compressed output (each bounded by `max_chunk_bytes`).
pub fn estimate_worst_case_encoder_scratch_bytes(
    stripe_rows: usize,
    config: &SkeletonRefConfig,
) -> usize {
    estimate_worst_case_encoder_scratch_bytes_for_chunk(
        stripe_rows,
        config,
        MAX_DECOMPRESSED_CHUNK_BYTES,
    )
}

/// Bounded variant of [`estimate_worst_case_encoder_scratch_bytes`] when the caller caps the
/// per-chunk uncompressed payload to `max_chunk_bytes` (`<= MAX_DECOMPRESSED_CHUNK_BYTES`).
pub fn estimate_worst_case_encoder_scratch_bytes_for_chunk(
    stripe_rows: usize,
    config: &SkeletonRefConfig,
    max_chunk_bytes: usize,
) -> usize {
    if stripe_rows == 0 || max_chunk_bytes == 0 {
        return 0;
    }
    let chunk_cap = max_chunk_bytes.min(MAX_DECOMPRESSED_CHUNK_BYTES);
    let rows = stripe_rows.min(MAX_SKELETON_REF_ROWS);
    let max_slots = config.effective_max_slots();
    let template_cand_cap = config
        .effective_max_template_table_bytes()
        .saturating_mul(2)
        .max(4_096);
    let cand_meta = config
        .max_json_skeletons
        .min(MAX_TEMPLATES_HARD_CAP)
        .saturating_add(config.max_non_json_templates.min(MAX_TEMPLATES_HARD_CAP))
        .saturating_mul(4)
        .saturating_mul(64);
    let slot_slices = rows
        .saturating_mul(max_slots)
        .saturating_mul(std::mem::size_of::<&str>());
    let row_meta = rows.saturating_mul(64);

    // Peak Phase A: Pass 1-3 extraction/grouping (slot slices + candidate templates + row meta).
    let phase_extract = slot_slices
        .saturating_add(template_cand_cap)
        .saturating_add(cand_meta)
        .saturating_add(row_meta);

    // Peak Phase B: Pass 4 serialization (`slot_slices` + `body` bounded by chunk cap) vs
    // finalize compression (`body` + `envelope`, each bounded by `chunk_cap`).
    let phase_serialize = slot_slices.saturating_add(chunk_cap);
    let phase_finalize = chunk_cap
        .saturating_mul(2)
        .saturating_add(256 * 1024);

    // Peak Phase C: Plain-Zstd race (when enabled): `encoded.bytes` + plain `raw` + plain `zstd`.
    let phase_race = if config.race_against_plain {
        chunk_cap
            .saturating_mul(3)
            .saturating_add(256 * 1024)
    } else {
        0
    };

    phase_extract
        .max(phase_serialize)
        .max(phase_finalize)
        .max(phase_race)
}

/// Resolve a container-RAM-bounded `(SkeletonRefConfig, max_chunk_input_bytes, max_chunk_rows)`
/// tuple for `mem_mib` so `SkeletonRefZstd` encoder scratch RAM is strictly budgeted inside
/// `sizing.rs::worst_case_total_budgeted_mib()` across `256 MiB ..= 256 GiB` containers.
pub fn config_for_memory_mib(mem_mib: u64, zstd_level: i32) -> (SkeletonRefConfig, usize, usize) {
    let base = SkeletonRefConfig {
        zstd_level,
        ..SkeletonRefConfig::l2_default()
    };
    if mem_mib < 512 {
        // Sub-512 MiB containers have 0 MiB headroom above existing 60% fixed+DuckDB budget;
        // skip `SkeletonRefZstd` encoding (`0 B` scratch) while still decoding `SKR1` blobs.
        (base, 0, 0)
    } else if mem_mib < 1_024 {
        (
            SkeletonRefConfig {
                max_slots_per_template: 64,
                max_json_skeletons: 64,
                max_non_json_templates: 64,
                max_template_table_bytes: 128 * 1024,
                ..base
            },
            256 * 1024,
            1_024,
        )
    } else if mem_mib <= 1_536 {
        (
            SkeletonRefConfig {
                max_slots_per_template: 64,
                max_json_skeletons: 128,
                max_non_json_templates: 128,
                max_template_table_bytes: 256 * 1024,
                ..base
            },
            512 * 1024,
            2_048,
        )
    } else if mem_mib <= 20_480 {
        // Bounded to <= 3 MiB worst-case scratch (`2,048` rows × `64` slots, `900 KiB` chunk cap)
        // so 16 GiB / 2 vCPU pods retain both interactive DuckDB slots inside the 72% OOM cap.
        (
            SkeletonRefConfig {
                max_slots_per_template: 64,
                max_json_skeletons: 128,
                max_non_json_templates: 128,
                max_template_table_bytes: 256 * 1024,
                ..base
            },
            900 * 1024,
            2_048,
        )
    } else if mem_mib <= 40_960 {
        (
            SkeletonRefConfig {
                max_slots_per_template: 192,
                max_json_skeletons: 512,
                max_non_json_templates: 512,
                max_template_table_bytes: 1024 * 1024,
                ..base
            },
            8 * 1024 * 1024,
            8_192,
        )
    } else {
        // Capped at `DEFAULT_STRIPE_ROWS` (`8,192`) so `sizing.rs::auto_skeleton_ref_scratch_max_bytes`
        // and runtime `writer.rs`/`cold_pack.rs` chunk caps match 1:1 across 64..=256 GiB hosts.
        (
            SkeletonRefConfig {
                max_slots_per_template: 256,
                max_json_skeletons: 512,
                max_non_json_templates: 512,
                max_template_table_bytes: 2 * 1024 * 1024,
                ..base
            },
            16 * 1024 * 1024,
            crate::storage::DEFAULT_STRIPE_ROWS,
        )
    }
}

#[cfg(test)]
thread_local! {
    static TEST_SKELETON_REF_MEM_MIB_OVERRIDE: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// Effective container memory (MiB) used by `SkeletonRefZstd` chunk sizing (honors a thread-local
/// test override under `#[cfg(test)]` so multi-tier 2..=64 GiB profiles are deterministically tested).
#[inline]
pub(crate) fn effective_skeleton_ref_mem_mib() -> u64 {
    #[cfg(test)]
    if let Some(mib) = TEST_SKELETON_REF_MEM_MIB_OVERRIDE.with(|c| c.get()) {
        return mib;
    }
    crate::sizing::effective_container_memory_mib()
}

/// RAII guard overriding `effective_skeleton_ref_mem_mib()` on the current thread in tests.
#[cfg(test)]
pub(crate) struct ScopedSkeletonRefMemMibOverride {
    prev: Option<u64>,
}

#[cfg(test)]
impl ScopedSkeletonRefMemMibOverride {
    pub(crate) fn set(mem_mib: u64) -> Self {
        let prev = TEST_SKELETON_REF_MEM_MIB_OVERRIDE.with(|c| {
            let old = c.get();
            c.set(Some(mem_mib));
            old
        });
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for ScopedSkeletonRefMemMibOverride {
    fn drop(&mut self) {
        TEST_SKELETON_REF_MEM_MIB_OVERRIDE.with(|c| c.set(self.prev));
    }
}

/// Telemetry emitted alongside every `SkeletonRefZstd` encode pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SkeletonRefEncodeStats {
    pub row_count: usize,
    pub present_rows: usize,
    pub mode_a_json_rows: usize,
    pub mode_b_non_json_rows: usize,
    pub mode_c_verbatim_rows: usize,
    pub json_skeleton_count: usize,
    pub non_json_template_count: usize,
    pub col_ref_columns_used: usize,
    pub col_ref_slot_streams: usize,
    pub intra_ref_slot_streams: usize,
    pub raw_input_bytes: usize,
    pub uncompressed_body_bytes: usize,
    pub compressed_bytes: usize,
    pub plain_zstd_bytes: Option<usize>,
}

/// Self-contained encoded `SkeletonRefZstd` stripe column blob (`SKR1` envelope + single Zstd frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSkeletonRef {
    pub bytes: Vec<u8>,
    pub uncompressed_len: u32,
    pub col_ref_table: ColRefTable,
    pub stats: SkeletonRefEncodeStats,
}

/// Adaptive result of [`encode_stripe`]: never expands past plain length-prefixed Zstd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeOutcome {
    /// `SkeletonRefZstd` achieved strictly smaller compressed bytes than plain Zstd.
    SkeletonRef(EncodedSkeletonRef),
    /// Plain length-prefixed Zstd was smaller or equal; carries the already-compressed plain
    /// `ZstdStrings` payload so the caller avoids re-compressing.
    FallbackPlain {
        plain_zstd_bytes: Vec<u8>,
        plain_uncompressed_len: u32,
        skeleton_ref_bytes_len: usize,
        stats: SkeletonRefEncodeStats,
    },
}

// =============================================================================
// Clean-Room Utilities (Errors, Varints, Cursor, Base64, JSON Escapes, BitRank)
// =============================================================================

#[inline]
fn corrupt(kind: &'static str, detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind,
        detail: detail.into(),
    }
}

#[inline]
fn varint_u32_len(mut v: u32) -> usize {
    let mut len = 1usize;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

#[inline]
fn compute_envelope_checksum(header_prefix_12: &[u8], stored_body: &[u8]) -> u64 {
    let mut h = Xxh3::with_seed(SKR1_BODY_SEED);
    h.update(header_prefix_12);
    h.update(stored_body);
    h.digest()
}

/// Strict pre-allocation byte budget used for both `PreparedSkeletonRef::open` metadata accounting
/// (`MAX_OPEN_METADATA_BYTES`) and decode output anti-amplification (`MAX_DECODE_OUTPUT_BYTES`).
struct ByteBudget {
    remaining: usize,
    cap: usize,
    what: &'static str,
}

impl ByteBudget {
    #[inline]
    fn new(cap: usize, what: &'static str) -> Self {
        Self {
            remaining: cap,
            cap,
            what,
        }
    }

    #[inline]
    fn charge(&mut self, bytes: usize) -> Result<()> {
        match self.remaining.checked_sub(bytes) {
            Some(rem) => {
                self.remaining = rem;
                Ok(())
            }
            None => Err(corrupt(
                "SkeletonRefZstd",
                format!("{} exceeded safety cap of {} bytes", self.what, self.cap),
            )),
        }
    }
}

#[inline]
fn validate_bitmap_trailing_bits(bytes: &[u8], len: usize, what: &'static str) -> Result<()> {
    let expected_bytes = len.div_ceil(8);
    if bytes.len() != expected_bytes {
        return Err(corrupt(
            "SkeletonRefZstd",
            format!("{what} bitmap len {} != expected {expected_bytes}", bytes.len()),
        ));
    }
    let rem_bits = len % 8;
    if rem_bits != 0 {
        let mask = (1u8 << rem_bits) - 1;
        if (bytes[expected_bytes - 1] & !mask) != 0 {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!("non-zero trailing bits in {what} bitmap"),
            ));
        }
    }
    Ok(())
}

#[inline]
fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn write_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn take_u8(&mut self, what: &'static str) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| corrupt("SkeletonRefZstd", format!("truncated {what}")))?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn take_slice(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| corrupt("SkeletonRefZstd", format!("truncated {what}")))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    #[inline]
    fn take_span(&mut self, len: usize, what: &'static str) -> Result<Span> {
        let start = self.pos;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| corrupt("SkeletonRefZstd", format!("truncated {what}")))?;
        self.pos = end;
        let start_u32 = u32::try_from(start)
            .map_err(|_| corrupt("SkeletonRefZstd", "span start overflows u32"))?;
        let end_u32 = u32::try_from(end)
            .map_err(|_| corrupt("SkeletonRefZstd", "span end overflows u32"))?;
        Ok(Span {
            start: start_u32,
            end: end_u32,
        })
    }

    fn read_varint_u32(&mut self, what: &'static str) -> Result<u32> {
        let mut out = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.take_u8(what)?;
            if shift == 28 && (b & 0xF0) != 0 {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("varint_u32 overflow in {what}"),
                ));
            }
            out |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(corrupt(
            "SkeletonRefZstd",
            format!("unterminated varint_u32 in {what}"),
        ))
    }

    fn read_varint_u64(&mut self, what: &'static str) -> Result<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.take_u8(what)?;
            if shift == 63 && (b & 0xFE) != 0 {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("varint_u64 overflow in {what}"),
                ));
            }
            out |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(corrupt(
            "SkeletonRefZstd",
            format!("unterminated varint_u64 in {what}"),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    #[inline]
    fn slice<'a>(self, body: &'a [u8]) -> &'a [u8] {
        &body[self.start as usize..self.end as usize]
    }
}

/// Compact O(1)-rank bitmap referencing bytes inside the decompressed `body`.
#[derive(Debug, Clone)]
struct BitRank {
    bitmap: Span,
    /// Cumulative popcount of 1-bits strictly before each 64-bit word.
    prefix_ones: Vec<u32>,
    len: usize,
    total_ones: usize,
}

impl BitRank {
    fn from_span(
        body: &[u8],
        bitmap: Span,
        len: usize,
        what: &'static str,
        budget: &mut ByteBudget,
    ) -> Result<Self> {
        let bytes = bitmap.slice(body);
        validate_bitmap_trailing_bits(bytes, len, what)?;
        let words = len.div_ceil(64);
        budget.charge(words.saturating_mul(std::mem::size_of::<u32>()))?;
        let mut prefix_ones = Vec::with_capacity(words);
        let mut acc = 0u32;
        for w in 0..words {
            prefix_ones.push(acc);
            let byte_start = w * 8;
            let byte_end = (byte_start + 8).min(bytes.len());
            for &b in &bytes[byte_start..byte_end] {
                acc += b.count_ones();
            }
        }
        Ok(Self {
            bitmap,
            prefix_ones,
            len,
            total_ones: acc as usize,
        })
    }

    #[inline]
    fn get(&self, body: &[u8], idx: usize) -> bool {
        debug_assert!(idx < self.len);
        let bytes = self.bitmap.slice(body);
        (bytes[idx >> 3] & (1u8 << (idx & 7))) != 0
    }

    /// Number of 1-bits strictly before `idx` (`0..idx`).
    #[inline]
    fn rank1(&self, body: &[u8], idx: usize) -> usize {
        debug_assert!(idx < self.len);
        let bytes = self.bitmap.slice(body);
        let word = idx >> 6;
        let mut ones = self.prefix_ones[word] as usize;
        let byte_start = word << 3;
        let target_byte = idx >> 3;
        for &b in &bytes[byte_start..target_byte] {
            ones += b.count_ones() as usize;
        }
        let bit_in_byte = idx & 7;
        if bit_in_byte > 0 {
            let mask = (1u8 << bit_in_byte) - 1;
            ones += (bytes[target_byte] & mask).count_ones() as usize;
        }
        ones
    }

    /// Number of 0-bits strictly before `idx` (`0..idx`).
    #[inline]
    fn rank0(&self, body: &[u8], idx: usize) -> usize {
        idx - self.rank1(body, idx)
    }
}

/// Pure-Rust RFC 4648 standard Base64 encoder (zero extra dependencies).
pub(crate) fn base64_encode_into(input: &[u8], pad: bool, out: &mut Vec<u8>) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let chunks = input.chunks_exact(3);
    let rem = chunks.remainder();
    let expected = if pad {
        input.len().div_ceil(3) * 4
    } else {
        (input.len() * 4).div_ceil(3)
    };
    out.reserve(expected);
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize]);
        out.push(TABLE[((n >> 12) & 0x3F) as usize]);
        out.push(TABLE[((n >> 6) & 0x3F) as usize]);
        out.push(TABLE[(n & 0x3F) as usize]);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize]);
            out.push(TABLE[((n >> 12) & 0x3F) as usize]);
            if pad {
                out.push(b'=');
                out.push(b'=');
            }
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize]);
            out.push(TABLE[((n >> 12) & 0x3F) as usize]);
            out.push(TABLE[((n >> 6) & 0x3F) as usize]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }
}

/// Escape raw UTF-8 string bytes according to RFC 8259 (optionally Go-HTML escaping `<`, `>`, `&`)
/// without surrounding quotes.
fn json_escape_bytes_into(input: &[u8], html_escape: bool, case_mode: u8, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(input.len());
    for &raw_b in input {
        let b = match case_mode {
            1 => raw_b.to_ascii_uppercase(),
            2 => raw_b.to_ascii_lowercase(),
            _ => raw_b,
        };
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0F) as usize]);
            }
            b'<' if html_escape => out.extend_from_slice(b"\\u003c"),
            b'>' if html_escape => out.extend_from_slice(b"\\u003e"),
            b'&' if html_escape => out.extend_from_slice(b"\\u0026"),
            other => out.push(other),
        }
    }
}

/// Unescape a raw JSON string token `"..."` into raw UTF-8 bytes; returns `false` if not a valid
/// JSON string token.
fn json_unquote_into(quoted: &[u8], out: &mut Vec<u8>) -> bool {
    if quoted.len() < 2 || quoted[0] != b'"' || quoted[quoted.len() - 1] != b'"' {
        return false;
    }
    let inner = &quoted[1..quoted.len() - 1];
    if !inner.contains(&b'\\') {
        out.extend_from_slice(inner);
        return true;
    }
    let Ok(s) = std::str::from_utf8(quoted) else {
        return false;
    };
    let Ok(unescaped) = serde_json::from_str::<String>(s) else {
        return false;
    };
    out.extend_from_slice(unescaped.as_bytes());
    true
}

/// Exact output byte length of `json_escape_bytes_into(input, html_escape, ...)` without allocating.
#[inline]
fn exact_json_escaped_len(input: &[u8], html_escape: bool) -> usize {
    let mut len = 0usize;
    for &b in input {
        let add = match b {
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            b'<' | b'>' | b'&' if html_escape => 6,
            _ => 1,
        };
        len = len.saturating_add(add);
    }
    len
}

/// Exact output byte length of `apply_col_ref_transform(transform, col_val)` without allocating.
#[inline]
fn exact_col_ref_len(transform: ColRefTransform, col_val: &str) -> usize {
    let cb = col_val.as_bytes();
    match transform {
        ColRefTransform::Exact | ColRefTransform::Upper | ColRefTransform::Lower => cb.len(),
        ColRefTransform::BracedUpper | ColRefTransform::BracedLower => cb.len().saturating_add(2),
        ColRefTransform::JsonQuoted
        | ColRefTransform::JsonQuotedUpper
        | ColRefTransform::JsonQuotedLower => exact_json_escaped_len(cb, false).saturating_add(2),
        ColRefTransform::JsonQuotedHtmlEscaped => {
            exact_json_escaped_len(cb, true).saturating_add(2)
        }
        ColRefTransform::JsonQuotedBracedUpper | ColRefTransform::JsonQuotedBracedLower => {
            exact_json_escaped_len(cb, false).saturating_add(4)
        }
        ColRefTransform::Base64 => cb.len().div_ceil(3).saturating_mul(4),
        ColRefTransform::Base64NoPad => cb.len().saturating_mul(4).div_ceil(3),
        ColRefTransform::JsonQuotedBase64 => {
            cb.len().div_ceil(3).saturating_mul(4).saturating_add(2)
        }
        ColRefTransform::JsonQuotedBase64NoPad => {
            cb.len().saturating_mul(4).div_ceil(3).saturating_add(2)
        }
    }
}

/// Apply `transform` to promoted column value `col_val`, appending the exact bytes to `out`.
fn apply_col_ref_transform(transform: ColRefTransform, col_val: &str, out: &mut Vec<u8>) {
    let bytes = col_val.as_bytes();
    match transform {
        ColRefTransform::Exact => out.extend_from_slice(bytes),
        ColRefTransform::JsonQuoted => {
            out.push(b'"');
            json_escape_bytes_into(bytes, false, 0, out);
            out.push(b'"');
        }
        ColRefTransform::JsonQuotedHtmlEscaped => {
            out.push(b'"');
            json_escape_bytes_into(bytes, true, 0, out);
            out.push(b'"');
        }
        ColRefTransform::JsonQuotedUpper => {
            out.push(b'"');
            json_escape_bytes_into(bytes, false, 1, out);
            out.push(b'"');
        }
        ColRefTransform::JsonQuotedLower => {
            out.push(b'"');
            json_escape_bytes_into(bytes, false, 2, out);
            out.push(b'"');
        }
        ColRefTransform::Upper => {
            out.reserve(bytes.len());
            for &b in bytes {
                out.push(b.to_ascii_uppercase());
            }
        }
        ColRefTransform::Lower => {
            out.reserve(bytes.len());
            for &b in bytes {
                out.push(b.to_ascii_lowercase());
            }
        }
        ColRefTransform::Base64 => base64_encode_into(bytes, true, out),
        ColRefTransform::Base64NoPad => base64_encode_into(bytes, false, out),
        ColRefTransform::JsonQuotedBase64 => {
            out.push(b'"');
            base64_encode_into(bytes, true, out);
            out.push(b'"');
        }
        ColRefTransform::JsonQuotedBase64NoPad => {
            out.push(b'"');
            base64_encode_into(bytes, false, out);
            out.push(b'"');
        }
        ColRefTransform::JsonQuotedBracedUpper => {
            out.extend_from_slice(b"\"{");
            json_escape_bytes_into(bytes, false, 1, out);
            out.extend_from_slice(b"}\"");
        }
        ColRefTransform::JsonQuotedBracedLower => {
            out.extend_from_slice(b"\"{");
            json_escape_bytes_into(bytes, false, 2, out);
            out.extend_from_slice(b"}\"");
        }
        ColRefTransform::BracedUpper => {
            out.push(b'{');
            for &b in bytes {
                out.push(b.to_ascii_uppercase());
            }
            out.push(b'}');
        }
        ColRefTransform::BracedLower => {
            out.push(b'{');
            for &b in bytes {
                out.push(b.to_ascii_lowercase());
            }
            out.push(b'}');
        }
    }
}

/// Fast exact match check for `(transform, col_val)` against raw leaf `target`, with O(1) length
/// pre-filters and zero per-call heap allocation via `scratch`.
#[inline]
fn col_ref_matches(
    transform: ColRefTransform,
    col_val: &str,
    target: &str,
    scratch: &mut Vec<u8>,
) -> bool {
    let cb = col_val.as_bytes();
    let tb = target.as_bytes();
    match transform {
        ColRefTransform::Exact => cb == tb,
        ColRefTransform::Upper => {
            cb.len() == tb.len()
                && cb
                    .iter()
                    .zip(tb.iter())
                    .all(|(&a, &b)| a.to_ascii_uppercase() == b)
        }
        ColRefTransform::Lower => {
            cb.len() == tb.len()
                && cb
                    .iter()
                    .zip(tb.iter())
                    .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        }
        ColRefTransform::BracedUpper => {
            tb.len() == cb.len().saturating_add(2)
                && tb.first() == Some(&b'{')
                && tb.last() == Some(&b'}')
                && cb
                    .iter()
                    .zip(&tb[1..tb.len() - 1])
                    .all(|(&a, &b)| a.to_ascii_uppercase() == b)
        }
        ColRefTransform::BracedLower => {
            tb.len() == cb.len().saturating_add(2)
                && tb.first() == Some(&b'{')
                && tb.last() == Some(&b'}')
                && cb
                    .iter()
                    .zip(&tb[1..tb.len() - 1])
                    .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        }
        ColRefTransform::JsonQuoted => {
            if tb.len() < 2 || tb[0] != b'"' || tb[tb.len() - 1] != b'"' {
                return false;
            }
            let inner = &tb[1..tb.len() - 1];
            if inner.len() == cb.len() && inner == cb {
                // Verify no byte would have needed JSON escaping (if it matched raw, check fast).
                return !cb.iter().any(|&b| b == b'"' || b == b'\\' || b < 0x20);
            }
            if inner.len() < cb.len() || inner.len() > cb.len().saturating_mul(6) {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::JsonQuotedHtmlEscaped => {
            if tb.len() < 2 || tb[0] != b'"' || tb[tb.len() - 1] != b'"' {
                return false;
            }
            let inner = &tb[1..tb.len() - 1];
            if inner.len() == cb.len() && inner == cb {
                return !cb
                    .iter()
                    .any(|&b| matches!(b, b'"' | b'\\' | b'<' | b'>' | b'&') || b < 0x20);
            }
            if inner.len() < cb.len() || inner.len() > cb.len().saturating_mul(6) {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::JsonQuotedUpper | ColRefTransform::JsonQuotedLower => {
            if tb.len() < 2 || tb[0] != b'"' || tb[tb.len() - 1] != b'"' {
                return false;
            }
            let inner = &tb[1..tb.len() - 1];
            if inner.len() < cb.len() || inner.len() > cb.len().saturating_mul(6) {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::JsonQuotedBracedUpper | ColRefTransform::JsonQuotedBracedLower => {
            if tb.len() < 4
                || !tb.starts_with(b"\"{")
                || !tb.ends_with(b"}\"")
                || tb.len() - 4 < cb.len()
            {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::Base64 => {
            if tb.len() != cb.len().div_ceil(3) * 4 {
                return false;
            }
            scratch.clear();
            base64_encode_into(cb, true, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::Base64NoPad => {
            if tb.len() != (cb.len() * 4).div_ceil(3) {
                return false;
            }
            scratch.clear();
            base64_encode_into(cb, false, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::JsonQuotedBase64 => {
            if tb.len() < 2
                || tb[0] != b'"'
                || tb[tb.len() - 1] != b'"'
                || tb.len() - 2 != cb.len().div_ceil(3) * 4
            {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
        ColRefTransform::JsonQuotedBase64NoPad => {
            if tb.len() < 2
                || tb[0] != b'"'
                || tb[tb.len() - 1] != b'"'
                || tb.len() - 2 != (cb.len() * 4).div_ceil(3)
            {
                return false;
            }
            scratch.clear();
            apply_col_ref_transform(transform, col_val, scratch);
            scratch.as_slice() == tb
        }
    }
}

/// Detect the first matching [`ColRefTransform`] from `col_val` to `target`, using fast O(1)
/// length/quote pre-checks so non-matches exit immediately.
fn detect_col_ref_transform(
    col_val: &str,
    target: &str,
    scratch: &mut Vec<u8>,
) -> Option<ColRefTransform> {
    if col_val.is_empty() || target.is_empty() {
        return None;
    }
    let tb = target.as_bytes();
    let is_quoted = tb.len() >= 2 && tb[0] == b'"' && tb[tb.len() - 1] == b'"';
    if is_quoted {
        // Order from most common to rarest.
        for t in [
            ColRefTransform::JsonQuoted,
            ColRefTransform::JsonQuotedUpper,
            ColRefTransform::JsonQuotedLower,
            ColRefTransform::JsonQuotedBase64,
            ColRefTransform::JsonQuotedBase64NoPad,
            ColRefTransform::JsonQuotedBracedUpper,
            ColRefTransform::JsonQuotedBracedLower,
            ColRefTransform::JsonQuotedHtmlEscaped,
            ColRefTransform::Exact,
        ] {
            if col_ref_matches(t, col_val, target, scratch) {
                return Some(t);
            }
        }
    } else {
        for t in [
            ColRefTransform::Exact,
            ColRefTransform::Upper,
            ColRefTransform::Lower,
            ColRefTransform::Base64,
            ColRefTransform::Base64NoPad,
            ColRefTransform::BracedUpper,
            ColRefTransform::BracedLower,
        ] {
            if col_ref_matches(t, col_val, target, scratch) {
                return Some(t);
            }
        }
    }
    None
}

/// Apply `transform` to an earlier slot's raw bytes, charging exact output bytes to `budget`
/// BEFORE mutating/reserving `out`.
fn apply_intra_transform(
    transform: IntraTransform,
    prev_bytes: &[u8],
    scratch: &mut Vec<u8>,
    budget: &mut ByteBudget,
    out: &mut Vec<u8>,
) -> Result<()> {
    match transform {
        IntraTransform::Exact => {
            budget.charge(prev_bytes.len())?;
            out.extend_from_slice(prev_bytes);
            Ok(())
        }
        IntraTransform::JsonQuotedBase64OfUnquoted => {
            scratch.clear();
            if !json_unquote_into(prev_bytes, scratch) {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    "IntraTransform::JsonQuotedBase64OfUnquoted applied to non-JSON-string slot",
                ));
            }
            let out_len = scratch.len().div_ceil(3).saturating_mul(4).saturating_add(2);
            budget.charge(out_len)?;
            out.push(b'"');
            base64_encode_into(scratch, true, out);
            out.push(b'"');
            Ok(())
        }
        IntraTransform::JsonQuotedBase64NoPadOfUnquoted => {
            scratch.clear();
            if !json_unquote_into(prev_bytes, scratch) {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    "IntraTransform::JsonQuotedBase64NoPadOfUnquoted applied to non-JSON-string slot",
                ));
            }
            let out_len = scratch.len().saturating_mul(4).div_ceil(3).saturating_add(2);
            budget.charge(out_len)?;
            out.push(b'"');
            base64_encode_into(scratch, false, out);
            out.push(b'"');
            Ok(())
        }
        IntraTransform::JsonQuote => {
            let out_len = exact_json_escaped_len(prev_bytes, false).saturating_add(2);
            budget.charge(out_len)?;
            out.push(b'"');
            json_escape_bytes_into(prev_bytes, false, 0, out);
            out.push(b'"');
            Ok(())
        }
        IntraTransform::JsonUnquote => {
            scratch.clear();
            if !json_unquote_into(prev_bytes, scratch) {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    "IntraTransform::JsonUnquote applied to non-JSON-string slot",
                ));
            }
            budget.charge(scratch.len())?;
            out.extend_from_slice(scratch);
            Ok(())
        }
    }
}

fn intra_matches(
    transform: IntraTransform,
    prev: &str,
    target: &str,
    scratch1: &mut Vec<u8>,
    scratch2: &mut Vec<u8>,
) -> bool {
    let pb = prev.as_bytes();
    let tb = target.as_bytes();
    match transform {
        IntraTransform::Exact => pb == tb,
        IntraTransform::JsonQuotedBase64OfUnquoted => {
            if pb.len() < 2
                || pb[0] != b'"'
                || pb[pb.len() - 1] != b'"'
                || tb.len() < 2
                || tb[0] != b'"'
                || tb[tb.len() - 1] != b'"'
            {
                return false;
            }
            scratch1.clear();
            if !json_unquote_into(pb, scratch1) {
                return false;
            }
            if tb.len() - 2 != scratch1.len().div_ceil(3) * 4 {
                return false;
            }
            scratch2.clear();
            scratch2.push(b'"');
            base64_encode_into(scratch1, true, scratch2);
            scratch2.push(b'"');
            scratch2.as_slice() == tb
        }
        IntraTransform::JsonQuotedBase64NoPadOfUnquoted => {
            if pb.len() < 2
                || pb[0] != b'"'
                || pb[pb.len() - 1] != b'"'
                || tb.len() < 2
                || tb[0] != b'"'
                || tb[tb.len() - 1] != b'"'
            {
                return false;
            }
            scratch1.clear();
            if !json_unquote_into(pb, scratch1) {
                return false;
            }
            if tb.len() - 2 != (scratch1.len() * 4).div_ceil(3) {
                return false;
            }
            scratch2.clear();
            scratch2.push(b'"');
            base64_encode_into(scratch1, false, scratch2);
            scratch2.push(b'"');
            scratch2.as_slice() == tb
        }
        IntraTransform::JsonQuote => {
            if tb.len() < 2 || tb[0] != b'"' || tb[tb.len() - 1] != b'"' || tb.len() - 2 < pb.len()
            {
                return false;
            }
            scratch2.clear();
            scratch2.push(b'"');
            json_escape_bytes_into(pb, false, 0, scratch2);
            scratch2.push(b'"');
            scratch2.as_slice() == tb
        }
        IntraTransform::JsonUnquote => {
            if pb.len() < 2 || pb[0] != b'"' || pb[pb.len() - 1] != b'"' || pb.len() - 2 < tb.len()
            {
                return false;
            }
            scratch2.clear();
            json_unquote_into(pb, scratch2) && scratch2.as_slice() == tb
        }
    }
}

fn detect_intra_transform(
    prev: &str,
    target: &str,
    scratch1: &mut Vec<u8>,
    scratch2: &mut Vec<u8>,
) -> Option<IntraTransform> {
    if prev.is_empty() || target.is_empty() {
        return None;
    }
    for t in [
        IntraTransform::Exact,
        IntraTransform::JsonQuotedBase64OfUnquoted,
        IntraTransform::JsonQuotedBase64NoPadOfUnquoted,
        IntraTransform::JsonQuote,
        IntraTransform::JsonUnquote,
    ] {
        if intra_matches(t, prev, target, scratch1, scratch2) {
            return Some(t);
        }
    }
    None
}

/// Push literal bytes into an encoded skeleton/template, escaping `0x00` and `0x01`, while
/// checking `max_len` BEFORE copying so huge literals fail fast without unbounded allocation.
#[inline]
fn try_push_escaped_literal(out: &mut Vec<u8>, bytes: &[u8], max_len: usize) -> bool {
    if out.len().saturating_add(bytes.len()) > max_len {
        return false;
    }
    let extra = bytes
        .iter()
        .filter(|&&b| b == SKEL_SLOT_MARKER || b == SKEL_ESC_MARKER)
        .count();
    if out.len().saturating_add(bytes.len()).saturating_add(extra) > max_len {
        return false;
    }
    out.reserve(bytes.len() + extra);
    for &b in bytes {
        if b == SKEL_SLOT_MARKER || b == SKEL_ESC_MARKER {
            out.push(SKEL_ESC_MARKER);
        }
        out.push(b);
    }
    true
}

#[inline]
fn try_push_escaped_byte(out: &mut Vec<u8>, b: u8, max_len: usize) -> bool {
    let need = if b == SKEL_SLOT_MARKER || b == SKEL_ESC_MARKER {
        2
    } else {
        1
    };
    if out.len().saturating_add(need) > max_len {
        return false;
    }
    if need == 2 {
        out.push(SKEL_ESC_MARKER);
    }
    out.push(b);
    true
}

#[inline]
fn try_push_slot_marker(out: &mut Vec<u8>, max_len: usize) -> bool {
    if out.len() >= max_len {
        return false;
    }
    out.push(SKEL_SLOT_MARKER);
    true
}

/// Unescape a wire skeleton/template into flat literal bytes + per-literal end offsets.
/// Guarantees `literal_ends.len() == slot_count + 1` and every literal slice is valid UTF-8,
/// charging heap allocations to `budget` BEFORE allocating.
fn parse_template_literals(
    encoded: &[u8],
    budget: &mut ByteBudget,
) -> Result<(Vec<u8>, Vec<u32>, usize)> {
    // Count slots up-front in O(len) so we can bound and charge both `flat` and `ends` before allocating.
    let mut slot_count = 0usize;
    let mut unescaped_len = 0usize;
    let mut i = 0usize;
    while i < encoded.len() {
        match encoded[i] {
            SKEL_SLOT_MARKER => {
                slot_count += 1;
                if slot_count > MAX_SLOTS_PER_TEMPLATE_HARD_CAP {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!(
                            "template slot count {slot_count} exceeds cap {MAX_SLOTS_PER_TEMPLATE_HARD_CAP}"
                        ),
                    ));
                }
                i += 1;
            }
            SKEL_ESC_MARKER => {
                i += 1;
                let escaped = *encoded.get(i).ok_or_else(|| {
                    corrupt("SkeletonRefZstd", "dangling escape byte at end of template")
                })?;
                if escaped != SKEL_SLOT_MARKER && escaped != SKEL_ESC_MARKER {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("invalid template escape byte {escaped:#04x}"),
                    ));
                }
                unescaped_len += 1;
                i += 1;
            }
            _ => {
                unescaped_len += 1;
                i += 1;
            }
        }
    }

    let ends_bytes = (slot_count + 1).saturating_mul(std::mem::size_of::<u32>());
    budget.charge(unescaped_len.saturating_add(ends_bytes))?;

    let mut flat = Vec::with_capacity(unescaped_len);
    let mut ends = Vec::with_capacity(slot_count + 1);
    let mut lit_start = 0usize;
    i = 0;
    while i < encoded.len() {
        match encoded[i] {
            SKEL_SLOT_MARKER => {
                if std::str::from_utf8(&flat[lit_start..]).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in template literal"));
                }
                let end_u32 = u32::try_from(flat.len())
                    .map_err(|_| corrupt("SkeletonRefZstd", "template literal overflows u32"))?;
                ends.push(end_u32);
                lit_start = flat.len();
                i += 1;
            }
            SKEL_ESC_MARKER => {
                flat.push(encoded[i + 1]);
                i += 2;
            }
            b => {
                flat.push(b);
                i += 1;
            }
        }
    }
    if std::str::from_utf8(&flat[lit_start..]).is_err() {
        return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in template literal"));
    }
    let end_u32 = u32::try_from(flat.len())
        .map_err(|_| corrupt("SkeletonRefZstd", "template literal overflows u32"))?;
    ends.push(end_u32);
    Ok((flat, ends, slot_count))
}

#[inline]
fn append_i64(v: i64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut at = buf.len();
    let mut n = v.unsigned_abs();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if v < 0 {
        at -= 1;
        buf[at] = b'-';
    }
    out.extend_from_slice(&buf[at..]);
}

/// Strictly parse canonical base-10 `i64` (no leading zeros like `"01"`, no `"-0"`, no `"+"`).
fn parse_canonical_i64(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let digits = if b[0] == b'-' {
        if b.len() == 1 || b[1] == b'0' {
            return None;
        }
        &b[1..]
    } else {
        if b.len() > 1 && b[0] == b'0' {
            return None;
        }
        b
    };
    if !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Strictly parse canonical dotted-quad IPv4 (no leading zeros per octet).
fn parse_canonical_ipv4(s: &str) -> Option<[u8; 4]> {
    let b = s.as_bytes();
    if b.len() < 7 || b.len() > 15 {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut part = 0usize;
    let mut i = 0usize;
    while part < 4 {
        let start = i;
        let mut val: u16 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            val = val * 10 + u16::from(b[i] - b'0');
            if val > 255 {
                return None;
            }
            i += 1;
        }
        let dlen = i - start;
        if dlen == 0 || (dlen > 1 && b[start] == b'0') {
            return None;
        }
        octets[part] = val as u8;
        part += 1;
        if part < 4 {
            if i >= b.len() || b[i] != b'.' {
                return None;
            }
            i += 1;
        }
    }
    if i == b.len() {
        Some(octets)
    } else {
        None
    }
}

#[inline]
fn hex_nibble_strict(b: u8, upper: bool) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' if !upper => Some(b - b'a' + 10),
        b'A'..=b'F' if upper => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Domain-separated FIPS 180-4 SHA-256 over `rows: &[Option<&str>]`.
/// Distinguishes `None` vs `Some("")` and length-prefixes every row so boundary shifts cannot
/// collide.
pub fn rows_sha256(rows: &[Option<&str>]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"SKR1SHA256v1");
    hasher.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        match row {
            None => hasher.update(&[0u8]),
            Some(s) => {
                hasher.update(&[1u8]);
                hasher.update(&(s.len() as u64).to_le_bytes());
                hasher.update(s.as_bytes());
            }
        }
    }
    hasher.finalize()
}

fn rows_sha256_owned(rows: &[Option<String>]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"SKR1SHA256v1");
    hasher.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        match row {
            None => hasher.update(&[0u8]),
            Some(s) => {
                hasher.update(&[1u8]);
                hasher.update(&(s.len() as u64).to_le_bytes());
                hasher.update(s.as_bytes());
            }
        }
    }
    hasher.finalize()
}

/// Decode `encoded_blob` using `col_lookup` and verify **100% byte-for-byte SHA-256 identity**
/// against `original_rows`.
pub fn verify_round_trip_sha256<C: ColRefLookup + ?Sized>(
    original_rows: &[Option<&str>],
    encoded_blob: &[u8],
    col_lookup: &C,
) -> Result<()> {
    let decoded = decode_stripe(encoded_blob, col_lookup)?;
    let expected = rows_sha256(original_rows);
    let actual = rows_sha256_owned(&decoded);
    if expected != actual || decoded.len() != original_rows.len() {
        return Err(StorageError::ChecksumMismatch {
            expected: hex_encode(&expected),
            actual: hex_encode(&actual),
        });
    }
    Ok(())
}

// =============================================================================
// Mode A: Single-Pass Zero-Copy Iterative JSON Skeleton Extractor
// =============================================================================

enum JsonScanOutcome<'a> {
    Extracted {
        skeleton: Vec<u8>,
        slots: Vec<&'a str>,
    },
    /// Well-formed JSON prefix that exceeded depth, slot, or single-template byte caps -> Mode C.
    ExceededCaps,
    /// Not JSON or invalid JSON syntax -> eligible for Mode B or Mode C.
    NotJson,
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Advance `pos` past a valid RFC 8259 JSON string token starting at `bytes[*pos] == b'"'`.
fn scan_json_string(bytes: &[u8], pos: &mut usize) -> bool {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return false;
    }
    let mut i = *pos + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            *pos = i + 1;
            return true;
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return false;
            }
            match bytes[i] {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                b'u' => {
                    if i + 4 >= bytes.len()
                        || !bytes[i + 1..=i + 4].iter().all(|c| c.is_ascii_hexdigit())
                    {
                        return false;
                    }
                    i += 5;
                }
                _ => return false,
            }
        } else if b < 0x20 {
            return false;
        } else {
            i += 1;
        }
    }
    false
}

/// Advance `pos` past a valid RFC 8259 JSON number token.
fn scan_json_number(bytes: &[u8], pos: &mut usize) -> bool {
    let mut i = *pos;
    if i >= bytes.len() {
        return false;
    }
    if bytes[i] == b'-' {
        i += 1;
        if i >= bytes.len() {
            return false;
        }
    }
    match bytes[i] {
        b'0' => i += 1,
        b'1'..=b'9' => {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        _ => return false,
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    *pos = i;
    true
}

/// Iterative validator for an opaque skipped JSON value (used when an array exceeds
/// `max_expand_array_elems`). Returns `Ok(())` on valid JSON within `max_depth`, `Err(true)` on
/// depth cap exceeded, or `Err(false)` on syntax error.
fn scan_opaque_json_value(
    bytes: &[u8],
    pos: &mut usize,
    base_depth: usize,
    max_depth: usize,
) -> std::result::Result<(), bool> {
    #[derive(Clone, Copy)]
    enum OpaqueFrame {
        Obj,
        Arr,
    }
    let mut stack: Vec<OpaqueFrame> = Vec::new();
    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && is_json_ws(bytes[*p]) {
            *p += 1;
        }
    };
    'parse_value: loop {
        skip_ws(pos);
        if *pos >= bytes.len() {
            return Err(false);
        }
        match bytes[*pos] {
            b'{' => {
                if base_depth + stack.len() + 1 > max_depth {
                    return Err(true);
                }
                *pos += 1;
                skip_ws(pos);
                if *pos < bytes.len() && bytes[*pos] == b'}' {
                    *pos += 1;
                } else {
                    if !scan_json_string(bytes, pos) {
                        return Err(false);
                    }
                    skip_ws(pos);
                    if *pos >= bytes.len() || bytes[*pos] != b':' {
                        return Err(false);
                    }
                    *pos += 1;
                    stack.push(OpaqueFrame::Obj);
                    continue 'parse_value;
                }
            }
            b'[' => {
                if base_depth + stack.len() + 1 > max_depth {
                    return Err(true);
                }
                *pos += 1;
                skip_ws(pos);
                if *pos < bytes.len() && bytes[*pos] == b']' {
                    *pos += 1;
                } else {
                    stack.push(OpaqueFrame::Arr);
                    continue 'parse_value;
                }
            }
            b'"' => {
                if !scan_json_string(bytes, pos) {
                    return Err(false);
                }
            }
            b'-' | b'0'..=b'9' => {
                if !scan_json_number(bytes, pos) {
                    return Err(false);
                }
            }
            b't' => {
                if bytes[*pos..].starts_with(b"true") {
                    *pos += 4;
                } else {
                    return Err(false);
                }
            }
            b'f' => {
                if bytes[*pos..].starts_with(b"false") {
                    *pos += 5;
                } else {
                    return Err(false);
                }
            }
            b'n' => {
                if bytes[*pos..].starts_with(b"null") {
                    *pos += 4;
                } else {
                    return Err(false);
                }
            }
            _ => return Err(false),
        }

        // Value completed: advance enclosing containers.
        loop {
            let Some(frame) = stack.last().copied() else {
                return Ok(());
            };
            skip_ws(pos);
            if *pos >= bytes.len() {
                return Err(false);
            }
            match frame {
                OpaqueFrame::Obj => match bytes[*pos] {
                    b',' => {
                        *pos += 1;
                        skip_ws(pos);
                        if !scan_json_string(bytes, pos) {
                            return Err(false);
                        }
                        skip_ws(pos);
                        if *pos >= bytes.len() || bytes[*pos] != b':' {
                            return Err(false);
                        }
                        *pos += 1;
                        continue 'parse_value;
                    }
                    b'}' => {
                        *pos += 1;
                        stack.pop();
                    }
                    _ => return Err(false),
                },
                OpaqueFrame::Arr => match bytes[*pos] {
                    b',' => {
                        *pos += 1;
                        continue 'parse_value;
                    }
                    b']' => {
                        *pos += 1;
                        stack.pop();
                    }
                    _ => return Err(false),
                },
            }
        }
    }
}

/// Single-pass zero-copy iterative JSON skeleton extractor.
/// Preserves EVERY exact byte of whitespace, key spelling/order, escapes, and trailing newlines.
fn scan_json_skeleton<'a>(input: &'a str, config: &SkeletonRefConfig) -> JsonScanOutcome<'a> {
    let bytes = input.as_bytes();
    let max_depth = config.max_json_depth;
    let max_slots = config.effective_max_slots();
    let max_skel_bytes = config.effective_max_single_template_bytes();
    let max_expand_array = config.max_expand_array_elems;

    let mut pos = 0usize;
    while pos < bytes.len() && is_json_ws(bytes[pos]) {
        pos += 1;
    }
    if pos >= bytes.len() || (bytes[pos] != b'{' && bytes[pos] != b'[') {
        return JsonScanOutcome::NotJson;
    }

    let mut skeleton = Vec::with_capacity(bytes.len().min(max_skel_bytes).min(4_096));
    let mut slots: Vec<&'a str> = Vec::with_capacity(32);

    // Copy leading whitespace verbatim (checking cap BEFORE copying).
    if pos > 0 && !try_push_escaped_literal(&mut skeleton, &bytes[..pos], max_skel_bytes) {
        return JsonScanOutcome::ExceededCaps;
    }

    #[derive(Clone, Copy)]
    enum Frame {
        Obj,
        Arr {
            start_byte: usize,
            saved_skel_len: usize,
            saved_slots_len: usize,
            elem_count: usize,
        },
    }

    let mut stack: Vec<Frame> = Vec::with_capacity(max_depth.min(32));

    let copy_ws = |p: &mut usize, skel: &mut Vec<u8>| -> bool {
        let start = *p;
        while *p < bytes.len() && is_json_ws(bytes[*p]) {
            *p += 1;
        }
        if *p > start {
            try_push_escaped_literal(skel, &bytes[start..*p], max_skel_bytes)
        } else {
            true
        }
    };

    'parse_value: loop {
        if !copy_ws(&mut pos, &mut skeleton) {
            return JsonScanOutcome::ExceededCaps;
        }
        if pos >= bytes.len() {
            return JsonScanOutcome::NotJson;
        }
        match bytes[pos] {
            b'{' => {
                if stack.len() + 1 > max_depth {
                    return JsonScanOutcome::ExceededCaps;
                }
                if !try_push_escaped_byte(&mut skeleton, b'{', max_skel_bytes) {
                    return JsonScanOutcome::ExceededCaps;
                }
                pos += 1;
                if !copy_ws(&mut pos, &mut skeleton) {
                    return JsonScanOutcome::ExceededCaps;
                }
                if pos < bytes.len() && bytes[pos] == b'}' {
                    if !try_push_escaped_byte(&mut skeleton, b'}', max_skel_bytes) {
                        return JsonScanOutcome::ExceededCaps;
                    }
                    pos += 1;
                } else {
                    let key_start = pos;
                    if !scan_json_string(bytes, &mut pos) {
                        return JsonScanOutcome::NotJson;
                    }
                    if !try_push_escaped_literal(
                        &mut skeleton,
                        &bytes[key_start..pos],
                        max_skel_bytes,
                    ) {
                        return JsonScanOutcome::ExceededCaps;
                    }
                    if !copy_ws(&mut pos, &mut skeleton) {
                        return JsonScanOutcome::ExceededCaps;
                    }
                    if pos >= bytes.len() || bytes[pos] != b':' {
                        return JsonScanOutcome::NotJson;
                    }
                    if !try_push_escaped_byte(&mut skeleton, b':', max_skel_bytes) {
                        return JsonScanOutcome::ExceededCaps;
                    }
                    pos += 1;
                    stack.push(Frame::Obj);
                    continue 'parse_value;
                }
            }
            b'[' => {
                if stack.len() + 1 > max_depth {
                    return JsonScanOutcome::ExceededCaps;
                }
                let start_byte = pos;
                let saved_skel_len = skeleton.len();
                let saved_slots_len = slots.len();
                if !try_push_escaped_byte(&mut skeleton, b'[', max_skel_bytes) {
                    return JsonScanOutcome::ExceededCaps;
                }
                pos += 1;
                if !copy_ws(&mut pos, &mut skeleton) {
                    return JsonScanOutcome::ExceededCaps;
                }
                if pos < bytes.len() && bytes[pos] == b']' {
                    if !try_push_escaped_byte(&mut skeleton, b']', max_skel_bytes) {
                        return JsonScanOutcome::ExceededCaps;
                    }
                    pos += 1;
                } else if max_expand_array == 0 {
                    // Emit entire non-empty array as one opaque slot.
                    skeleton.truncate(saved_skel_len);
                    slots.truncate(saved_slots_len);
                    pos = start_byte;
                    match scan_opaque_json_value(bytes, &mut pos, stack.len(), max_depth) {
                        Ok(()) => {
                            if slots.len() >= max_slots
                                || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                            {
                                return JsonScanOutcome::ExceededCaps;
                            }
                            slots.push(&input[start_byte..pos]);
                        }
                        Err(true) => return JsonScanOutcome::ExceededCaps,
                        Err(false) => return JsonScanOutcome::NotJson,
                    }
                } else {
                    stack.push(Frame::Arr {
                        start_byte,
                        saved_skel_len,
                        saved_slots_len,
                        elem_count: 1,
                    });
                    continue 'parse_value;
                }
            }
            b'"' => {
                let val_start = pos;
                if !scan_json_string(bytes, &mut pos) {
                    return JsonScanOutcome::NotJson;
                }
                if slots.len() >= max_slots || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                {
                    return JsonScanOutcome::ExceededCaps;
                }
                slots.push(&input[val_start..pos]);
            }
            b'-' | b'0'..=b'9' => {
                let val_start = pos;
                if !scan_json_number(bytes, &mut pos) {
                    return JsonScanOutcome::NotJson;
                }
                if slots.len() >= max_slots || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                {
                    return JsonScanOutcome::ExceededCaps;
                }
                slots.push(&input[val_start..pos]);
            }
            b't' => {
                if !bytes[pos..].starts_with(b"true") {
                    return JsonScanOutcome::NotJson;
                }
                let val_start = pos;
                pos += 4;
                if slots.len() >= max_slots || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                {
                    return JsonScanOutcome::ExceededCaps;
                }
                slots.push(&input[val_start..pos]);
            }
            b'f' => {
                if !bytes[pos..].starts_with(b"false") {
                    return JsonScanOutcome::NotJson;
                }
                let val_start = pos;
                pos += 5;
                if slots.len() >= max_slots || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                {
                    return JsonScanOutcome::ExceededCaps;
                }
                slots.push(&input[val_start..pos]);
            }
            b'n' => {
                if !bytes[pos..].starts_with(b"null") {
                    return JsonScanOutcome::NotJson;
                }
                let val_start = pos;
                pos += 4;
                if slots.len() >= max_slots || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                {
                    return JsonScanOutcome::ExceededCaps;
                }
                slots.push(&input[val_start..pos]);
            }
            _ => return JsonScanOutcome::NotJson,
        }

        // Value completed: advance enclosing containers.
        loop {
            let Some(frame) = stack.last_mut() else {
                // Root value completed: copy trailing whitespace verbatim and require EOF.
                if !copy_ws(&mut pos, &mut skeleton) {
                    return JsonScanOutcome::ExceededCaps;
                }
                if pos == bytes.len() {
                    return JsonScanOutcome::Extracted { skeleton, slots };
                } else {
                    return JsonScanOutcome::NotJson;
                }
            };
            if !copy_ws(&mut pos, &mut skeleton) {
                return JsonScanOutcome::ExceededCaps;
            }
            if pos >= bytes.len() {
                return JsonScanOutcome::NotJson;
            }
            match frame {
                Frame::Obj => match bytes[pos] {
                    b',' => {
                        if !try_push_escaped_byte(&mut skeleton, b',', max_skel_bytes) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        pos += 1;
                        if !copy_ws(&mut pos, &mut skeleton) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        let key_start = pos;
                        if !scan_json_string(bytes, &mut pos) {
                            return JsonScanOutcome::NotJson;
                        }
                        if !try_push_escaped_literal(
                            &mut skeleton,
                            &bytes[key_start..pos],
                            max_skel_bytes,
                        ) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        if !copy_ws(&mut pos, &mut skeleton) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        if pos >= bytes.len() || bytes[pos] != b':' {
                            return JsonScanOutcome::NotJson;
                        }
                        if !try_push_escaped_byte(&mut skeleton, b':', max_skel_bytes) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        pos += 1;
                        continue 'parse_value;
                    }
                    b'}' => {
                        if !try_push_escaped_byte(&mut skeleton, b'}', max_skel_bytes) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        pos += 1;
                        stack.pop();
                    }
                    _ => return JsonScanOutcome::NotJson,
                },
                Frame::Arr {
                    start_byte,
                    saved_skel_len,
                    saved_slots_len,
                    elem_count,
                } => match bytes[pos] {
                    b',' => {
                        if *elem_count >= max_expand_array {
                            // Backtrack this array cleanly and emit `[...]` as one opaque slot!
                            let arr_start = *start_byte;
                            let skel_len = *saved_skel_len;
                            let slots_len = *saved_slots_len;
                            stack.pop();
                            skeleton.truncate(skel_len);
                            slots.truncate(slots_len);
                            pos = arr_start;
                            match scan_opaque_json_value(bytes, &mut pos, stack.len(), max_depth) {
                                Ok(()) => {
                                    if slots.len() >= max_slots
                                        || !try_push_slot_marker(&mut skeleton, max_skel_bytes)
                                    {
                                        return JsonScanOutcome::ExceededCaps;
                                    }
                                    slots.push(&input[arr_start..pos]);
                                    // Stay in value-completed loop for the enclosing container!
                                }
                                Err(true) => return JsonScanOutcome::ExceededCaps,
                                Err(false) => return JsonScanOutcome::NotJson,
                            }
                        } else {
                            *elem_count += 1;
                            if !try_push_escaped_byte(&mut skeleton, b',', max_skel_bytes) {
                                return JsonScanOutcome::ExceededCaps;
                            }
                            pos += 1;
                            continue 'parse_value;
                        }
                    }
                    b']' => {
                        if !try_push_escaped_byte(&mut skeleton, b']', max_skel_bytes) {
                            return JsonScanOutcome::ExceededCaps;
                        }
                        pos += 1;
                        stack.pop();
                    }
                    _ => return JsonScanOutcome::NotJson,
                },
            }
        }
    }
}

// =============================================================================
// Mode B: Clean-Room Non-JSON Template Extractor + Suffix-Clone
// =============================================================================

#[inline]
fn is_mode_b_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b','
            | b';'
            | b'|'
            | b'^'
            | b'['
            | b']'
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'{'
            | b'}'
    )
}

#[inline]
fn is_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

#[inline]
fn is_kv_val_stop(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'|' | b'^' | b',' | b';' | b')' | b']' | b'>' | b'"' | b'\''
    )
}

/// Returns `true` if `tok` looks like a variable token (contains a digit, path/URL separator,
/// `>= 8`-char hex string, or matches a promoted column value for this row).
fn is_variable_token(tok: &str, row_promoted_tokens: &[&str]) -> bool {
    let b = tok.as_bytes();
    if b.is_empty() {
        return false;
    }
    if b.iter().any(|c| c.is_ascii_digit()) {
        return true;
    }
    if b[0] == b'/' || b[0] == b'\\' || tok.contains(":/") || b.contains(&b'\\') {
        return true;
    }
    if b.len() >= 8 && b.iter().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    if b.len() >= 2 && row_promoted_tokens.contains(&tok) {
        return true;
    }
    false
}

/// Quick CSV row detector: `>= 4` commas, no `=` key-value pairs, no XML `<...>` tags, no spaces
/// immediately adjacent to commas (avoids firing on English sentences with commas).
fn looks_like_csv_line(s: &str) -> bool {
    let b = s.as_bytes();
    if b.contains(&b'\n') || b.contains(&b'=') || b.contains(&b'<') {
        return false;
    }
    let mut commas = 0usize;
    for (i, &ch) in b.iter().enumerate() {
        if ch == b',' {
            commas += 1;
            if i + 1 < b.len() && b[i + 1] == b' ' {
                return false;
            }
        }
    }
    commas >= 4
}

/// Check whether `input` matches a promoted column verbatim (full clone) or ends with a promoted
/// column (suffix-clone, prioritizing `message`), preserving any trailing `\n` or `\r\n`.
/// Returns `(prefix_end, suffix_start, suffix_end)` in byte offsets of `input`.
fn find_full_or_suffix_clone<'a, C: ColRefLookup + ?Sized>(
    input: &'a str,
    row_idx: usize,
    col_lookup: &C,
    message_col_idx: Option<usize>,
) -> Option<(&'a str, &'a str, &'a str)> {
    let (core, trailing) = if let Some(stripped) = input.strip_suffix("\r\n") {
        (stripped, "\r\n")
    } else if let Some(stripped) = input.strip_suffix('\n') {
        (stripped, "\n")
    } else {
        (input, "")
    };

    // 1. Check `message` column first (canonical syslog / raw_data suffix).
    if let Some(mcol) = message_col_idx {
        if let Some(msg) = col_lookup.get_col_value(mcol, row_idx) {
            if !msg.is_empty() {
                if input == msg {
                    return Some(("", input, ""));
                }
                if core == msg {
                    return Some(("", core, trailing));
                }
                if msg.len() >= 4 && core.ends_with(msg) {
                    let prefix_end = core.len() - msg.len();
                    return Some((&core[..prefix_end], &core[prefix_end..], trailing));
                }
            }
        }
    }

    // 2. Check any other promoted column for full match or long suffix (>= 16 bytes & >= 25% of line).
    let ncols = col_lookup.column_count();
    for c in 0..ncols {
        if Some(c) == message_col_idx {
            continue;
        }
        let Some(val) = col_lookup.get_col_value(c, row_idx) else {
            continue;
        };
        if val.is_empty() {
            continue;
        }
        if input == val {
            return Some(("", input, ""));
        }
        if core == val {
            return Some(("", core, trailing));
        }
        if val.len() >= 16 && val.len().saturating_mul(4) >= core.len() && core.ends_with(val) {
            let prefix_end = core.len() - val.len();
            return Some((&core[..prefix_end], &core[prefix_end..], trailing));
        }
    }
    None
}

/// Extract a clean-room byte-exact non-JSON template + variable slots from `input`.
/// Returns `None` if the row has 0 extracted slots or exceeds template/slot caps (routing to Mode C).
fn extract_non_json_template<'a, C: ColRefLookup + ?Sized>(
    input: &'a str,
    row_idx: usize,
    col_lookup: &C,
    message_col_idx: Option<usize>,
    row_promoted_tokens: &[&str],
    config: &SkeletonRefConfig,
) -> Option<(Vec<u8>, Vec<&'a str>)> {
    if input.is_empty() {
        return None;
    }
    let max_slots = config.effective_max_slots();
    let max_tpl_bytes = config.effective_max_single_template_bytes();
    if max_slots == 0 || max_tpl_bytes == 0 {
        return None;
    }

    // Check full-value / suffix-clone first (e.g. syslog `<pri>ts host proc: <message>`).
    let (body_to_tokenize, trailing_suffix_slot, trailing_literal) =
        if let Some((prefix, suffix, trailing)) =
            find_full_or_suffix_clone(input, row_idx, col_lookup, message_col_idx)
        {
            if prefix.is_empty() {
                // Full-value clone (with optional trailing newline), enforcing template byte cap.
                let mut tpl = Vec::with_capacity((1 + trailing.len()).min(max_tpl_bytes));
                if !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                    || !try_push_escaped_literal(&mut tpl, trailing.as_bytes(), max_tpl_bytes)
                {
                    return None;
                }
                return Some((tpl, vec![suffix]));
            }
            (prefix, Some(suffix), trailing)
        } else {
            (input, None, "")
        };

    let mut tpl = Vec::with_capacity(body_to_tokenize.len().min(max_tpl_bytes).min(4_096));
    let mut slots: Vec<&'a str> = Vec::with_capacity(24);
    let bytes = body_to_tokenize.as_bytes();

    // Fast path for CSV lines (when no suffix-clone stripped part of it).
    if trailing_suffix_slot.is_none() && looks_like_csv_line(body_to_tokenize) {
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b',' {
                if slots.len() >= max_slots
                    || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                    || !try_push_escaped_byte(&mut tpl, b',', max_tpl_bytes)
                {
                    return None;
                }
                slots.push(&body_to_tokenize[start..i]);
                start = i + 1;
            }
        }
        if slots.len() >= max_slots || !try_push_slot_marker(&mut tpl, max_tpl_bytes) {
            return None;
        }
        slots.push(&body_to_tokenize[start..]);
        return Some((tpl, slots));
    }

    let mut pos = 0usize;
    let mut last_kv_key: &str = "";
    // Strictly O(N) memoization: once a `"` scan reaches EOF without finding an unescaped `"`,
    // no later `"` can close either (backslash parity before any `q > pos` is invariant).
    let mut no_more_unescaped_quotes = false;

    while pos < bytes.len() {
        let b = bytes[pos];

        // 1. XML element leaf text: `>value</` (strictly O(N): stops at `<`, `>`, or `\n` so
        //    lookahead spans between distinct `>` bytes are pairwise disjoint).
        if b == b'>' {
            if !try_push_escaped_byte(&mut tpl, b'>', max_tpl_bytes) {
                return None;
            }
            pos += 1;
            if pos < bytes.len()
                && bytes[pos] != b'<'
                && bytes[pos] != b'>'
                && !bytes[pos].is_ascii_whitespace()
            {
                let mut scan = pos;
                while scan < bytes.len()
                    && bytes[scan] != b'<'
                    && bytes[scan] != b'>'
                    && bytes[scan] != b'\n'
                {
                    scan += 1;
                }
                if scan + 1 < bytes.len() && bytes[scan] == b'<' && bytes[scan + 1] == b'/' {
                    if slots.len() >= max_slots || !try_push_slot_marker(&mut tpl, max_tpl_bytes) {
                        return None;
                    }
                    slots.push(&body_to_tokenize[pos..scan]);
                    pos = scan;
                }
            }
            continue;
        }

        // 2. Double-quoted value `"..."` (strictly O(N) via `no_more_unescaped_quotes`).
        if b == b'"' {
            if no_more_unescaped_quotes {
                if !try_push_escaped_byte(&mut tpl, b'"', max_tpl_bytes) {
                    return None;
                }
                pos += 1;
                continue;
            }
            let mut end = pos + 1;
            let mut closed = false;
            while end < bytes.len() {
                if bytes[end] == b'\\' && end + 1 < bytes.len() && bytes[end + 1].is_ascii() {
                    end += 2;
                    continue;
                }
                if bytes[end] == b'"' {
                    closed = true;
                    break;
                }
                end += 1;
            }
            if closed {
                let inner = &body_to_tokenize[pos + 1..end];
                // Keep static XML schema attribute labels like `Name="TargetUserName"` or
                // `xmlns="..."` inside the template so distinct XML <Data Name="..."> stay aligned!
                let keep_static = (last_kv_key.eq_ignore_ascii_case("name")
                    || last_kv_key.eq_ignore_ascii_case("xmlns"))
                    && !inner.is_empty()
                    && !inner.as_bytes().iter().any(|c| {
                        c.is_ascii_digit()
                            || matches!(c, b' ' | b'\t' | b'\n' | b'\\' | b'.' | b',')
                    });
                if keep_static || (last_kv_key.eq_ignore_ascii_case("xmlns")) {
                    if !try_push_escaped_literal(&mut tpl, &bytes[pos..=end], max_tpl_bytes) {
                        return None;
                    }
                } else {
                    if slots.len() >= max_slots
                        || !try_push_escaped_byte(&mut tpl, b'"', max_tpl_bytes)
                        || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                        || !try_push_escaped_byte(&mut tpl, b'"', max_tpl_bytes)
                    {
                        return None;
                    }
                    slots.push(inner);
                }
                pos = end + 1;
                last_kv_key = "";
                continue;
            } else {
                no_more_unescaped_quotes = true;
                if !try_push_escaped_byte(&mut tpl, b'"', max_tpl_bytes) {
                    return None;
                }
                pos += 1;
                continue;
            }
        }

        // 3. Delimiter bytes preserved verbatim in template.
        if is_mode_b_delim(b) {
            if !try_push_escaped_byte(&mut tpl, b, max_tpl_bytes) {
                return None;
            }
            pos += 1;
            last_kv_key = "";
            continue;
        }

        // 4. Scan token until next delimiter or `=` or `"`.
        let tok_start = pos;
        while pos < bytes.len() && !is_mode_b_delim(bytes[pos]) && bytes[pos] != b'"' {
            if bytes[pos] == b'=' && pos > tok_start {
                break;
            }
            pos += 1;
        }

        // Check for `key=value` pattern!
        if pos < bytes.len()
            && bytes[pos] == b'='
            && bytes[tok_start..pos].iter().all(|&c| is_kv_key_byte(c))
            && bytes[tok_start].is_ascii_alphabetic()
        {
            let key = &body_to_tokenize[tok_start..pos];
            if !try_push_escaped_literal(&mut tpl, &bytes[tok_start..=pos], max_tpl_bytes) {
                return None;
            }
            pos += 1; // consume '='
            last_kv_key = key;

            if pos >= bytes.len() || bytes[pos] == b'"' || is_kv_val_stop(bytes[pos]) {
                // Quoted value (handled in step 2 on next iteration) or empty value.
                continue;
            }

            // Special case for auditd `msg=audit(1746102896.123:48291):`:
            // if the value starts with `ident(`, emit `ident(` statically and tokenize inside!
            let val_start = pos;
            let mut paren_prefix_end = None;
            {
                let mut scan = pos;
                while scan < bytes.len() && bytes[scan].is_ascii_alphabetic() {
                    scan += 1;
                }
                if scan > pos && scan < bytes.len() && bytes[scan] == b'(' {
                    paren_prefix_end = Some(scan + 1);
                }
            }
            if let Some(pe) = paren_prefix_end {
                if !try_push_escaped_literal(&mut tpl, &bytes[val_start..pe], max_tpl_bytes) {
                    return None;
                }
                pos = pe;
                last_kv_key = "";
                continue;
            }

            while pos < bytes.len() && !is_kv_val_stop(bytes[pos]) {
                pos += 1;
            }
            let val = &body_to_tokenize[val_start..pos];

            // Keep static discriminator keys (`type=SYSCALL`, `cs1Label=Rule`) in template.
            let is_static_disc = (key == "type" || key.ends_with("Label"))
                && !val.is_empty()
                && val
                    .as_bytes()
                    .iter()
                    .all(|c| c.is_ascii_alphabetic() || *c == b'_');
            if is_static_disc {
                if !try_push_escaped_literal(&mut tpl, val.as_bytes(), max_tpl_bytes) {
                    return None;
                }
            } else {
                if slots.len() >= max_slots || !try_push_slot_marker(&mut tpl, max_tpl_bytes) {
                    return None;
                }
                slots.push(val);
            }
            last_kv_key = "";
            continue;
        }

        // 5. Standalone token (handle trailing `:` like `sshd[4821]:` or prefix `CEF:0`!).
        let tok_end = pos;
        let full_tok = &body_to_tokenize[tok_start..tok_end];
        if let Some(colon_idx) = full_tok.find(':') {
            // Check for `PREFIX:VALUE` where prefix is pure alpha (e.g. `CEF:0`, `LEEF:2.0`).
            let pfx = &full_tok[..colon_idx];
            let rest = &full_tok[colon_idx + 1..];
            if !pfx.is_empty()
                && pfx.as_bytes().iter().all(|c| c.is_ascii_alphabetic())
                && !rest.is_empty()
                && is_variable_token(rest, row_promoted_tokens)
            {
                if slots.len() >= max_slots
                    || !try_push_escaped_literal(&mut tpl, pfx.as_bytes(), max_tpl_bytes)
                    || !try_push_escaped_byte(&mut tpl, b':', max_tpl_bytes)
                    || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                {
                    return None;
                }
                slots.push(rest);
                continue;
            }
        }

        // Strip trailing `:` so `host:` keeps `:` in template while `12:34:56` stays intact.
        let (core_tok, trail_colon) = if let Some(s) = full_tok.strip_suffix(':') {
            if !s.is_empty() && !s.ends_with(':') {
                (s, true)
            } else {
                (full_tok, false)
            }
        } else {
            (full_tok, false)
        };

        // Special case for auditd `1746102896.123:48291` inside `audit(...)`:
        // Split `digits.digits:digits` into 3 integer slots so epoch & serial delta-encode!
        if let Some((a, b_part, c_part)) = split_audit_ts_serial(core_tok) {
            if slots.len() + 3 > max_slots
                || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                || !try_push_escaped_byte(&mut tpl, b'.', max_tpl_bytes)
                || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
                || !try_push_escaped_byte(&mut tpl, b':', max_tpl_bytes)
                || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
            {
                return None;
            }
            slots.push(a);
            slots.push(b_part);
            slots.push(c_part);
            if trail_colon && !try_push_escaped_byte(&mut tpl, b':', max_tpl_bytes) {
                return None;
            }
            continue;
        }

        if is_variable_token(core_tok, row_promoted_tokens) {
            if slots.len() >= max_slots || !try_push_slot_marker(&mut tpl, max_tpl_bytes) {
                return None;
            }
            slots.push(core_tok);
        } else if !try_push_escaped_literal(&mut tpl, core_tok.as_bytes(), max_tpl_bytes) {
            return None;
        }
        if trail_colon && !try_push_escaped_byte(&mut tpl, b':', max_tpl_bytes) {
            return None;
        }
    }

    if let Some(suffix) = trailing_suffix_slot {
        if slots.len() >= max_slots
            || !try_push_slot_marker(&mut tpl, max_tpl_bytes)
            || !try_push_escaped_literal(&mut tpl, trailing_literal.as_bytes(), max_tpl_bytes)
        {
            return None;
        }
        slots.push(suffix);
    }

    if slots.is_empty() {
        return None;
    }
    Some((tpl, slots))
}

/// Detect Linux `auditd` `epoch.millis:serial` pattern (e.g. `1746102896.123:48291`).
fn split_audit_ts_serial(tok: &str) -> Option<(&str, &str, &str)> {
    let dot = tok.find('.')?;
    let colon = tok[dot + 1..].find(':')? + dot + 1;
    let a = &tok[..dot];
    let b = &tok[dot + 1..colon];
    let c = &tok[colon + 1..];
    if a.len() >= 9
        && !b.is_empty()
        && !c.is_empty()
        && a.as_bytes().iter().all(|x| x.is_ascii_digit())
        && b.as_bytes().iter().all(|x| x.is_ascii_digit())
        && c.as_bytes().iter().all(|x| x.is_ascii_digit())
    {
        Some((a, b, c))
    } else {
        None
    }
}

// =============================================================================
// Leaf-Stream Encoder
// =============================================================================

/// Compute longest valid-UTF-8 common prefix and suffix lengths across `vals`.
fn common_prefix_suffix(vals: &[&str]) -> (usize, usize) {
    if vals.len() < 2 {
        return (0, 0);
    }
    let first = vals[0].as_bytes();
    let mut pfx = first.len();
    for s in &vals[1..] {
        let b = s.as_bytes();
        let limit = pfx.min(b.len());
        let mut k = 0;
        while k < limit && first[k] == b[k] {
            k += 1;
        }
        pfx = k;
        if pfx == 0 {
            break;
        }
    }
    // Snap common prefix to a valid UTF-8 char boundary.
    while pfx > 0 && !vals[0].is_char_boundary(pfx) {
        pfx -= 1;
    }

    let mut sfx = first.len() - pfx;
    for s in &vals[1..] {
        let b = s.as_bytes();
        let avail = b.len() - pfx;
        let limit = sfx.min(avail);
        let mut k = 0;
        while k < limit && first[first.len() - 1 - k] == b[b.len() - 1 - k] {
            k += 1;
        }
        sfx = k;
        if sfx == 0 {
            break;
        }
    }
    // Snap common suffix to a valid UTF-8 char boundary.
    while sfx > 0 && !vals[0].is_char_boundary(first.len() - sfx) {
        sfx -= 1;
    }
    (pfx, sfx)
}

/// Encode a non-reference value stream (Constant / DeltaI64 / Ipv4 / HexPacked / Dict /
/// FixedWidthStripped / PlainStrings) into `out`.
fn encode_value_leaf(vals: &[&str], out: &mut Vec<u8>) {
    let n = vals.len();
    debug_assert!(n > 0);

    // 1. Constant (all identical).
    let first = vals[0];
    if vals[1..].iter().all(|&v| v == first) {
        out.push(LEAF_CONSTANT);
        write_varint_u32(first.len() as u32, out);
        out.extend_from_slice(first.as_bytes());
        return;
    }

    // 2. Canonical i64 (raw or `"..."` quoted) -> DeltaI64.
    if let Some((quoted, ints)) = try_parse_all_i64(vals) {
        out.push(LEAF_DELTA_I64);
        out.push(u8::from(quoted));
        // Auto-select raw vs delta by comparing zigzag varint encoded byte lengths.
        let mut raw_buf = Vec::with_capacity(n * 2);
        let mut delta_buf = Vec::with_capacity(n * 2);
        let mut prev = 0i64;
        for (i, &v) in ints.iter().enumerate() {
            write_varint_u64(zigzag_encode(v), &mut raw_buf);
            let d = if i == 0 { v } else { v.wrapping_sub(prev) };
            write_varint_u64(zigzag_encode(d), &mut delta_buf);
            prev = v;
        }
        if delta_buf.len() < raw_buf.len() {
            out.push(1); // delta mode
            out.extend_from_slice(&delta_buf);
        } else {
            out.push(0); // raw zigzag mode
            out.extend_from_slice(&raw_buf);
        }
        return;
    }

    // 3. Canonical IPv4 (raw or `"..."` quoted) -> 4-lane byte-transposed Ipv4.
    if let Some((quoted, ips)) = try_parse_all_ipv4(vals) {
        out.push(LEAF_IPV4);
        out.push(u8::from(quoted));
        out.reserve(n * 4);
        for lane in 0..4 {
            for ip in &ips {
                out.push(ip[lane]);
            }
        }
        return;
    }

    // 4. Uniform-case even-length Hex (optional `0x`/`0X`, optional `"..."`) -> 2x packed binary.
    if let Some((flags, fixed_len, lens, packed)) = try_parse_all_hex(vals) {
        out.push(LEAF_HEX_PACKED);
        out.push(flags);
        if let Some(fl) = fixed_len {
            out.push(fl);
        } else {
            out.extend_from_slice(&lens);
        }
        out.extend_from_slice(&packed);
        return;
    }

    // 5. Low/medium-NDV Dictionary (`<= 4,096` distinct, `>= 2x` reuse, `n >= 4`).
    if n >= 4 {
        if let Some((dict, codes)) = try_build_dict(vals) {
            out.push(LEAF_DICT);
            let width: u8 = if dict.len() <= 256 { 1 } else { 2 };
            out.push(width);
            write_varint_u32(dict.len() as u32, out);
            for entry in &dict {
                write_varint_u32(entry.len() as u32, out);
                out.extend_from_slice(entry.as_bytes());
            }
            if width == 1 {
                out.reserve(n);
                for code in codes {
                    out.push(code as u8);
                }
            } else {
                // Byte-transposed u16 lanes (lo lane then hi lane) for tighter Zstd compression.
                out.reserve(n * 2);
                for &code in &codes {
                    out.push((code & 0xFF) as u8);
                }
                for &code in &codes {
                    out.push((code >> 8) as u8);
                }
            }
            return;
        }
    }

    // 6. Common prefix/suffix stripped FixedWidth (with byte-transposition for timestamps/IDs!)
    //    or PlainStrings.
    let (pfx_len, sfx_len) = common_prefix_suffix(vals);
    let first_mid_len = vals[0].len() - pfx_len - sfx_len;
    let all_same_len = vals[1..]
        .iter()
        .all(|v| v.len() - pfx_len - sfx_len == first_mid_len);

    if all_same_len && first_mid_len > 0 {
        let transpose = first_mid_len <= MAX_TRANSPOSE_WIDTH && n >= 16;
        out.push(LEAF_FIXED_WIDTH);
        out.push(u8::from(transpose));
        write_varint_u32(pfx_len as u32, out);
        out.extend_from_slice(&vals[0].as_bytes()[..pfx_len]);
        write_varint_u32(sfx_len as u32, out);
        out.extend_from_slice(&vals[0].as_bytes()[vals[0].len() - sfx_len..]);
        write_varint_u32(first_mid_len as u32, out);
        out.reserve(n * first_mid_len);
        if transpose {
            for col in 0..first_mid_len {
                for v in vals {
                    out.push(v.as_bytes()[pfx_len + col]);
                }
            }
        } else {
            for v in vals {
                let b = v.as_bytes();
                out.extend_from_slice(&b[pfx_len..b.len() - sfx_len]);
            }
        }
        return;
    }

    // 7. PlainStrings with optional common prefix/suffix stripping.
    out.push(LEAF_PLAIN_STRINGS);
    write_varint_u32(pfx_len as u32, out);
    out.extend_from_slice(&vals[0].as_bytes()[..pfx_len]);
    write_varint_u32(sfx_len as u32, out);
    out.extend_from_slice(&vals[0].as_bytes()[vals[0].len() - sfx_len..]);
    for v in vals {
        let mid_len = v.len() - pfx_len - sfx_len;
        write_varint_u32(mid_len as u32, out);
    }
    for v in vals {
        let b = v.as_bytes();
        out.extend_from_slice(&b[pfx_len..b.len() - sfx_len]);
    }
}

fn try_parse_all_i64(vals: &[&str]) -> Option<(bool, Vec<i64>)> {
    let first = vals[0];
    let quoted = first.len() >= 2 && first.starts_with('"') && first.ends_with('"');
    let mut out = Vec::with_capacity(vals.len());
    for &v in vals {
        let core = if quoted {
            v.strip_prefix('"')?.strip_suffix('"')?
        } else {
            v
        };
        out.push(parse_canonical_i64(core)?);
    }
    Some((quoted, out))
}

fn try_parse_all_ipv4(vals: &[&str]) -> Option<(bool, Vec<[u8; 4]>)> {
    let first = vals[0];
    let quoted = first.len() >= 2 && first.starts_with('"') && first.ends_with('"');
    let mut out = Vec::with_capacity(vals.len());
    for &v in vals {
        let core = if quoted {
            v.strip_prefix('"')?.strip_suffix('"')?
        } else {
            v
        };
        out.push(parse_canonical_ipv4(core)?);
    }
    Some((quoted, out))
}

fn try_parse_all_hex(vals: &[&str]) -> Option<(u8, Option<u8>, Vec<u8>, Vec<u8>)> {
    let first = vals[0];
    let quoted = first.len() >= 2 && first.starts_with('"') && first.ends_with('"');
    let first_unq = if quoted {
        first.strip_prefix('"')?.strip_suffix('"')?
    } else {
        first
    };
    let (prefix_flag, first_hex) = if let Some(rest) = first_unq.strip_prefix("0x") {
        (HEX_FLAG_PREFIX_0X_LOWER, rest)
    } else if let Some(rest) = first_unq.strip_prefix("0X") {
        (HEX_FLAG_PREFIX_0X_UPPER, rest)
    } else {
        (0u8, first_unq)
    };
    if first_hex.len() < 8 || first_hex.len() > MAX_HEX_BINARY_LEN * 2 || first_hex.len() % 2 != 0 {
        return None;
    }
    // Determine uniform case (default lowercase if first value is all digits).
    let mut detected_upper: Option<bool> = None;
    for &b in first_hex.as_bytes() {
        if (b'a'..=b'f').contains(&b) {
            if detected_upper == Some(true) {
                return None;
            }
            detected_upper = Some(false);
        } else if (b'A'..=b'F').contains(&b) {
            if detected_upper == Some(false) {
                return None;
            }
            detected_upper = Some(true);
        } else if !b.is_ascii_digit() {
            return None;
        }
    }
    // If first value was digits-only, scan for the first alpha hex char to lock case.
    if detected_upper.is_none() {
        'find_case: for &v in &vals[1..] {
            let unq = if quoted {
                v.strip_prefix('"')?.strip_suffix('"')?
            } else {
                v
            };
            let h = match prefix_flag {
                HEX_FLAG_PREFIX_0X_LOWER => unq.strip_prefix("0x")?,
                HEX_FLAG_PREFIX_0X_UPPER => unq.strip_prefix("0X")?,
                _ => unq,
            };
            for &b in h.as_bytes() {
                if (b'a'..=b'f').contains(&b) {
                    detected_upper = Some(false);
                    break 'find_case;
                } else if (b'A'..=b'F').contains(&b) {
                    detected_upper = Some(true);
                    break 'find_case;
                }
            }
        }
    }
    let upper = detected_upper.unwrap_or(false);

    let mut lens = Vec::with_capacity(vals.len());
    let mut packed = Vec::with_capacity(vals.len() * (first_hex.len() / 2));
    let mut uniform_len = Some((first_hex.len() / 2) as u8);

    for &v in vals {
        let unq = if quoted {
            v.strip_prefix('"')?.strip_suffix('"')?
        } else {
            v
        };
        let h = match prefix_flag {
            HEX_FLAG_PREFIX_0X_LOWER => unq.strip_prefix("0x")?,
            HEX_FLAG_PREFIX_0X_UPPER => unq.strip_prefix("0X")?,
            _ => unq,
        };
        if h.len() < 8 || h.len() > MAX_HEX_BINARY_LEN * 2 || h.len() % 2 != 0 {
            return None;
        }
        let bin_len = (h.len() / 2) as u8;
        if uniform_len != Some(bin_len) {
            uniform_len = None;
        }
        lens.push(bin_len);
        let hb = h.as_bytes();
        for pair in hb.chunks_exact(2) {
            let hi = hex_nibble_strict(pair[0], upper)?;
            let lo = hex_nibble_strict(pair[1], upper)?;
            packed.push((hi << 4) | lo);
        }
    }

    let mut flags = prefix_flag;
    if quoted {
        flags |= HEX_FLAG_QUOTED;
    }
    if upper {
        flags |= HEX_FLAG_UPPER;
    }
    if uniform_len.is_some() {
        flags |= HEX_FLAG_FIXED_LEN;
    }
    Some((flags, uniform_len, lens, packed))
}

fn try_build_dict<'a>(vals: &[&'a str]) -> Option<(Vec<&'a str>, Vec<u16>)> {
    let n = vals.len();
    let max_distinct = MAX_LEAF_DICT_ENTRIES.min(n / 2);
    if max_distinct == 0 {
        return None;
    }
    let mut map: HashMap<&'a str, u16, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(max_distinct.min(256), Xxh3BuildHasher::new());
    let mut dict = Vec::with_capacity(max_distinct.min(256));
    let mut codes = Vec::with_capacity(n);
    for &v in vals {
        if let Some(&code) = map.get(v) {
            codes.push(code);
        } else {
            if dict.len() >= max_distinct {
                return None;
            }
            let code = dict.len() as u16;
            dict.push(v);
            map.insert(v, code);
            codes.push(code);
        }
    }
    Some((dict, codes))
}

// =============================================================================
// Plain ZstdStrings Baseline (Apples-to-Apples Race & Benchmark)
// =============================================================================

/// Encode `rows` in the exact wire format of `writer.rs::ZstdStrings` (`write_presence` +
/// `has_dedup = 0` + varint lengths + UTF-8 payload, compressed at `zstd_level`).
///
/// Validates `rows.len() <= MAX_SKELETON_REF_ROWS` and exact uncompressed size
/// `<= MAX_DECOMPRESSED_CHUNK_BYTES` BEFORE allocating the staging buffer.
pub fn encode_plain_zstd_strings(rows: &[Option<&str>], zstd_level: i32) -> Result<(Vec<u8>, u32)> {
    let n = rows.len();
    if n > MAX_SKELETON_REF_ROWS {
        return Err(corrupt(
            "ZstdStrings",
            format!("row_count {n} exceeds maximum {MAX_SKELETON_REF_ROWS}"),
        ));
    }
    let mut present_count = 0usize;
    let mut payload_and_lens = 0usize;
    for r in rows {
        let len = match r {
            Some(s) => {
                present_count += 1;
                s.len()
            }
            None => 0,
        };
        let len_u32 = u32::try_from(len)
            .map_err(|_| corrupt("ZstdStrings", "string length overflows u32"))?;
        payload_and_lens = payload_and_lens
            .checked_add(varint_u32_len(len_u32))
            .and_then(|acc| acc.checked_add(len))
            .ok_or_else(|| corrupt("ZstdStrings", "plain string payload size overflow"))?;
    }

    // Matches `writer.rs::write_presence`: `[len: u32 LE][mode: u8]` + optional bitmap when mixed.
    let presence_bitmap_bytes = if present_count == n || present_count == 0 {
        0usize
    } else {
        n.div_ceil(8)
    };
    let exact_total = 5usize
        .checked_add(presence_bitmap_bytes)
        .and_then(|acc| acc.checked_add(1)) // has_dedup = 0
        .and_then(|acc| acc.checked_add(payload_and_lens))
        .ok_or_else(|| corrupt("ZstdStrings", "plain string header size overflow"))?;

    if exact_total > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(corrupt(
            "ZstdStrings",
            format!(
                "plain string payload {exact_total} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            ),
        ));
    }
    let uncomp_len = u32::try_from(exact_total)
        .map_err(|_| corrupt("ZstdStrings", "plain payload overflows u32"))?;

    let mut raw = Vec::with_capacity(exact_total);
    raw.extend_from_slice(&(n as u32).to_le_bytes());
    if present_count == n {
        raw.push(1u8); // all true (matches PresenceBitmap::all_true() including n == 0)
    } else if present_count == 0 {
        raw.push(2u8); // all false
    } else {
        raw.push(0u8); // explicit bitmap
        let bm_start = raw.len();
        raw.resize(bm_start + presence_bitmap_bytes, 0u8);
        let bm = &mut raw[bm_start..];
        for (i, r) in rows.iter().enumerate() {
            if r.is_some() {
                bm[i >> 3] |= 1u8 << (i & 7);
            }
        }
    }
    raw.push(0u8); // has_dedup = false
    for r in rows {
        let len = r.map_or(0u32, |s| s.len() as u32);
        write_varint_u32(len, &mut raw);
    }
    for r in rows {
        if let Some(s) = r {
            raw.extend_from_slice(s.as_bytes());
        }
    }
    debug_assert_eq!(raw.len(), exact_total);

    let compressed = zstd_pool::compress(&raw, zstd_level)?;
    Ok((compressed, uncomp_len))
}

// =============================================================================
// Stripe Encoder
// =============================================================================

struct CandidateTemplate {
    kind: TemplateKind,
    encoded: Vec<u8>,
    slot_count: usize,
    row_count: usize,
}

#[derive(Debug, Clone, Copy)]
struct ColRefCandidate {
    orig_col_idx: usize,
    transform: ColRefTransform,
    hit_count: usize,
    bytes_saved: usize,
}

#[derive(Debug, Clone, Copy)]
struct IntraRefCandidate {
    prev_slot: usize,
    transform: IntraTransform,
    hit_count: usize,
    bytes_saved: usize,
}

/// Find the best promoted column reference `(orig_col_idx, transform)` for one `(template, slot)`
/// stream, using fast 24-row sampling + full verification.
fn find_best_col_ref<C: ColRefLookup + ?Sized>(
    vals: &[&str],
    row_indices: &[usize],
    col_lookup: &C,
    min_match_pct: usize,
    scratch: &mut Vec<u8>,
) -> Option<ColRefCandidate> {
    let m = vals.len();
    let ncols = col_lookup.column_count();
    if m == 0 || ncols == 0 {
        return None;
    }
    // Skip constant slots so they don't consume ColRefTable slots!
    let first = vals[0];
    if vals[1..].iter().all(|&v| v == first) {
        return None;
    }

    let sample_n = m.min(REF_PROBE_SAMPLES);
    let step = (m / sample_n).max(1);

    // Phase 1: sample probe to shortlist candidate (col_idx, transform) pairs.
    let mut hits_by_pair: HashMap<(usize, ColRefTransform), usize, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(8, Xxh3BuildHasher::new());

    for s in 0..sample_n {
        let local_i = (s * step).min(m - 1);
        let global_r = row_indices[local_i];
        let target = vals[local_i];
        if target.is_empty() {
            continue;
        }
        for c in 0..ncols {
            let Some(cv) = col_lookup.get_col_value(c, global_r) else {
                continue;
            };
            if let Some(t) = detect_col_ref_transform(cv, target, scratch) {
                *hits_by_pair.entry((c, t)).or_insert(0) += 1;
            }
        }
    }

    if hits_by_pair.is_empty() {
        return None;
    }

    // Keep top 3 candidates with >= ~35% sample hits (gives headroom for sampling variance).
    let sample_floor = ((sample_n * min_match_pct.saturating_sub(15)) / 100).max(1);
    let mut shortlist: Vec<((usize, ColRefTransform), usize)> = hits_by_pair
        .into_iter()
        .filter(|&(_, cnt)| cnt >= sample_floor)
        .collect();
    if shortlist.is_empty() {
        return None;
    }
    shortlist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    shortlist.truncate(3);

    // Phase 2: full exact verification over all `m` rows.
    let mut best: Option<ColRefCandidate> = None;
    for ((col_idx, transform), _) in shortlist {
        let mut hit_count = 0usize;
        let mut bytes_saved = 0usize;
        for (local_i, &target) in vals.iter().enumerate() {
            let global_r = row_indices[local_i];
            if let Some(cv) = col_lookup.get_col_value(col_idx, global_r) {
                if col_ref_matches(transform, cv, target, scratch) {
                    hit_count += 1;
                    bytes_saved = bytes_saved.saturating_add(target.len());
                }
            }
        }
        if hit_count == 0 || hit_count * 100 < m * min_match_pct {
            continue;
        }
        // For partial hits, ensure saved bytes actually beat bitmap overhead.
        if hit_count < m && bytes_saved <= m.div_ceil(8).saturating_add(8) {
            continue;
        }
        let cand = ColRefCandidate {
            orig_col_idx: col_idx,
            transform,
            hit_count,
            bytes_saved,
        };
        if best.is_none_or(|b| {
            (cand.bytes_saved, cand.hit_count) > (b.bytes_saved, b.hit_count)
        }) {
            best = Some(cand);
        }
    }
    best
}

/// Find the best earlier-slot intra-row reference `prev_slot < slot_idx` for a leaf stream,
/// respecting `MAX_INTRA_TRANSFORM_CHAIN_DEPTH` so emitted blobs never trigger chain-depth rejection.
fn find_best_intra_ref(
    slot_idx: usize,
    all_slots: &[Vec<&str>],
    slot_intra_depth: &[u8],
    min_match_pct: usize,
    scratch1: &mut Vec<u8>,
    scratch2: &mut Vec<u8>,
) -> Option<IntraRefCandidate> {
    if slot_idx == 0 {
        return None;
    }
    let vals = &all_slots[slot_idx];
    let m = vals.len();
    if m == 0 {
        return None;
    }
    let first = vals[0];
    if vals[1..].iter().all(|&v| v == first) {
        return None;
    }

    let sample_n = m.min(REF_PROBE_SAMPLES);
    let step = (m / sample_n).max(1);
    let mut hits_by_pair: HashMap<(usize, IntraTransform), usize, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(4, Xxh3BuildHasher::new());

    for s in 0..sample_n {
        let i = (s * step).min(m - 1);
        let target = vals[i];
        if target.is_empty() {
            continue;
        }
        for prev in 0..slot_idx {
            if slot_intra_depth[prev] >= MAX_INTRA_TRANSFORM_CHAIN_DEPTH {
                continue;
            }
            if let Some(t) = detect_intra_transform(all_slots[prev][i], target, scratch1, scratch2)
            {
                *hits_by_pair.entry((prev, t)).or_insert(0) += 1;
            }
        }
    }

    if hits_by_pair.is_empty() {
        return None;
    }
    let sample_floor = ((sample_n * min_match_pct.saturating_sub(15)) / 100).max(1);
    let mut shortlist: Vec<((usize, IntraTransform), usize)> = hits_by_pair
        .into_iter()
        .filter(|&(_, cnt)| cnt >= sample_floor)
        .collect();
    if shortlist.is_empty() {
        return None;
    }
    shortlist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    shortlist.truncate(2);

    let mut best: Option<IntraRefCandidate> = None;
    for ((prev_slot, transform), _) in shortlist {
        let prev_vals = &all_slots[prev_slot];
        let mut hit_count = 0usize;
        let mut bytes_saved = 0usize;
        for i in 0..m {
            if intra_matches(transform, prev_vals[i], vals[i], scratch1, scratch2) {
                hit_count += 1;
                bytes_saved = bytes_saved.saturating_add(vals[i].len());
            }
        }
        if hit_count == 0 || hit_count * 100 < m * min_match_pct {
            continue;
        }
        if hit_count < m && bytes_saved <= m.div_ceil(8).saturating_add(8) {
            continue;
        }
        let cand = IntraRefCandidate {
            prev_slot,
            transform,
            hit_count,
            bytes_saved,
        };
        if best.is_none_or(|b| {
            (cand.bytes_saved, cand.hit_count) > (b.bytes_saved, b.hit_count)
        }) {
            best = Some(cand);
        }
    }
    best
}

/// Encode `rows` using `SkeletonRefZstd` and race against plain length-prefixed `ZstdStrings`
/// when `config.race_against_plain` is enabled (default `true`).
///
/// Handles asymmetric `MAX_DECOMPRESSED_CHUNK_BYTES` (64 MiB) outcomes cleanly: if one codec fits
/// inside 64 MiB while the other exceeds it, selects the codec that fits instead of failing.
pub fn encode_stripe<C: ColRefLookup + ?Sized>(
    rows: &[Option<&str>],
    col_lookup: &C,
    config: &SkeletonRefConfig,
) -> Result<EncodeOutcome> {
    let skel_res = encode_stripe_forced(rows, col_lookup, config);
    if !config.race_against_plain {
        return Ok(EncodeOutcome::SkeletonRef(skel_res?));
    }
    let plain_res = encode_plain_zstd_strings(rows, config.zstd_level);
    match (skel_res, plain_res) {
        (Ok(mut encoded), Ok((plain_bytes, plain_uncomp_len))) => {
            encoded.stats.plain_zstd_bytes = Some(plain_bytes.len());
            if encoded.bytes.len() < plain_bytes.len() {
                Ok(EncodeOutcome::SkeletonRef(encoded))
            } else {
                Ok(EncodeOutcome::FallbackPlain {
                    plain_zstd_bytes: plain_bytes,
                    plain_uncompressed_len: plain_uncomp_len,
                    skeleton_ref_bytes_len: encoded.bytes.len(),
                    stats: encoded.stats,
                })
            }
        }
        (Ok(encoded), Err(_)) => Ok(EncodeOutcome::SkeletonRef(encoded)),
        (Err(_), Ok((plain_bytes, plain_uncomp_len))) => {
            let stats = SkeletonRefEncodeStats {
                row_count: rows.len(),
                present_rows: rows.iter().filter(|r| r.is_some()).count(),
                raw_input_bytes: rows
                    .iter()
                    .filter_map(|r| r.as_ref())
                    .map(|s| s.len())
                    .sum(),
                plain_zstd_bytes: Some(plain_bytes.len()),
                ..Default::default()
            };
            Ok(EncodeOutcome::FallbackPlain {
                plain_zstd_bytes: plain_bytes,
                plain_uncompressed_len: plain_uncomp_len,
                skeleton_ref_bytes_len: usize::MAX,
                stats,
            })
        }
        (Err(e), Err(_)) => Err(e),
    }
}

/// Encode `rows` unconditionally as a `SkeletonRefZstd` (`SKR1`) blob without plain-Zstd fallback.
pub fn encode_stripe_forced<C: ColRefLookup + ?Sized>(
    rows: &[Option<&str>],
    col_lookup: &C,
    config: &SkeletonRefConfig,
) -> Result<EncodedSkeletonRef> {
    let row_count = rows.len();
    if row_count > MAX_SKELETON_REF_ROWS {
        return Err(corrupt(
            "SkeletonRefZstd",
            format!("row_count {row_count} exceeds maximum {MAX_SKELETON_REF_ROWS}"),
        ));
    }

    let mut stats = SkeletonRefEncodeStats {
        row_count,
        ..Default::default()
    };

    let present_rows: usize = rows.iter().filter(|r| r.is_some()).count();
    stats.present_rows = present_rows;
    stats.raw_input_bytes = rows
        .iter()
        .filter_map(|r| r.as_ref())
        .map(|s| s.len())
        .sum();

    // Fast path: 0 rows or all None.
    if present_rows == 0 {
        let mut body = Vec::with_capacity(16);
        write_varint_u32(row_count as u32, &mut body);
        body.push(PRESENCE_ALL_ABSENT);
        write_varint_u32(0, &mut body); // 0 col_refs
        write_varint_u32(0, &mut body); // 0 templates
        return finalize_envelope(body, ColRefTable::default(), stats, config.zstd_level);
    }

    // Locate `message` column if present in `col_lookup` for Mode B suffix-clone prioritization.
    let message_col_idx = (0..col_lookup.column_count())
        .find(|&c| col_lookup.column_path(c) == Some("message"));

    let max_json_skels = config.max_json_skeletons.min(MAX_TEMPLATES_HARD_CAP);
    let max_non_json_tpls = config.max_non_json_templates.min(MAX_TEMPLATES_HARD_CAP);
    let max_tpl_table_bytes = config.effective_max_template_table_bytes();

    // Candidate template collection caps (bounded RAM on adversarial high-churn stripes).
    let max_cand_json = max_json_skels.saturating_mul(4).max(16);
    let max_cand_non_json = max_non_json_tpls.saturating_mul(4).max(16);
    let max_cand_bytes = max_tpl_table_bytes.saturating_mul(2).max(4_096);

    // Hash-indexed candidate buckets avoid cloning template byte vectors inside `cand_map`.
    let mut cand_buckets: HashMap<u64, Vec<usize>, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(64, Xxh3BuildHasher::new());
    let mut candidates: Vec<CandidateTemplate> = Vec::new();
    let mut cand_json_count = 0usize;
    let mut cand_non_json_count = 0usize;
    let mut cand_total_bytes = 0usize;

    // Per-present-row extraction record: `Some((cand_idx, slots))` or `None` (Mode C verbatim).
    let mut row_extractions: Vec<(usize, Option<(usize, Vec<&str>)>)> =
        Vec::with_capacity(present_rows);
    let mut row_promoted_tokens: Vec<&str> = Vec::with_capacity(32);

    // Pass 1: Extract candidate skeletons / templates per present row.
    for (row_idx, opt_row) in rows.iter().enumerate() {
        let Some(raw) = *opt_row else {
            continue;
        };

        let extracted = match scan_json_skeleton(raw, config) {
            JsonScanOutcome::Extracted { skeleton, slots } => {
                Some((TemplateKind::JsonSkeleton, skeleton, slots))
            }
            JsonScanOutcome::ExceededCaps => None, // Pathological/deep JSON -> Mode C directly!
            JsonScanOutcome::NotJson => {
                // Collect short non-delimiter promoted column values for this row so Mode B
                // recognizes letter-only hostnames/usernames/actions as variable slots.
                row_promoted_tokens.clear();
                let ncols = col_lookup.column_count();
                for c in 0..ncols {
                    if Some(c) == message_col_idx {
                        continue;
                    }
                    if let Some(v) = col_lookup.get_col_value(c, row_idx) {
                        if v.len() >= 2
                            && v.len() <= 128
                            && !v.as_bytes().iter().any(|&b| is_mode_b_delim(b) || b == b'"')
                        {
                            row_promoted_tokens.push(v);
                        }
                    }
                }
                extract_non_json_template(
                    raw,
                    row_idx,
                    col_lookup,
                    message_col_idx,
                    &row_promoted_tokens,
                    config,
                )
                .map(|(tpl, slots)| (TemplateKind::NonJsonTemplate, tpl, slots))
            }
        };

        let assigned = if let Some((kind, encoded, slots)) = extracted {
            let hash = xxh3_64_with_seed(&encoded, u64::from(kind as u8) ^ SKR1_BODY_SEED);
            let existing = cand_buckets.get(&hash).and_then(|bucket| {
                bucket
                    .iter()
                    .copied()
                    .find(|&cid| candidates[cid].kind == kind && candidates[cid].encoded == encoded)
            });
            if let Some(cid) = existing {
                candidates[cid].row_count += 1;
                Some((cid, slots))
            } else {
                let under_kind_cap = match kind {
                    TemplateKind::JsonSkeleton => cand_json_count < max_cand_json,
                    TemplateKind::NonJsonTemplate => cand_non_json_count < max_cand_non_json,
                };
                if under_kind_cap
                    && cand_total_bytes.saturating_add(encoded.len()) <= max_cand_bytes
                {
                    let cid = candidates.len();
                    cand_total_bytes += encoded.len();
                    match kind {
                        TemplateKind::JsonSkeleton => cand_json_count += 1,
                        TemplateKind::NonJsonTemplate => cand_non_json_count += 1,
                    }
                    candidates.push(CandidateTemplate {
                        kind,
                        encoded,
                        slot_count: slots.len(),
                        row_count: 1,
                    });
                    cand_buckets.entry(hash).or_default().push(cid);
                    Some((cid, slots))
                } else {
                    None
                }
            }
        } else {
            None
        };

        row_extractions.push((row_idx, assigned));
    }

    // Release Pass 1 hash table & scratch immediately to reduce peak encoder RSS.
    drop(cand_buckets);
    drop(row_promoted_tokens);

    // Pass 2: Select top-K templates within strict caps (max_json_skeletons, max_non_json_templates,
    // max_template_table_bytes). Suppress singletons on large high-churn stripes so one-off shapes
    // route cleanly to Mode C instead of bloating the template table.
    let allow_singletons = present_rows <= 16 || candidates.len() <= 64;
    let mut ranked_ids: Vec<usize> = (0..candidates.len())
        .filter(|&cid| allow_singletons || candidates[cid].row_count >= 2)
        .collect();
    ranked_ids.sort_by(|&a, &b| {
        let score_a = candidates[a]
            .row_count
            .saturating_mul(candidates[a].encoded.len().max(16));
        let score_b = candidates[b]
            .row_count
            .saturating_mul(candidates[b].encoded.len().max(16));
        score_b.cmp(&score_a).then_with(|| a.cmp(&b))
    });

    let mut cand_to_final: Vec<Option<usize>> = vec![None; candidates.len()];
    let mut kept_templates: Vec<usize> = Vec::new();
    let mut kept_json = 0usize;
    let mut kept_non_json = 0usize;
    let mut kept_bytes = 0usize;

    for cid in ranked_ids {
        if kept_templates.len() >= MAX_TEMPLATES_HARD_CAP {
            break;
        }
        let cand = &candidates[cid];
        let kind_ok = match cand.kind {
            TemplateKind::JsonSkeleton => kept_json < max_json_skels,
            TemplateKind::NonJsonTemplate => kept_non_json < max_non_json_tpls,
        };
        if !kind_ok {
            continue;
        }
        if kept_bytes.saturating_add(cand.encoded.len()) > max_tpl_table_bytes {
            continue;
        }
        let final_id = kept_templates.len();
        cand_to_final[cid] = Some(final_id);
        kept_templates.push(cid);
        kept_bytes += cand.encoded.len();
        match cand.kind {
            TemplateKind::JsonSkeleton => kept_json += 1,
            TemplateKind::NonJsonTemplate => kept_non_json += 1,
        }
    }

    stats.json_skeleton_count = kept_json;
    stats.non_json_template_count = kept_non_json;

    // Group row indices & leaf values by final template ID (and collect Mode C verbatim rows).
    let template_count = kept_templates.len();
    let mut tpl_row_indices: Vec<Vec<usize>> = vec![Vec::new(); template_count];
    let mut tpl_slot_vals: Vec<Vec<Vec<&str>>> = kept_templates
        .iter()
        .map(|&cid| vec![Vec::new(); candidates[cid].slot_count])
        .collect();
    let mut verbatim_vals: Vec<&str> = Vec::new();
    // Per-present-row code: `0` = verbatim Mode C, `1..=template_count` = template `code - 1`.
    let mut dispatch_codes: Vec<u32> = Vec::with_capacity(present_rows);

    for (row_idx, opt_ext) in row_extractions {
        if let Some((cid, slots)) = opt_ext {
            if let Some(tid) = cand_to_final[cid] {
                dispatch_codes.push((tid + 1) as u32);
                tpl_row_indices[tid].push(row_idx);
                for (s, val) in slots.into_iter().enumerate() {
                    tpl_slot_vals[tid][s].push(val);
                }
                match candidates[cid].kind {
                    TemplateKind::JsonSkeleton => stats.mode_a_json_rows += 1,
                    TemplateKind::NonJsonTemplate => stats.mode_b_non_json_rows += 1,
                }
                continue;
            }
        }
        dispatch_codes.push(0);
        verbatim_vals.push(rows[row_idx].unwrap_or(""));
        stats.mode_c_verbatim_rows += 1;
    }

    // Pass 3: Discover candidate COL_REF matches across all `(template, slot)` streams, then
    // select top `max_col_refs` columns by total bytes saved across the stripe!
    let max_col_refs = config.effective_max_col_refs();
    let min_match_pct = config.effective_min_match_pct();
    let mut scratch1 = Vec::with_capacity(256);
    let mut scratch2 = Vec::with_capacity(256);

    let mut slot_col_cands: Vec<Vec<Option<ColRefCandidate>>> = Vec::with_capacity(template_count);
    let mut col_savings: HashMap<usize, usize, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(32, Xxh3BuildHasher::new());

    if max_col_refs > 0 && col_lookup.column_count() > 0 {
        for tid in 0..template_count {
            let slot_count = tpl_slot_vals[tid].len();
            let mut per_slot = Vec::with_capacity(slot_count);
            for s in 0..slot_count {
                let cand = find_best_col_ref(
                    &tpl_slot_vals[tid][s],
                    &tpl_row_indices[tid],
                    col_lookup,
                    min_match_pct,
                    &mut scratch1,
                );
                if let Some(c) = cand {
                    *col_savings.entry(c.orig_col_idx).or_insert(0) += c.bytes_saved;
                }
                per_slot.push(cand);
            }
            slot_col_cands.push(per_slot);
        }
    } else {
        for tid in 0..template_count {
            slot_col_cands.push(vec![None; tpl_slot_vals[tid].len()]);
        }
    }

    // Pick top `max_col_refs` referenced promoted columns ranked by total bytes saved,
    // skipping empty or duplicate column paths so `ColRefTable` stays unambiguous on decode.
    let mut ranked_cols: Vec<(usize, usize)> = col_savings.into_iter().collect();
    ranked_cols.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut orig_to_ref_id: HashMap<usize, u16, Xxh3BuildHasher> =
        HashMap::with_capacity_and_hasher(ranked_cols.len().min(max_col_refs), Xxh3BuildHasher::new());
    let mut seen_col_paths: HashSet<&str, Xxh3BuildHasher> =
        HashSet::with_capacity_and_hasher(ranked_cols.len().min(max_col_refs), Xxh3BuildHasher::new());
    let mut col_ref_paths = Vec::with_capacity(ranked_cols.len().min(max_col_refs));
    for (orig_col_idx, _) in ranked_cols {
        if col_ref_paths.len() >= max_col_refs {
            break;
        }
        let Some(path) = col_lookup.column_path(orig_col_idx) else {
            continue;
        };
        if path.is_empty() || path.len() > MAX_COL_PATH_BYTES || !seen_col_paths.insert(path) {
            continue;
        }
        let ref_id = col_ref_paths.len() as u16;
        orig_to_ref_id.insert(orig_col_idx, ref_id);
        col_ref_paths.push(path.to_owned());
    }
    drop(seen_col_paths);
    stats.col_ref_columns_used = col_ref_paths.len();
    let col_ref_table = ColRefTable {
        paths: col_ref_paths,
    };

    // Pass 4: Serialize the entire stripe into one unified inner body buffer, enforcing
    // `MAX_DECOMPRESSED_CHUNK_BYTES` incrementally and dropping consumed scratch buffers early.
    let init_body_cap = (stats.raw_input_bytes / 2)
        .clamp(256, MAX_DECOMPRESSED_CHUNK_BYTES.min(8 * 1024 * 1024));
    let mut body = Vec::with_capacity(init_body_cap);
    let check_body_cap = |len: usize| -> Result<()> {
        if len > MAX_DECOMPRESSED_CHUNK_BYTES {
            Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "encoded uncompressed body {len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
                ),
            ))
        } else {
            Ok(())
        }
    };

    // 4.1 Row count & presence.
    write_varint_u32(row_count as u32, &mut body);
    if present_rows == row_count {
        body.push(PRESENCE_ALL_PRESENT);
    } else {
        body.push(PRESENCE_BITMAP);
        let bm_start = body.len();
        body.resize(bm_start + row_count.div_ceil(8), 0u8);
        let bm = &mut body[bm_start..];
        for (i, r) in rows.iter().enumerate() {
            if r.is_some() {
                bm[i >> 3] |= 1u8 << (i & 7);
            }
        }
    }

    // 4.2 ColRefTable.
    write_varint_u32(col_ref_table.paths.len() as u32, &mut body);
    for path in &col_ref_table.paths {
        write_varint_u32(path.len() as u32, &mut body);
        body.extend_from_slice(path.as_bytes());
    }

    // 4.3 Template Table.
    write_varint_u32(template_count as u32, &mut body);
    for &cid in &kept_templates {
        let cand = &candidates[cid];
        body.push(cand.kind as u8);
        write_varint_u32(cand.encoded.len() as u32, &mut body);
        body.extend_from_slice(&cand.encoded);
    }
    check_body_cap(body.len())?;
    drop(candidates);
    drop(kept_templates);
    drop(cand_to_final);

    // 4.4 Per-Row Dispatch Stream.
    let first_code = dispatch_codes[0];
    if dispatch_codes[1..].iter().all(|&c| c == first_code) {
        body.push(DISPATCH_UNIFORM);
        write_varint_u32(first_code, &mut body);
    } else if template_count < 256 {
        body.push(DISPATCH_DENSE_U8);
        body.reserve(dispatch_codes.len());
        for &c in &dispatch_codes {
            body.push(c as u8);
        }
    } else {
        body.push(DISPATCH_DENSE_U16_TRANSPOSED);
        body.reserve(dispatch_codes.len() * 2);
        for &c in &dispatch_codes {
            body.push((c & 0xFF) as u8);
        }
        for &c in &dispatch_codes {
            body.push(((c >> 8) & 0xFF) as u8);
        }
    }
    drop(dispatch_codes);
    check_body_cap(body.len())?;

    // 4.5 Column-Grouped Leaf Streams per Template (freeing each template's slots after encoding).
    for tid in 0..template_count {
        let row_indices = std::mem::take(&mut tpl_row_indices[tid]);
        let slot_vals = std::mem::take(&mut tpl_slot_vals[tid]);
        let col_cands = std::mem::take(&mut slot_col_cands[tid]);
        let m = row_indices.len();
        if m == 0 {
            continue;
        }
        let slot_count = slot_vals.len();
        let mut slot_intra_depth = vec![0u8; slot_count];
        for s in 0..slot_count {
            // Try COL_REF first (if the column made the top-K ColRefTable).
            if let Some(col_cand) = col_cands[s] {
                if let Some(&ref_id) = orig_to_ref_id.get(&col_cand.orig_col_idx) {
                    stats.col_ref_slot_streams += 1;
                    body.push(LEAF_COL_REF);
                    write_varint_u32(u32::from(ref_id), &mut body);
                    body.push(col_cand.transform as u8);
                    if col_cand.hit_count == m {
                        body.push(1u8); // all_hit = true!
                    } else {
                        body.push(0u8); // all_hit = false -> hit bitmap + residual value stream
                        let mut bm = vec![0u8; m.div_ceil(8)];
                        let mut residuals: Vec<&str> = Vec::with_capacity(m - col_cand.hit_count);
                        for (local_i, &target) in slot_vals[s].iter().enumerate() {
                            let global_r = row_indices[local_i];
                            let matched = col_lookup
                                .get_col_value(col_cand.orig_col_idx, global_r)
                                .is_some_and(|cv| {
                                    col_ref_matches(col_cand.transform, cv, target, &mut scratch1)
                                });
                            if matched {
                                bm[local_i >> 3] |= 1u8 << (local_i & 7);
                            } else {
                                residuals.push(target);
                            }
                        }
                        body.extend_from_slice(&bm);
                        encode_value_leaf(&residuals, &mut body);
                    }
                    check_body_cap(body.len())?;
                    continue;
                }
            }

            // Next try Intra-Row Slot Reference (`prev_slot < s`, bounded chain depth).
            if let Some(intra) = find_best_intra_ref(
                s,
                &slot_vals,
                &slot_intra_depth,
                min_match_pct,
                &mut scratch1,
                &mut scratch2,
            ) {
                slot_intra_depth[s] = slot_intra_depth[intra.prev_slot].saturating_add(1);
                stats.intra_ref_slot_streams += 1;
                body.push(LEAF_INTRA_REF);
                write_varint_u32(intra.prev_slot as u32, &mut body);
                body.push(intra.transform as u8);
                if intra.hit_count == m {
                    body.push(1u8); // all_hit = true!
                } else {
                    body.push(0u8);
                    let mut bm = vec![0u8; m.div_ceil(8)];
                    let mut residuals: Vec<&str> = Vec::with_capacity(m - intra.hit_count);
                    for local_i in 0..m {
                        let prev = slot_vals[intra.prev_slot][local_i];
                        let target = slot_vals[s][local_i];
                        if intra_matches(intra.transform, prev, target, &mut scratch1, &mut scratch2)
                        {
                            bm[local_i >> 3] |= 1u8 << (local_i & 7);
                        } else {
                            residuals.push(target);
                        }
                    }
                    body.extend_from_slice(&bm);
                    encode_value_leaf(&residuals, &mut body);
                }
                check_body_cap(body.len())?;
                continue;
            }

            // Otherwise encode as typed/columnar value stream.
            encode_value_leaf(&slot_vals[s], &mut body);
            check_body_cap(body.len())?;
        }
    }
    drop(tpl_row_indices);
    drop(tpl_slot_vals);
    drop(slot_col_cands);
    drop(orig_to_ref_id);
    drop(scratch1);
    drop(scratch2);

    // 4.6 Mode C Verbatim Fallback Stream (if any).
    if !verbatim_vals.is_empty() {
        encode_value_leaf(&verbatim_vals, &mut body);
        check_body_cap(body.len())?;
    }
    drop(verbatim_vals);

    finalize_envelope(body, col_ref_table, stats, config.zstd_level)
}

fn finalize_envelope(
    body: Vec<u8>,
    col_ref_table: ColRefTable,
    mut stats: SkeletonRefEncodeStats,
    zstd_level: i32,
) -> Result<EncodedSkeletonRef> {
    if body.len() > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(corrupt(
            "SkeletonRefZstd",
            format!(
                "encoded uncompressed body {} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}",
                body.len()
            ),
        ));
    }
    let body_len = body.len();
    let uncompressed_len = u32::try_from(body_len)
        .map_err(|_| corrupt("SkeletonRefZstd", "encoded body overflows u32"))?;

    // Compress directly into `envelope[SKELETON_REF_HEADER_LEN..]` to avoid holding 3 copies
    // (`body` + `compressed` + `envelope`) simultaneously!
    let dst_cap = zstd::zstd_safe::compress_bound(body_len).max(body_len);
    let mut envelope = vec![0u8; SKELETON_REF_HEADER_LEN + dst_cap];
    let written = zstd_pool::compress_to_buffer(
        &body,
        &mut envelope[SKELETON_REF_HEADER_LEN..],
        zstd_level,
    )?;

    let flags = if written < body_len {
        envelope.truncate(SKELETON_REF_HEADER_LEN + written);
        FLAG_ZSTD_COMPRESSED
    } else {
        envelope[SKELETON_REF_HEADER_LEN..SKELETON_REF_HEADER_LEN + body_len]
            .copy_from_slice(&body);
        envelope.truncate(SKELETON_REF_HEADER_LEN + body_len);
        0u8
    };
    drop(body);

    // Release unused `compress_bound` tail capacity when Zstd compressed significantly.
    if envelope.capacity().saturating_sub(envelope.len()) > 4_096 {
        envelope.shrink_to_fit();
    }

    // Write 12-byte header prefix, then cover BOTH `header[0..12]` AND `stored_body` in `xxh3_64`
    // so header tampering (e.g. `uncompressed_len` bitrot) fails checksum BEFORE Zstd allocation.
    envelope[0..4].copy_from_slice(&SKELETON_REF_MAGIC);
    envelope[4] = SKELETON_REF_FORMAT_VERSION;
    envelope[5] = flags;
    envelope[6..8].copy_from_slice(&0u16.to_le_bytes());
    envelope[8..12].copy_from_slice(&uncompressed_len.to_le_bytes());
    let checksum =
        compute_envelope_checksum(&envelope[0..12], &envelope[SKELETON_REF_HEADER_LEN..]);
    envelope[12..20].copy_from_slice(&checksum.to_le_bytes());

    stats.uncompressed_body_bytes = body_len;
    stats.compressed_bytes = envelope.len();

    Ok(EncodedSkeletonRef {
        bytes: envelope,
        uncompressed_len,
        col_ref_table,
        stats,
    })
}

// =============================================================================
// CF4-Hardened Decoder (`PreparedSkeletonRef`, `decode_stripe`, `decode_row`)
// =============================================================================

#[derive(Debug)]
struct DecodedTemplate {
    #[allow(dead_code)]
    kind: TemplateKind,
    /// Flat unescaped UTF-8 bytes for all literals of this template.
    literal_bytes: Vec<u8>,
    /// Cumulative end offsets into `literal_bytes` (`len == slot_count + 1`).
    literal_ends: Vec<u32>,
    slot_count: usize,
    /// Decoded leaf streams (`len == slot_count` when `row_count > 0`, else empty).
    slots: Vec<DecodedLeafStream>,
}

impl DecodedTemplate {
    #[inline]
    fn literal(&self, idx: usize) -> &[u8] {
        let start = if idx == 0 {
            0
        } else {
            self.literal_ends[idx - 1] as usize
        };
        let end = self.literal_ends[idx] as usize;
        &self.literal_bytes[start..end]
    }
}

#[derive(Debug)]
enum DecodedLeafStream {
    Constant(Span),
    ColRef {
        col_ref_id: u16,
        transform: ColRefTransform,
        hit_rank: Option<BitRank>,
        residuals: Option<Box<DecodedLeafStream>>,
    },
    IntraSlotRef {
        prev_slot: u16,
        transform: IntraTransform,
        hit_rank: Option<BitRank>,
        residuals: Option<Box<DecodedLeafStream>>,
    },
    DeltaI64 {
        quoted: bool,
        vals: Vec<i64>,
    },
    Ipv4 {
        quoted: bool,
        lanes: Span,
        count: usize,
    },
    HexPacked {
        flags: u8,
        fixed_len: Option<u8>,
        ends: Vec<u32>,
        data: Span,
    },
    Dict {
        entries: Vec<Span>,
        width: u8,
        codes: Span,
        count: usize,
    },
    FixedWidth {
        prefix: Span,
        suffix: Span,
        fixed_len: usize,
        transposed: bool,
        data: Span,
        count: usize,
    },
    PlainStrings {
        prefix: Span,
        suffix: Span,
        ends: Vec<u32>,
        data: Span,
    },
}

impl DecodedLeafStream {
    fn parse(
        cur: &mut Cursor<'_>,
        expected_len: usize,
        col_ref_count: usize,
        slot_idx: usize,
        allow_refs: bool,
        meta_budget: &mut ByteBudget,
    ) -> Result<Self> {
        let tag = cur.take_u8("leaf stream tag")?;
        match tag {
            LEAF_CONSTANT => {
                let len = cur.read_varint_u32("constant len")? as usize;
                let span = cur.take_span(len, "constant bytes")?;
                if std::str::from_utf8(span.slice(cur.buf)).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in constant leaf"));
                }
                Ok(Self::Constant(span))
            }
            LEAF_COL_REF => {
                if !allow_refs {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "nested or disallowed ColRef leaf stream",
                    ));
                }
                let col_ref_id_u32 = cur.read_varint_u32("col_ref_id")?;
                let col_ref_id = usize::try_from(col_ref_id_u32)
                    .ok()
                    .filter(|&id| id < col_ref_count)
                    .and_then(|id| u16::try_from(id).ok())
                    .ok_or_else(|| {
                        corrupt(
                            "SkeletonRefZstd",
                            format!(
                                "col_ref_id {col_ref_id_u32} out of bounds (col_ref_count = {col_ref_count})"
                            ),
                        )
                    })?;
                let transform = ColRefTransform::from_u8(cur.take_u8("col_ref transform")?)?;
                let all_hit = cur.take_u8("col_ref all_hit")?;
                match all_hit {
                    1 => Ok(Self::ColRef {
                        col_ref_id,
                        transform,
                        hit_rank: None,
                        residuals: None,
                    }),
                    0 => {
                        let bm_len = expected_len.div_ceil(8);
                        let bm_span = cur.take_span(bm_len, "col_ref hit bitmap")?;
                        let rank = BitRank::from_span(
                            cur.buf,
                            bm_span,
                            expected_len,
                            "col_ref hit",
                            meta_budget,
                        )?;
                        let miss_count = expected_len - rank.total_ones;
                        if miss_count == 0 {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                "col_ref all_hit=0 bitmap has 0 misses",
                            ));
                        }
                        meta_budget.charge(std::mem::size_of::<DecodedLeafStream>())?;
                        let residuals = Self::parse(
                            cur,
                            miss_count,
                            col_ref_count,
                            slot_idx,
                            false,
                            meta_budget,
                        )?;
                        Ok(Self::ColRef {
                            col_ref_id,
                            transform,
                            hit_rank: Some(rank),
                            residuals: Some(Box::new(residuals)),
                        })
                    }
                    other => Err(corrupt(
                        "SkeletonRefZstd",
                        format!("invalid col_ref all_hit flag {other}"),
                    )),
                }
            }
            LEAF_INTRA_REF => {
                if !allow_refs {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "nested or disallowed IntraSlotRef leaf stream",
                    ));
                }
                let prev_u32 = cur.read_varint_u32("intra prev_slot")?;
                let prev_slot = usize::try_from(prev_u32)
                    .ok()
                    .filter(|&p| p < slot_idx)
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        corrupt(
                            "SkeletonRefZstd",
                            format!(
                                "intra prev_slot {prev_u32} must be strictly less than slot_idx {slot_idx}"
                            ),
                        )
                    })?;
                let transform = IntraTransform::from_u8(cur.take_u8("intra transform")?)?;
                let all_hit = cur.take_u8("intra all_hit")?;
                match all_hit {
                    1 => Ok(Self::IntraSlotRef {
                        prev_slot,
                        transform,
                        hit_rank: None,
                        residuals: None,
                    }),
                    0 => {
                        let bm_len = expected_len.div_ceil(8);
                        let bm_span = cur.take_span(bm_len, "intra hit bitmap")?;
                        let rank = BitRank::from_span(
                            cur.buf,
                            bm_span,
                            expected_len,
                            "intra hit",
                            meta_budget,
                        )?;
                        let miss_count = expected_len - rank.total_ones;
                        if miss_count == 0 {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                "intra all_hit=0 bitmap has 0 misses",
                            ));
                        }
                        meta_budget.charge(std::mem::size_of::<DecodedLeafStream>())?;
                        let residuals = Self::parse(
                            cur,
                            miss_count,
                            col_ref_count,
                            slot_idx,
                            false,
                            meta_budget,
                        )?;
                        Ok(Self::IntraSlotRef {
                            prev_slot,
                            transform,
                            hit_rank: Some(rank),
                            residuals: Some(Box::new(residuals)),
                        })
                    }
                    other => Err(corrupt(
                        "SkeletonRefZstd",
                        format!("invalid intra all_hit flag {other}"),
                    )),
                }
            }
            LEAF_DELTA_I64 => {
                let quoted_b = cur.take_u8("delta_i64 quoted")?;
                if quoted_b > 1 {
                    return Err(corrupt("SkeletonRefZstd", "invalid delta_i64 quoted flag"));
                }
                let is_delta_b = cur.take_u8("delta_i64 mode")?;
                if is_delta_b > 1 {
                    return Err(corrupt("SkeletonRefZstd", "invalid delta_i64 mode flag"));
                }
                // Each varint takes at least 1 byte.
                if expected_len > cur.remaining() {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "delta_i64 count exceeds remaining bytes",
                    ));
                }
                meta_budget.charge(expected_len.saturating_mul(std::mem::size_of::<i64>()))?;
                let mut vals = Vec::with_capacity(expected_len);
                let mut acc = 0i64;
                for i in 0..expected_len {
                    let zz = cur.read_varint_u64("delta_i64 value")?;
                    let v = zigzag_decode(zz);
                    if is_delta_b == 1 {
                        acc = if i == 0 { v } else { acc.wrapping_add(v) };
                        vals.push(acc);
                    } else {
                        vals.push(v);
                    }
                }
                Ok(Self::DeltaI64 {
                    quoted: quoted_b == 1,
                    vals,
                })
            }
            LEAF_IPV4 => {
                let quoted_b = cur.take_u8("ipv4 quoted")?;
                if quoted_b > 1 {
                    return Err(corrupt("SkeletonRefZstd", "invalid ipv4 quoted flag"));
                }
                let byte_len = expected_len
                    .checked_mul(4)
                    .ok_or_else(|| corrupt("SkeletonRefZstd", "ipv4 length overflow"))?;
                let lanes = cur.take_span(byte_len, "ipv4 lanes")?;
                Ok(Self::Ipv4 {
                    quoted: quoted_b == 1,
                    lanes,
                    count: expected_len,
                })
            }
            LEAF_HEX_PACKED => {
                let flags = cur.take_u8("hex flags")?;
                if (flags & !HEX_KNOWN_FLAGS) != 0 {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("unknown hex flags {flags:#04x}"),
                    ));
                }
                if (flags & HEX_FLAG_PREFIX_0X_LOWER) != 0
                    && (flags & HEX_FLAG_PREFIX_0X_UPPER) != 0
                {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "conflicting 0x and 0X flags in hex leaf",
                    ));
                }
                if (flags & HEX_FLAG_FIXED_LEN) != 0 {
                    let fl = cur.take_u8("hex fixed_len")?;
                    if fl == 0 || usize::from(fl) > MAX_HEX_BINARY_LEN {
                        return Err(corrupt(
                            "SkeletonRefZstd",
                            format!("hex fixed_len {fl} out of range 1..={MAX_HEX_BINARY_LEN}"),
                        ));
                    }
                    let total_bytes = expected_len
                        .checked_mul(usize::from(fl))
                        .ok_or_else(|| corrupt("SkeletonRefZstd", "hex total bytes overflow"))?;
                    let data = cur.take_span(total_bytes, "hex fixed bytes")?;
                    Ok(Self::HexPacked {
                        flags,
                        fixed_len: Some(fl),
                        ends: Vec::new(),
                        data,
                    })
                } else {
                    let lens = cur.take_slice(expected_len, "hex var lens")?;
                    meta_budget.charge(expected_len.saturating_mul(std::mem::size_of::<u32>()))?;
                    let mut ends = Vec::with_capacity(expected_len);
                    let mut total = 0usize;
                    for &l in lens {
                        if usize::from(l) > MAX_HEX_BINARY_LEN {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                format!("hex item len {l} exceeds cap {MAX_HEX_BINARY_LEN}"),
                            ));
                        }
                        total = total
                            .checked_add(usize::from(l))
                            .ok_or_else(|| corrupt("SkeletonRefZstd", "hex sum overflow"))?;
                        let end_u32 = u32::try_from(total)
                            .map_err(|_| corrupt("SkeletonRefZstd", "hex end overflows u32"))?;
                        ends.push(end_u32);
                    }
                    let data = cur.take_span(total, "hex var bytes")?;
                    Ok(Self::HexPacked {
                        flags,
                        fixed_len: None,
                        ends,
                        data,
                    })
                }
            }
            LEAF_DICT => {
                let width = cur.take_u8("dict width")?;
                if width != 1 && width != 2 {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("invalid dict width {width}"),
                    ));
                }
                let dlen = cur.read_varint_u32("dict len")? as usize;
                if dlen == 0 || dlen > MAX_LEAF_DICT_ENTRIES {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("invalid dict len {dlen} (cap {MAX_LEAF_DICT_ENTRIES})"),
                    ));
                }
                if width == 1 && dlen > 256 {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("dict width=1 cannot address {dlen} entries"),
                    ));
                }
                if dlen > cur.remaining() {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "dict len exceeds remaining bytes",
                    ));
                }
                meta_budget.charge(dlen.saturating_mul(std::mem::size_of::<Span>()))?;
                let mut entries = Vec::with_capacity(dlen);
                for _ in 0..dlen {
                    let elen = cur.read_varint_u32("dict entry len")? as usize;
                    let span = cur.take_span(elen, "dict entry bytes")?;
                    if std::str::from_utf8(span.slice(cur.buf)).is_err() {
                        return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in dict entry"));
                    }
                    entries.push(span);
                }
                let code_bytes = expected_len
                    .checked_mul(usize::from(width))
                    .ok_or_else(|| corrupt("SkeletonRefZstd", "dict codes overflow"))?;
                let codes = cur.take_span(code_bytes, "dict codes")?;
                let cb = codes.slice(cur.buf);
                if width == 1 {
                    if let Some(&bad) = cb.iter().find(|&&c| usize::from(c) >= dlen) {
                        return Err(corrupt(
                            "SkeletonRefZstd",
                            format!("u8 dict code {bad} out of range {dlen}"),
                        ));
                    }
                } else {
                    let (lo, hi) = cb.split_at(expected_len);
                    for i in 0..expected_len {
                        let code = u16::from_le_bytes([lo[i], hi[i]]) as usize;
                        if code >= dlen {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                format!("u16 dict code {code} out of range {dlen}"),
                            ));
                        }
                    }
                }
                Ok(Self::Dict {
                    entries,
                    width,
                    codes,
                    count: expected_len,
                })
            }
            LEAF_FIXED_WIDTH => {
                let transposed_b = cur.take_u8("fixed_width transposed")?;
                if transposed_b > 1 {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "invalid fixed_width transposed flag",
                    ));
                }
                let transposed = transposed_b == 1;
                let pfx_len = cur.read_varint_u32("fixed_width prefix len")? as usize;
                let prefix = cur.take_span(pfx_len, "fixed_width prefix")?;
                if std::str::from_utf8(prefix.slice(cur.buf)).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in fixed_width prefix"));
                }
                let sfx_len = cur.read_varint_u32("fixed_width suffix len")? as usize;
                let suffix = cur.take_span(sfx_len, "fixed_width suffix")?;
                if std::str::from_utf8(suffix.slice(cur.buf)).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in fixed_width suffix"));
                }
                let fixed_len = cur.read_varint_u32("fixed_width elem len")? as usize;
                if fixed_len == 0 {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "fixed_width elem len must be >= 1",
                    ));
                }
                if transposed && fixed_len > MAX_TRANSPOSE_WIDTH {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!(
                            "transposed fixed_width {fixed_len} exceeds cap {MAX_TRANSPOSE_WIDTH}"
                        ),
                    ));
                }
                let total_bytes = expected_len
                    .checked_mul(fixed_len)
                    .ok_or_else(|| corrupt("SkeletonRefZstd", "fixed_width total bytes overflow"))?;
                let data = cur.take_span(total_bytes, "fixed_width data")?;
                // Eagerly validate UTF-8 on every stored slice inside `open()` (zero heap allocs!).
                let db = data.slice(cur.buf);
                if transposed {
                    let mut row_tmp = [0u8; MAX_TRANSPOSE_WIDTH];
                    for row in 0..expected_len {
                        for col in 0..fixed_len {
                            row_tmp[col] = db[col * expected_len + row];
                        }
                        if std::str::from_utf8(&row_tmp[..fixed_len]).is_err() {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                "invalid UTF-8 in transposed fixed_width leaf",
                            ));
                        }
                    }
                } else {
                    for chunk in db.chunks_exact(fixed_len) {
                        if std::str::from_utf8(chunk).is_err() {
                            return Err(corrupt(
                                "SkeletonRefZstd",
                                "invalid UTF-8 in fixed_width leaf",
                            ));
                        }
                    }
                }
                Ok(Self::FixedWidth {
                    prefix,
                    suffix,
                    fixed_len,
                    transposed,
                    data,
                    count: expected_len,
                })
            }
            LEAF_PLAIN_STRINGS => {
                let pfx_len = cur.read_varint_u32("plain prefix len")? as usize;
                let prefix = cur.take_span(pfx_len, "plain prefix")?;
                if std::str::from_utf8(prefix.slice(cur.buf)).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in plain prefix"));
                }
                let sfx_len = cur.read_varint_u32("plain suffix len")? as usize;
                let suffix = cur.take_span(sfx_len, "plain suffix")?;
                if std::str::from_utf8(suffix.slice(cur.buf)).is_err() {
                    return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in plain suffix"));
                }
                if expected_len > cur.remaining() {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        "plain string count exceeds remaining bytes",
                    ));
                }
                meta_budget.charge(expected_len.saturating_mul(std::mem::size_of::<u32>()))?;
                let mut ends = Vec::with_capacity(expected_len);
                let mut total = 0usize;
                for _ in 0..expected_len {
                    let l = cur.read_varint_u32("plain item len")? as usize;
                    total = total
                        .checked_add(l)
                        .ok_or_else(|| corrupt("SkeletonRefZstd", "plain length sum overflow"))?;
                    let end_u32 = u32::try_from(total)
                        .map_err(|_| corrupt("SkeletonRefZstd", "plain end overflows u32"))?;
                    ends.push(end_u32);
                }
                let data = cur.take_span(total, "plain payload")?;
                // Validate each string slice is valid UTF-8 once up-front.
                let db = data.slice(cur.buf);
                let mut prev = 0usize;
                for &end_u32 in &ends {
                    let end = end_u32 as usize;
                    if std::str::from_utf8(&db[prev..end]).is_err() {
                        return Err(corrupt("SkeletonRefZstd", "invalid UTF-8 in plain string"));
                    }
                    prev = end;
                }
                Ok(Self::PlainStrings {
                    prefix,
                    suffix,
                    ends,
                    data,
                })
            }
            other => Err(corrupt(
                "SkeletonRefZstd",
                format!("unknown leaf stream tag {other}"),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_value<C: ColRefLookup + ?Sized>(
        &self,
        body: &[u8],
        local_idx: usize,
        global_row_idx: usize,
        col_map: &[Option<usize>],
        col_ref_paths: &[String],
        col_lookup: &C,
        slot_ranges: &[(usize, usize)],
        scratch1: &mut Vec<u8>,
        scratch2: &mut Vec<u8>,
        budget: &mut ByteBudget,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::Constant(span) => {
                let s = span.slice(body);
                budget.charge(s.len())?;
                out.extend_from_slice(s);
                Ok(())
            }
            Self::ColRef {
                col_ref_id,
                transform,
                hit_rank,
                residuals,
            } => {
                let is_hit = hit_rank
                    .as_ref()
                    .is_none_or(|rank| rank.get(body, local_idx));
                if is_hit {
                    let ref_idx = *col_ref_id as usize;
                    let lookup_col = col_map[ref_idx].ok_or_else(|| {
                        corrupt(
                            "SkeletonRefZstd",
                            format!(
                                "missing referenced column {:?} during decode",
                                col_ref_paths.get(ref_idx).map(String::as_str).unwrap_or("")
                            ),
                        )
                    })?;
                    let col_val = col_lookup.get_col_value(lookup_col, global_row_idx).ok_or_else(
                        || {
                            corrupt(
                                "SkeletonRefZstd",
                                format!(
                                    "referenced column {:?} is null/missing at row {global_row_idx}",
                                    col_ref_paths.get(ref_idx).map(String::as_str).unwrap_or("")
                                ),
                            )
                        },
                    )?;
                    let exact_len = exact_col_ref_len(*transform, col_val);
                    budget.charge(exact_len)?;
                    apply_col_ref_transform(*transform, col_val, out);
                    Ok(())
                } else {
                    let rank = hit_rank.as_ref().expect("checked above");
                    let miss_idx = rank.rank0(body, local_idx);
                    residuals
                        .as_ref()
                        .expect("residuals present when hit_rank present")
                        .append_value(
                            body,
                            miss_idx,
                            global_row_idx,
                            col_map,
                            col_ref_paths,
                            col_lookup,
                            slot_ranges,
                            scratch1,
                            scratch2,
                            budget,
                            out,
                        )
                }
            }
            Self::IntraSlotRef {
                prev_slot,
                transform,
                hit_rank,
                residuals,
            } => {
                let is_hit = hit_rank
                    .as_ref()
                    .is_none_or(|rank| rank.get(body, local_idx));
                if is_hit {
                    let (start, end) = slot_ranges[*prev_slot as usize];
                    let prev_len = end - start;
                    match *transform {
                        IntraTransform::Exact => {
                            budget.charge(prev_len)?;
                            out.extend_from_within(start..end);
                            Ok(())
                        }
                        IntraTransform::JsonQuote => {
                            // Charge exact escaped length BEFORE copying into `scratch2` or reserving `out`!
                            let out_len =
                                exact_json_escaped_len(&out[start..end], false).saturating_add(2);
                            budget.charge(out_len)?;
                            scratch2.clear();
                            scratch2.extend_from_slice(&out[start..end]);
                            out.push(b'"');
                            json_escape_bytes_into(scratch2, false, 0, out);
                            out.push(b'"');
                            Ok(())
                        }
                        other => {
                            // `prev_len` is already <= budget.cap since `prev_slot` lives inside `out`;
                            // `apply_intra_transform` charges exact output len before extending `out`.
                            scratch2.clear();
                            scratch2.extend_from_slice(&out[start..end]);
                            apply_intra_transform(other, scratch2, scratch1, budget, out)
                        }
                    }
                } else {
                    let rank = hit_rank.as_ref().expect("checked above");
                    let miss_idx = rank.rank0(body, local_idx);
                    residuals
                        .as_ref()
                        .expect("residuals present when hit_rank present")
                        .append_value(
                            body,
                            miss_idx,
                            global_row_idx,
                            col_map,
                            col_ref_paths,
                            col_lookup,
                            slot_ranges,
                            scratch1,
                            scratch2,
                            budget,
                            out,
                        )
                }
            }
            Self::DeltaI64 { quoted, vals } => {
                let mut tmp = Vec::with_capacity(22);
                if *quoted {
                    tmp.push(b'"');
                }
                append_i64(vals[local_idx], &mut tmp);
                if *quoted {
                    tmp.push(b'"');
                }
                budget.charge(tmp.len())?;
                out.extend_from_slice(&tmp);
                Ok(())
            }
            Self::Ipv4 {
                quoted,
                lanes,
                count,
            } => {
                let b = lanes.slice(body);
                let mut tmp = Vec::with_capacity(17);
                if *quoted {
                    tmp.push(b'"');
                }
                for lane in 0..4 {
                    if lane > 0 {
                        tmp.push(b'.');
                    }
                    append_i64(i64::from(b[lane * count + local_idx]), &mut tmp);
                }
                if *quoted {
                    tmp.push(b'"');
                }
                budget.charge(tmp.len())?;
                out.extend_from_slice(&tmp);
                Ok(())
            }
            Self::HexPacked {
                flags,
                fixed_len,
                ends,
                data,
            } => {
                const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
                const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
                let table = if (flags & HEX_FLAG_UPPER) != 0 {
                    HEX_UPPER
                } else {
                    HEX_LOWER
                };
                let db = data.slice(body);
                let slice = if let Some(fl) = *fixed_len {
                    let fl = usize::from(fl);
                    let start = local_idx * fl;
                    &db[start..start + fl]
                } else {
                    let start = if local_idx == 0 {
                        0
                    } else {
                        ends[local_idx - 1] as usize
                    };
                    &db[start..ends[local_idx] as usize]
                };
                let quote_bytes = if (flags & HEX_FLAG_QUOTED) != 0 { 2 } else { 0 };
                let pfx_bytes = if (flags & (HEX_FLAG_PREFIX_0X_LOWER | HEX_FLAG_PREFIX_0X_UPPER))
                    != 0
                {
                    2
                } else {
                    0
                };
                let out_len = slice
                    .len()
                    .saturating_mul(2)
                    .saturating_add(quote_bytes)
                    .saturating_add(pfx_bytes);
                budget.charge(out_len)?;
                out.reserve(out_len);
                if (flags & HEX_FLAG_QUOTED) != 0 {
                    out.push(b'"');
                }
                if (flags & HEX_FLAG_PREFIX_0X_LOWER) != 0 {
                    out.extend_from_slice(b"0x");
                } else if (flags & HEX_FLAG_PREFIX_0X_UPPER) != 0 {
                    out.extend_from_slice(b"0X");
                }
                for &byte in slice {
                    out.push(table[(byte >> 4) as usize]);
                    out.push(table[(byte & 0x0F) as usize]);
                }
                if (flags & HEX_FLAG_QUOTED) != 0 {
                    out.push(b'"');
                }
                Ok(())
            }
            Self::Dict {
                entries,
                width,
                codes,
                count,
            } => {
                let cb = codes.slice(body);
                let code = if *width == 1 {
                    usize::from(cb[local_idx])
                } else {
                    u16::from_le_bytes([cb[local_idx], cb[*count + local_idx]]) as usize
                };
                let entry = entries[code].slice(body);
                budget.charge(entry.len())?;
                out.extend_from_slice(entry);
                Ok(())
            }
            Self::FixedWidth {
                prefix,
                suffix,
                fixed_len,
                transposed,
                data,
                count,
            } => {
                let pfx = prefix.slice(body);
                let sfx = suffix.slice(body);
                let out_len = pfx
                    .len()
                    .saturating_add(*fixed_len)
                    .saturating_add(sfx.len());
                budget.charge(out_len)?;
                out.reserve(out_len);
                out.extend_from_slice(pfx);
                let db = data.slice(body);
                if *transposed {
                    for col in 0..*fixed_len {
                        out.push(db[col * count + local_idx]);
                    }
                } else {
                    let start = local_idx * fixed_len;
                    out.extend_from_slice(&db[start..start + fixed_len]);
                }
                out.extend_from_slice(sfx);
                Ok(())
            }
            Self::PlainStrings {
                prefix,
                suffix,
                ends,
                data,
            } => {
                let pfx = prefix.slice(body);
                let sfx = suffix.slice(body);
                let db = data.slice(body);
                let start = if local_idx == 0 {
                    0
                } else {
                    ends[local_idx - 1] as usize
                };
                let mid = &db[start..ends[local_idx] as usize];
                let out_len = pfx
                    .len()
                    .saturating_add(mid.len())
                    .saturating_add(sfx.len());
                budget.charge(out_len)?;
                out.reserve(out_len);
                out.extend_from_slice(pfx);
                out.extend_from_slice(mid);
                out.extend_from_slice(sfx);
                Ok(())
            }
        }
    }
}

/// Sentinel stored in `row_dispatch` for absent (`None`) rows.
const ROW_ABSENT_CODE: u32 = u32::MAX;

#[cfg(test)]
pub(crate) static TEST_SKELETON_KW_CHUNKS_SCANNED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static TEST_SKELETON_KW_ROWS_FAST_MATCHED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static TEST_SKELETON_KW_ROWS_SKIPPED_NON_MATCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static TEST_SKELETON_KW_ROWS_RECONSTRUCTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Reusable scratch buffers for zero-allocation streaming row reconstruction via
/// [`PreparedSkeletonRef::decode_row_into`].
#[derive(Debug, Default)]
pub struct SkeletonRowDecodeScratch {
    out: Vec<u8>,
    slot_ranges: Vec<(usize, usize)>,
    scratch1: Vec<u8>,
    scratch2: Vec<u8>,
}

impl SkeletonRowDecodeScratch {
    pub fn new() -> Self {
        Self {
            out: Vec::with_capacity(1024),
            slot_ranges: Vec::with_capacity(64),
            scratch1: Vec::with_capacity(256),
            scratch2: Vec::with_capacity(256),
        }
    }

    /// Shrink any scratch buffer whose capacity grew beyond `max_retained_bytes` (e.g. after
    /// decoding a rare multi-MiB outlier row) so one large event never pins `32 MiB` across the
    /// remainder of a stripe scan (Fable R1 P2-4).
    #[inline]
    pub fn trim_if_oversized(&mut self, max_retained_bytes: usize) {
        if self.out.capacity() > max_retained_bytes {
            self.out.clear();
            self.out.shrink_to(max_retained_bytes);
        }
        if self.scratch1.capacity() > max_retained_bytes {
            self.scratch1.clear();
            self.scratch1.shrink_to(max_retained_bytes);
        }
        if self.scratch2.capacity() > max_retained_bytes {
            self.scratch2.clear();
            self.scratch2.shrink_to(max_retained_bytes);
        }
    }

    #[cfg(test)]
    pub(crate) fn out_capacity(&self) -> usize {
        self.out.capacity()
    }
}

/// Per-`ColRef` soundness summary passed by the streaming keyword evaluator into
/// [`PreparedSkeletonRef::scan_keyword_rows_without_col_refs`].
///
/// A `ColRef` slot can only be ruled out without fetching its referenced column when BOTH:
/// 1. `already_ruled_out == true` (the column was already scanned with the exact same keyword
///    matcher — or mathematically pruned by `KeywordColumnMask` on a non-polymorphic binary typed
///    column — across every row still in `candidate_local_rows`), AND
/// 2. The slot's [`ColRefTransform`] cannot synthesize a match via quotes, braces, Base64, or
///    JSON/HTML escape expansion (`no_json_escapes` / `no_html_escapes`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ColRefKeywordState {
    pub already_ruled_out: bool,
    pub no_json_escapes: bool,
    pub no_html_escapes: bool,
}

/// Result of the zero-`ColRef`, zero-reconstruction first pass of
/// [`PreparedSkeletonRef::scan_keyword_rows_without_col_refs`].
#[derive(Debug, Default)]
pub struct SkeletonKeywordPrescan {
    /// Chunk-local row indices (`0..row_count`) mathematically proven to MATCH (0% FP).
    pub matched_local_rows: Vec<u32>,
    /// Chunk-local row indices (`0..row_count`) that could not be decided without full row
    /// reconstruction (must be verified via [`PreparedSkeletonRef::decode_row_into`]).
    pub fallback_local_rows: Vec<u32>,
    /// Distinct indices into [`PreparedSkeletonRef::referenced_columns`] actually hit by at least
    /// one row in `fallback_local_rows` (empty when `fallback_local_rows` is empty or touches no
    /// `ColRef` slots!).
    pub needed_col_ref_ids: Vec<usize>,
}

#[inline]
fn bytes_match_keyword(
    bytes: &[u8],
    ascii_ac: Option<&aho_corasick::AhoCorasick>,
    match_str: &dyn Fn(&str) -> bool,
) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.is_ascii() {
        if let Some(ac) = ascii_ac {
            return ac.is_match(bytes);
        }
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => match_str(s),
        Err(_) => false,
    }
}

#[inline]
fn bytes_suffix_overlaps_needle_prefix(bytes: &[u8], needle_lower_ascii: &[u8]) -> bool {
    let nlen = needle_lower_ascii.len();
    if bytes.is_empty() || nlen <= 1 {
        return false;
    }
    if bytes.is_ascii() {
        let max_l = bytes.len().min(nlen - 1);
        for len in 1..=max_l {
            if bytes[bytes.len() - len..].eq_ignore_ascii_case(&needle_lower_ascii[..len]) {
                return true;
            }
        }
        false
    } else if let Ok(s) = std::str::from_utf8(bytes) {
        let lower = s.to_lowercase();
        let lb = lower.as_bytes();
        let max_l = lb.len().min(nlen - 1);
        for len in 1..=max_l {
            if lb[lb.len() - len..] == needle_lower_ascii[..len] {
                return true;
            }
        }
        false
    } else {
        true
    }
}

#[inline]
fn bytes_prefix_overlaps_needle_suffix(bytes: &[u8], needle_lower_ascii: &[u8]) -> bool {
    let nlen = needle_lower_ascii.len();
    if bytes.is_empty() || nlen <= 1 {
        return false;
    }
    if bytes.is_ascii() {
        let max_l = bytes.len().min(nlen - 1);
        for len in 1..=max_l {
            if bytes[..len].eq_ignore_ascii_case(&needle_lower_ascii[nlen - len..]) {
                return true;
            }
        }
        false
    } else if let Ok(s) = std::str::from_utf8(bytes) {
        let lower = s.to_lowercase();
        let lb = lower.as_bytes();
        let max_l = lb.len().min(nlen - 1);
        for len in 1..=max_l {
            if lb[..len] == needle_lower_ascii[nlen - len..] {
                return true;
            }
        }
        false
    } else {
        true
    }
}

#[inline]
fn interior_literal_inside_needle(lit: &[u8], needle_lower_ascii: &[u8]) -> bool {
    let nlen = needle_lower_ascii.len();
    if nlen <= 1 {
        return false;
    }
    if lit.is_empty() {
        return true;
    }
    if lit.is_ascii() {
        if lit.len() >= nlen {
            return false;
        }
        needle_lower_ascii
            .windows(lit.len())
            .any(|w| w.eq_ignore_ascii_case(lit))
    } else if let Ok(s) = std::str::from_utf8(lit) {
        let lower = s.to_lowercase();
        let lb = lower.as_bytes();
        if lb.is_empty() {
            return true;
        }
        if lb.len() >= nlen {
            return false;
        }
        needle_lower_ascii.windows(lb.len()).any(|w| w == lb)
    } else {
        true
    }
}

/// Complete, mathematically sound boundary-straddle necessity test for a template `tpl` against a
/// non-empty list of lowercase ASCII needles (`0% FN`!):
///
/// Returns `false` ONLY when NO needle `n` (`|n| >= 2`) can possibly cross a piece boundary in
/// `L_0 · V_0 · L_1 · ... · V_{k-1} · L_k`:
/// 1. No interior literal `L_1..L_{k-1}` is empty or a proper substring of `n` (so `n` cannot span
///    from `V_{i-1}` across `L_i` into `V_i`).
/// 2. No literal `L_0..L_{k-1}` (preceding a slot) has a non-empty suffix matching a prefix of `n`.
/// 3. No literal `L_1..L_k` (following a slot) has a non-empty prefix matching a suffix of `n`.
fn template_may_straddle(tpl: &DecodedTemplate, needles_lower_ascii: &[&str]) -> bool {
    if tpl.slot_count == 0 {
        return false;
    }
    for &needle in needles_lower_ascii {
        let nb = needle.as_bytes();
        if nb.len() <= 1 {
            continue;
        }
        for i in 0..=tpl.slot_count {
            let lit = tpl.literal(i);
            if i > 0 && i < tpl.slot_count && interior_literal_inside_needle(lit, nb) {
                return true;
            }
            if i < tpl.slot_count && bytes_suffix_overlaps_needle_prefix(lit, nb) {
                return true;
            }
            if i > 0 && bytes_prefix_overlaps_needle_suffix(lit, nb) {
                return true;
            }
        }
    }
    false
}

/// Sound straddle check for `prefix · mid · suffix` leaf encodings (`PlainStrings`, `FixedWidth`).
#[inline]
fn prefix_suffix_may_straddle(prefix: &[u8], suffix: &[u8], needles_lower_ascii: &[&str]) -> bool {
    if prefix.is_empty() && suffix.is_empty() {
        return false;
    }
    for &needle in needles_lower_ascii {
        let nb = needle.as_bytes();
        if nb.len() <= 1 {
            continue;
        }
        if bytes_suffix_overlaps_needle_prefix(prefix, nb)
            || bytes_prefix_overlaps_needle_suffix(suffix, nb)
        {
            return true;
        }
    }
    false
}

#[inline]
fn needles_cannot_match_delta_i64(needles_lower_ascii: &[&str], quoted: bool) -> bool {
    needles_lower_ascii.iter().all(|n| {
        n.bytes()
            .any(|b| !(b.is_ascii_digit() || b == b'-' || (quoted && b == b'"')))
    })
}

#[inline]
fn needles_cannot_match_ipv4(needles_lower_ascii: &[&str], quoted: bool) -> bool {
    needles_lower_ascii.iter().all(|n| {
        n.bytes()
            .any(|b| !(b.is_ascii_digit() || b == b'.' || (quoted && b == b'"')))
    })
}

#[inline]
fn needles_cannot_match_hex_packed(needles_lower_ascii: &[&str], flags: u8) -> bool {
    let allow_quote = (flags & HEX_FLAG_QUOTED) != 0;
    let allow_x = (flags & (HEX_FLAG_PREFIX_0X_LOWER | HEX_FLAG_PREFIX_0X_UPPER)) != 0;
    needles_lower_ascii.iter().all(|n| {
        n.bytes().any(|b| {
            !(matches!(b, b'0'..=b'9' | b'a'..=b'f')
                || (allow_x && b == b'x')
                || (allow_quote && b == b'"'))
        })
    })
}

#[inline]
fn needles_cannot_match_base64(needles_lower_ascii: &[&str], padded: bool, quoted: bool) -> bool {
    needles_lower_ascii.iter().all(|n| {
        n.bytes().any(|b| {
            !(b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'+'
                || b == b'/'
                || (padded && b == b'=')
                || (quoted && b == b'"'))
        })
    })
}

#[inline]
fn col_ref_transform_ruled_out(
    transform: ColRefTransform,
    state: ColRefKeywordState,
    needles_lower_ascii: &[&str],
) -> bool {
    match transform {
        ColRefTransform::Base64 => needles_cannot_match_base64(needles_lower_ascii, true, false),
        ColRefTransform::Base64NoPad => {
            needles_cannot_match_base64(needles_lower_ascii, false, false)
        }
        ColRefTransform::JsonQuotedBase64 => {
            needles_cannot_match_base64(needles_lower_ascii, true, true)
        }
        ColRefTransform::JsonQuotedBase64NoPad => {
            needles_cannot_match_base64(needles_lower_ascii, false, true)
        }
        ColRefTransform::Exact | ColRefTransform::Upper | ColRefTransform::Lower => {
            state.already_ruled_out
        }
        ColRefTransform::BracedUpper | ColRefTransform::BracedLower => {
            state.already_ruled_out
                && needles_lower_ascii
                    .iter()
                    .all(|n| !n.bytes().any(|b| b == b'{' || b == b'}'))
        }
        ColRefTransform::JsonQuoted
        | ColRefTransform::JsonQuotedUpper
        | ColRefTransform::JsonQuotedLower => {
            state.already_ruled_out
                && state.no_json_escapes
                && needles_lower_ascii
                    .iter()
                    .all(|n| !n.as_bytes().contains(&b'"'))
        }
        ColRefTransform::JsonQuotedHtmlEscaped => {
            state.already_ruled_out
                && state.no_json_escapes
                && state.no_html_escapes
                && needles_lower_ascii
                    .iter()
                    .all(|n| !n.as_bytes().contains(&b'"'))
        }
        ColRefTransform::JsonQuotedBracedUpper | ColRefTransform::JsonQuotedBracedLower => {
            state.already_ruled_out
                && state.no_json_escapes
                && needles_lower_ascii
                    .iter()
                    .all(|n| !n.bytes().any(|b| matches!(b, b'"' | b'{' | b'}')))
        }
    }
}

/// Evaluate a non-reference [`DecodedLeafStream`] (no `ColRef` / `IntraSlotRef`) directly over
/// `(chunk_row_idx, stream_elem_idx)` pairs with zero per-row heap allocations.
///
/// Moves every matching `chunk_row_idx` into `matched_local_rows` and retains only non-matching
/// pairs in `rem_pairs`. Every pair still in `rem_pairs` upon return is mathematically proven NOT
/// to match any needle in `needles_lower_ascii`.
#[allow(clippy::too_many_arguments)]
fn scan_non_ref_leaf_stream(
    body: &[u8],
    stream: &DecodedLeafStream,
    rem_pairs: &mut Vec<(u32, usize)>,
    needles_lower_ascii: &[&str],
    ascii_ac: Option<&aho_corasick::AhoCorasick>,
    match_str: &dyn Fn(&str) -> bool,
    matched_local_rows: &mut Vec<u32>,
    slot_scratch: &mut Vec<u8>,
) -> Result<()> {
    if rem_pairs.is_empty() {
        return Ok(());
    }
    match stream {
        DecodedLeafStream::Constant(span) => {
            if bytes_match_keyword(span.slice(body), ascii_ac, match_str) {
                matched_local_rows.extend(rem_pairs.iter().map(|&(ri, _)| ri));
                rem_pairs.clear();
            }
            Ok(())
        }
        DecodedLeafStream::Dict {
            entries,
            width,
            codes,
            count,
        } => {
            let mut any_entry_hit = false;
            let mut all_entries_hit = true;
            let mut dict_hits = Vec::with_capacity(entries.len());
            for span in entries {
                let hit = bytes_match_keyword(span.slice(body), ascii_ac, match_str);
                any_entry_hit |= hit;
                all_entries_hit &= hit;
                dict_hits.push(hit);
            }
            if !any_entry_hit {
                return Ok(());
            }
            if all_entries_hit {
                matched_local_rows.extend(rem_pairs.iter().map(|&(ri, _)| ri));
                rem_pairs.clear();
                return Ok(());
            }
            let cb = codes.slice(body);
            rem_pairs.retain(|&(ri, elem_idx)| {
                let code = if *width == 1 {
                    usize::from(cb[elem_idx])
                } else {
                    u16::from_le_bytes([cb[elem_idx], cb[*count + elem_idx]]) as usize
                };
                if dict_hits[code] {
                    matched_local_rows.push(ri);
                    false
                } else {
                    true
                }
            });
            Ok(())
        }
        DecodedLeafStream::PlainStrings {
            prefix,
            suffix,
            ends,
            data,
        } => {
            let pfx = prefix.slice(body);
            let sfx = suffix.slice(body);
            if bytes_match_keyword(pfx, ascii_ac, match_str)
                || bytes_match_keyword(sfx, ascii_ac, match_str)
            {
                matched_local_rows.extend(rem_pairs.iter().map(|&(ri, _)| ri));
                rem_pairs.clear();
                return Ok(());
            }
            let db = data.slice(body);
            if !prefix_suffix_may_straddle(pfx, sfx, needles_lower_ascii) {
                // Whole-buffer zero-copy SIMD pre-check across packed payloads: if none of the
                // ASCII needles occur anywhere in `db`, skip all rows in one pass!
                if let Some(ac) = ascii_ac {
                    if db.is_ascii() && !ac.is_match(db) {
                        return Ok(());
                    }
                }
                rem_pairs.retain(|&(ri, elem_idx)| {
                    let start = if elem_idx == 0 {
                        0
                    } else {
                        ends[elem_idx - 1] as usize
                    };
                    let mid = &db[start..ends[elem_idx] as usize];
                    if bytes_match_keyword(mid, ascii_ac, match_str) {
                        matched_local_rows.push(ri);
                        false
                    } else {
                        true
                    }
                });
            } else {
                rem_pairs.retain(|&(ri, elem_idx)| {
                    let start = if elem_idx == 0 {
                        0
                    } else {
                        ends[elem_idx - 1] as usize
                    };
                    let mid = &db[start..ends[elem_idx] as usize];
                    slot_scratch.clear();
                    slot_scratch.reserve(pfx.len() + mid.len() + sfx.len());
                    slot_scratch.extend_from_slice(pfx);
                    slot_scratch.extend_from_slice(mid);
                    slot_scratch.extend_from_slice(sfx);
                    if bytes_match_keyword(slot_scratch, ascii_ac, match_str) {
                        matched_local_rows.push(ri);
                        false
                    } else {
                        true
                    }
                });
            }
            Ok(())
        }
        DecodedLeafStream::FixedWidth {
            prefix,
            suffix,
            fixed_len,
            transposed,
            data,
            count,
        } => {
            let pfx = prefix.slice(body);
            let sfx = suffix.slice(body);
            if bytes_match_keyword(pfx, ascii_ac, match_str)
                || bytes_match_keyword(sfx, ascii_ac, match_str)
            {
                matched_local_rows.extend(rem_pairs.iter().map(|&(ri, _)| ri));
                rem_pairs.clear();
                return Ok(());
            }
            let db = data.slice(body);
            let straddle = prefix_suffix_may_straddle(pfx, sfx, needles_lower_ascii);
            if !*transposed && !straddle {
                if let Some(ac) = ascii_ac {
                    if db.is_ascii() && !ac.is_match(db) {
                        return Ok(());
                    }
                }
                rem_pairs.retain(|&(ri, elem_idx)| {
                    let start = elem_idx * fixed_len;
                    let mid = &db[start..start + fixed_len];
                    if bytes_match_keyword(mid, ascii_ac, match_str) {
                        matched_local_rows.push(ri);
                        false
                    } else {
                        true
                    }
                });
            } else {
                rem_pairs.retain(|&(ri, elem_idx)| {
                    slot_scratch.clear();
                    if straddle {
                        slot_scratch.extend_from_slice(pfx);
                    }
                    if *transposed {
                        for col in 0..*fixed_len {
                            slot_scratch.push(db[col * count + elem_idx]);
                        }
                    } else {
                        let start = elem_idx * fixed_len;
                        slot_scratch.extend_from_slice(&db[start..start + fixed_len]);
                    }
                    if straddle {
                        slot_scratch.extend_from_slice(sfx);
                    }
                    if bytes_match_keyword(slot_scratch, ascii_ac, match_str) {
                        matched_local_rows.push(ri);
                        false
                    } else {
                        true
                    }
                });
            }
            Ok(())
        }
        DecodedLeafStream::DeltaI64 { quoted, vals } => {
            if needles_cannot_match_delta_i64(needles_lower_ascii, *quoted) {
                return Ok(());
            }
            rem_pairs.retain(|&(ri, elem_idx)| {
                slot_scratch.clear();
                if *quoted {
                    slot_scratch.push(b'"');
                }
                append_i64(vals[elem_idx], slot_scratch);
                if *quoted {
                    slot_scratch.push(b'"');
                }
                if bytes_match_keyword(slot_scratch, ascii_ac, match_str) {
                    matched_local_rows.push(ri);
                    false
                } else {
                    true
                }
            });
            Ok(())
        }
        DecodedLeafStream::Ipv4 {
            quoted,
            lanes,
            count,
        } => {
            if needles_cannot_match_ipv4(needles_lower_ascii, *quoted) {
                return Ok(());
            }
            let b = lanes.slice(body);
            rem_pairs.retain(|&(ri, elem_idx)| {
                slot_scratch.clear();
                if *quoted {
                    slot_scratch.push(b'"');
                }
                for lane in 0..4 {
                    if lane > 0 {
                        slot_scratch.push(b'.');
                    }
                    append_i64(i64::from(b[lane * count + elem_idx]), slot_scratch);
                }
                if *quoted {
                    slot_scratch.push(b'"');
                }
                if bytes_match_keyword(slot_scratch, ascii_ac, match_str) {
                    matched_local_rows.push(ri);
                    false
                } else {
                    true
                }
            });
            Ok(())
        }
        DecodedLeafStream::HexPacked {
            flags,
            fixed_len,
            ends,
            data,
        } => {
            if needles_cannot_match_hex_packed(needles_lower_ascii, *flags) {
                return Ok(());
            }
            const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
            const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
            let table = if (flags & HEX_FLAG_UPPER) != 0 {
                HEX_UPPER
            } else {
                HEX_LOWER
            };
            let db = data.slice(body);
            rem_pairs.retain(|&(ri, elem_idx)| {
                let slice = if let Some(fl) = *fixed_len {
                    let fl = usize::from(fl);
                    let start = elem_idx * fl;
                    &db[start..start + fl]
                } else {
                    let start = if elem_idx == 0 {
                        0
                    } else {
                        ends[elem_idx - 1] as usize
                    };
                    &db[start..ends[elem_idx] as usize]
                };
                slot_scratch.clear();
                if (flags & HEX_FLAG_QUOTED) != 0 {
                    slot_scratch.push(b'"');
                }
                if (flags & HEX_FLAG_PREFIX_0X_LOWER) != 0 {
                    slot_scratch.extend_from_slice(b"0x");
                } else if (flags & HEX_FLAG_PREFIX_0X_UPPER) != 0 {
                    slot_scratch.extend_from_slice(b"0X");
                }
                for &byte in slice {
                    slot_scratch.push(table[(byte >> 4) as usize]);
                    slot_scratch.push(table[(byte & 0x0F) as usize]);
                }
                if (flags & HEX_FLAG_QUOTED) != 0 {
                    slot_scratch.push(b'"');
                }
                if bytes_match_keyword(slot_scratch, ascii_ac, match_str) {
                    matched_local_rows.push(ri);
                    false
                } else {
                    true
                }
            });
            Ok(())
        }
        DecodedLeafStream::ColRef { .. } | DecodedLeafStream::IntraSlotRef { .. } => Err(corrupt(
            "SkeletonRefZstd",
            "unexpected nested reference stream inside non-ref leaf scan",
        )),
    }
}

/// Pre-opened, validated `SkeletonRefZstd` stripe handle.
///
/// Allows `reader.rs` to decompress & validate the `SKR1` frame ONCE, inspect
/// [`Self::referenced_columns`] to load ONLY the referenced OCSF columns (typically `<= 15`,
/// hard-capped at `64`), and then execute either single-row [`Self::decode_row`] or bulk
/// [`Self::decode_all`] with zero double-decompression!
#[derive(Debug)]
pub struct PreparedSkeletonRef {
    body: Vec<u8>,
    row_count: usize,
    col_ref_table: ColRefTable,
    templates: Vec<DecodedTemplate>,
    /// Per-row dispatch code (`ROW_ABSENT_CODE` = None, `0` = Mode C verbatim, `1..=T` = template).
    row_dispatch: Vec<u32>,
    /// Per-row 0-based index within the assigned template's leaf streams (or verbatim stream).
    row_local_idx: Vec<u32>,
    verbatim: Option<DecodedLeafStream>,
}

impl PreparedSkeletonRef {
    /// Validate header + checksum, decompress the single Zstd frame (bounded at
    /// `MAX_DECOMPRESSED_CHUNK_BYTES`), and parse all tables & leaf stream headers under
    /// [`MAX_OPEN_METADATA_BYTES`].
    pub fn open(encoded: &[u8]) -> Result<Self> {
        Self::open_with_metadata_cap(encoded, MAX_OPEN_METADATA_BYTES)
    }

    /// Open and validate an `SKR1` blob with an explicit metadata/index heap cap.
    pub fn open_with_metadata_cap(encoded: &[u8], max_metadata_bytes: usize) -> Result<Self> {
        if encoded.len() < SKELETON_REF_HEADER_LEN {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "truncated header: {} bytes < {SKELETON_REF_HEADER_LEN}",
                    encoded.len()
                ),
            ));
        }
        if encoded[0..4] != SKELETON_REF_MAGIC {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "invalid magic: expected {:?}, got {:?}",
                    SKELETON_REF_MAGIC,
                    &encoded[0..4]
                ),
            ));
        }
        let version = encoded[4];
        if version != SKELETON_REF_FORMAT_VERSION {
            return Err(StorageError::UnsupportedVersion(u32::from(version)));
        }
        let flags = encoded[5];
        if (flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!("unknown header flags {flags:#04x}"),
            ));
        }
        let reserved = u16::from_le_bytes([encoded[6], encoded[7]]);
        if reserved != 0 {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!("non-zero reserved header field {reserved:#06x}"),
            ));
        }
        let uncompressed_len =
            u32::from_le_bytes([encoded[8], encoded[9], encoded[10], encoded[11]]) as usize;
        if uncompressed_len > MAX_DECOMPRESSED_CHUNK_BYTES {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "declared uncompressed_len {uncompressed_len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
                ),
            ));
        }
        let expected_checksum = u64::from_le_bytes([
            encoded[12],
            encoded[13],
            encoded[14],
            encoded[15],
            encoded[16],
            encoded[17],
            encoded[18],
            encoded[19],
        ]);
        let stored_body = &encoded[SKELETON_REF_HEADER_LEN..];
        // Checksum covers header bytes `0..12` + `stored_body` so header tampering (e.g. forged
        // `uncompressed_len`) fails BEFORE any Zstd allocation.
        let actual_checksum = compute_envelope_checksum(&encoded[0..12], stored_body);
        if actual_checksum != expected_checksum {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "envelope xxh3_64 checksum mismatch: expected {expected_checksum:#018x}, actual {actual_checksum:#018x}"
                ),
            ));
        }

        let body = if (flags & FLAG_ZSTD_COMPRESSED) != 0 {
            let decompressed = zstd_decompress_bounded(stored_body, uncompressed_len)?;
            if decompressed.len() != uncompressed_len {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!(
                        "decompressed length {} != declared uncompressed_len {uncompressed_len}",
                        decompressed.len()
                    ),
                ));
            }
            decompressed
        } else {
            if stored_body.len() != uncompressed_len {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!(
                        "raw body length {} != declared uncompressed_len {uncompressed_len}",
                        stored_body.len()
                    ),
                ));
            }
            stored_body.to_vec()
        };

        // Parse inner body with strict CF4 pre-validation & metadata heap budget before every alloc.
        let mut meta_budget = ByteBudget::new(max_metadata_bytes, "open metadata");
        let mut cur = Cursor::new(&body);
        let row_count = cur.read_varint_u32("row_count")? as usize;
        if row_count > MAX_SKELETON_REF_ROWS {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!("row_count {row_count} exceeds maximum {MAX_SKELETON_REF_ROWS}"),
            ));
        }

        let presence_mode = cur.take_u8("presence_mode")?;
        let presence_bitmap_span = match presence_mode {
            PRESENCE_ALL_ABSENT | PRESENCE_ALL_PRESENT => None,
            PRESENCE_BITMAP => {
                let bm_bytes = row_count.div_ceil(8);
                let span = cur.take_span(bm_bytes, "presence bitmap")?;
                // Validate trailing unused bits are 0 with zero heap allocation.
                validate_bitmap_trailing_bits(span.slice(cur.buf), row_count, "presence")?;
                Some(span)
            }
            other => {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("unknown presence_mode {other}"),
                ));
            }
        };

        // Parse ColRefTable (reject empty or duplicate column paths).
        let col_ref_count = cur.read_varint_u32("col_ref_count")? as usize;
        if col_ref_count > MAX_COL_REFS_HARD_CAP {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!("col_ref_count {col_ref_count} exceeds hard cap {MAX_COL_REFS_HARD_CAP}"),
            ));
        }
        if col_ref_count > cur.remaining() {
            return Err(corrupt(
                "SkeletonRefZstd",
                "col_ref_count exceeds remaining bytes",
            ));
        }
        meta_budget.charge(col_ref_count.saturating_mul(std::mem::size_of::<String>()))?;
        let mut col_ref_paths = Vec::with_capacity(col_ref_count);
        let mut seen_paths: HashSet<&str, Xxh3BuildHasher> =
            HashSet::with_capacity_and_hasher(col_ref_count, Xxh3BuildHasher::new());
        for _ in 0..col_ref_count {
            let plen = cur.read_varint_u32("col_ref path len")? as usize;
            if plen == 0 || plen > MAX_COL_PATH_BYTES {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("invalid col_ref path len {plen}"),
                ));
            }
            let pbytes = cur.take_slice(plen, "col_ref path bytes")?;
            let path_str = std::str::from_utf8(pbytes)
                .map_err(|e| corrupt("SkeletonRefZstd", format!("invalid UTF-8 col path: {e}")))?;
            if !seen_paths.insert(path_str) {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("duplicate col_ref path {path_str:?}"),
                ));
            }
            meta_budget.charge(plen)?;
            col_ref_paths.push(path_str.to_owned());
        }
        drop(seen_paths);

        // Parse Template Table.
        let template_count = cur.read_varint_u32("template_count")? as usize;
        if template_count > MAX_TEMPLATES_HARD_CAP {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "template_count {template_count} exceeds hard cap {MAX_TEMPLATES_HARD_CAP}"
                ),
            ));
        }
        if template_count > cur.remaining() {
            return Err(corrupt(
                "SkeletonRefZstd",
                "template_count exceeds remaining bytes",
            ));
        }
        meta_budget.charge(template_count.saturating_mul(std::mem::size_of::<DecodedTemplate>()))?;
        let mut templates = Vec::with_capacity(template_count);
        let mut cumulative_tpl_bytes = 0usize;
        for _ in 0..template_count {
            let kind = TemplateKind::from_u8(cur.take_u8("template kind")?)?;
            let tlen = cur.read_varint_u32("template len")? as usize;
            if tlen > MAX_SINGLE_TEMPLATE_BYTES_HARD_CAP {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!(
                        "template len {tlen} exceeds cap {MAX_SINGLE_TEMPLATE_BYTES_HARD_CAP}"
                    ),
                ));
            }
            cumulative_tpl_bytes = cumulative_tpl_bytes
                .checked_add(tlen)
                .filter(|&tot| tot <= MAX_TOTAL_TEMPLATE_BYTES_HARD_CAP)
                .ok_or_else(|| {
                    corrupt(
                        "SkeletonRefZstd",
                        "cumulative template bytes exceed hard cap",
                    )
                })?;
            let tbytes = cur.take_slice(tlen, "template bytes")?;
            let (literal_bytes, literal_ends, slot_count) =
                parse_template_literals(tbytes, &mut meta_budget)?;
            templates.push(DecodedTemplate {
                kind,
                literal_bytes,
                literal_ends,
                slot_count,
                slots: Vec::new(),
            });
        }

        // Handle all-absent / 0-row stripe cleanly.
        if presence_mode == PRESENCE_ALL_ABSENT {
            if cur.pos != body.len() {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!(
                        "unexpected {} trailing bytes in all-absent stripe",
                        body.len() - cur.pos
                    ),
                ));
            }
            meta_budget.charge(row_count.saturating_mul(2 * std::mem::size_of::<u32>()))?;
            return Ok(Self {
                body,
                row_count,
                col_ref_table: ColRefTable {
                    paths: col_ref_paths,
                },
                templates,
                row_dispatch: vec![ROW_ABSENT_CODE; row_count],
                row_local_idx: vec![0u32; row_count],
                verbatim: None,
            });
        }

        // Count present rows.
        let present_count = match presence_bitmap_span {
            None => row_count,
            Some(span) => span
                .slice(cur.buf)
                .iter()
                .map(|b| b.count_ones() as usize)
                .sum(),
        };

        if present_count == 0 {
            return Err(corrupt(
                "SkeletonRefZstd",
                "presence bitmap marked 0 present rows instead of PRESENCE_ALL_ABSENT",
            ));
        }

        // Parse per-row dispatch stream directly into O(1) random-access row tables.
        let dispatch_mode = cur.take_u8("dispatch_mode")?;
        meta_budget.charge(
            row_count
                .saturating_mul(2)
                .saturating_add(template_count)
                .saturating_mul(std::mem::size_of::<u32>()),
        )?;
        let mut row_dispatch = vec![ROW_ABSENT_CODE; row_count];
        let mut row_local_idx = vec![0u32; row_count];
        let mut template_counts = vec![0u32; template_count];
        let mut verbatim_count = 0u32;

        enum DispatchSource<'a> {
            Uniform(u32),
            DenseU8(&'a [u8]),
            DenseU16(&'a [u8], &'a [u8]),
        }

        let dispatch_src = match dispatch_mode {
            DISPATCH_UNIFORM => {
                let single = cur.read_varint_u32("uniform dispatch code")?;
                if single as usize > template_count {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("dispatch code {single} exceeds template_count {template_count}"),
                    ));
                }
                DispatchSource::Uniform(single)
            }
            DISPATCH_DENSE_U8 => {
                let slice = cur.take_slice(present_count, "u8 dispatch codes")?;
                if let Some(&bad) = slice.iter().find(|&&b| usize::from(b) > template_count) {
                    return Err(corrupt(
                        "SkeletonRefZstd",
                        format!("dispatch code {bad} exceeds template_count {template_count}"),
                    ));
                }
                DispatchSource::DenseU8(slice)
            }
            DISPATCH_DENSE_U16_TRANSPOSED => {
                let byte_len = present_count
                    .checked_mul(2)
                    .ok_or_else(|| corrupt("SkeletonRefZstd", "u16 dispatch overflow"))?;
                let slice = cur.take_slice(byte_len, "u16 dispatch codes")?;
                let (lo, hi) = slice.split_at(present_count);
                for i in 0..present_count {
                    let c = usize::from(u16::from_le_bytes([lo[i], hi[i]]));
                    if c > template_count {
                        return Err(corrupt(
                            "SkeletonRefZstd",
                            format!("dispatch code {c} exceeds template_count {template_count}"),
                        ));
                    }
                }
                DispatchSource::DenseU16(lo, hi)
            }
            other => {
                return Err(corrupt(
                    "SkeletonRefZstd",
                    format!("unknown dispatch_mode {other}"),
                ));
            }
        };

        let mut p_idx = 0usize;
        for r in 0..row_count {
            let is_present = match presence_bitmap_span {
                None => true,
                Some(span) => {
                    let bm = span.slice(cur.buf);
                    (bm[r >> 3] & (1u8 << (r & 7))) != 0
                }
            };
            if !is_present {
                continue;
            }
            let code = match dispatch_src {
                DispatchSource::Uniform(c) => c,
                DispatchSource::DenseU8(s) => u32::from(s[p_idx]),
                DispatchSource::DenseU16(lo, hi) => u32::from(u16::from_le_bytes([lo[p_idx], hi[p_idx]])),
            };
            p_idx += 1;
            row_dispatch[r] = code;
            if code == 0 {
                row_local_idx[r] = verbatim_count;
                verbatim_count += 1;
            } else {
                let tid = (code - 1) as usize;
                row_local_idx[r] = template_counts[tid];
                template_counts[tid] += 1;
            }
        }

        // Parse leaf streams for every populated template under `MAX_TOTAL_POPULATED_SLOTS` and `meta_budget`.
        let mut total_populated_slots = 0usize;
        for (tid, tpl) in templates.iter_mut().enumerate() {
            let m = template_counts[tid] as usize;
            if m == 0 {
                continue;
            }
            total_populated_slots = total_populated_slots
                .checked_add(tpl.slot_count)
                .filter(|&tot| tot <= MAX_TOTAL_POPULATED_SLOTS)
                .ok_or_else(|| {
                    corrupt(
                        "SkeletonRefZstd",
                        format!(
                            "total populated leaf streams exceeds cap {MAX_TOTAL_POPULATED_SLOTS}"
                        ),
                    )
                })?;
            meta_budget
                .charge(tpl.slot_count.saturating_mul(std::mem::size_of::<DecodedLeafStream>()))?;
            let mut parsed_slots = Vec::with_capacity(tpl.slot_count);
            let mut intra_chain_depth = [0u8; MAX_SLOTS_PER_TEMPLATE_HARD_CAP];
            for s in 0..tpl.slot_count {
                let leaf = DecodedLeafStream::parse(
                    &mut cur,
                    m,
                    col_ref_count,
                    s,
                    true,
                    &mut meta_budget,
                )?;
                if let DecodedLeafStream::IntraSlotRef { prev_slot, .. } = &leaf {
                    let depth = intra_chain_depth[*prev_slot as usize].saturating_add(1);
                    if depth > MAX_INTRA_TRANSFORM_CHAIN_DEPTH {
                        return Err(corrupt(
                            "SkeletonRefZstd",
                            format!(
                                "IntraSlotRef chain depth {depth} exceeds cap {MAX_INTRA_TRANSFORM_CHAIN_DEPTH}"
                            ),
                        ));
                    }
                    intra_chain_depth[s] = depth;
                }
                parsed_slots.push(leaf);
            }
            tpl.slots = parsed_slots;
        }

        // Parse Mode C verbatim fallback stream (if any).
        let verbatim = if verbatim_count > 0 {
            Some(DecodedLeafStream::parse(
                &mut cur,
                verbatim_count as usize,
                col_ref_count,
                0,
                false,
                &mut meta_budget,
            )?)
        } else {
            None
        };

        if cur.pos != body.len() {
            return Err(corrupt(
                "SkeletonRefZstd",
                format!(
                    "unexpected {} trailing bytes at end of SKR1 body",
                    body.len() - cur.pos
                ),
            ));
        }

        Ok(Self {
            body,
            row_count,
            col_ref_table: ColRefTable {
                paths: col_ref_paths,
            },
            templates,
            row_dispatch,
            row_local_idx,
            verbatim,
        })
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }

    #[inline]
    pub fn referenced_columns(&self) -> &[String] {
        &self.col_ref_table.paths
    }

    #[inline]
    pub fn col_ref_table(&self) -> &ColRefTable {
        &self.col_ref_table
    }

    #[inline]
    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    /// Resolve `ColRefTable` indices against `col_lookup` (supports exact projected order,
    /// named superset lookups, and anonymous positional lookups).
    fn resolve_col_map<C: ColRefLookup + ?Sized>(&self, col_lookup: &C) -> Vec<Option<usize>> {
        let mut map = Vec::with_capacity(self.col_ref_table.paths.len());
        let lookup_n = col_lookup.column_count();
        for (ref_id, path) in self.col_ref_table.paths.iter().enumerate() {
            let direct = if ref_id < lookup_n {
                match col_lookup.column_path(ref_id) {
                    Some(p) if p == path.as_str() => Some(ref_id),
                    None => Some(ref_id), // anonymous positional lookup
                    Some(_) => None,
                }
            } else {
                None
            };
            if direct.is_some() {
                map.push(direct);
            } else {
                let found = (0..lookup_n).find(|&c| col_lookup.column_path(c) == Some(path));
                map.push(found);
            }
        }
        map
    }

    /// Resolve `ColRefTable` indices once against `col_lookup` for repeated
    /// [`Self::decode_row_into`] calls.
    pub fn resolve_col_map_for<C: ColRefLookup + ?Sized>(
        &self,
        col_lookup: &C,
    ) -> Vec<Option<usize>> {
        self.resolve_col_map(col_lookup)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_row_bytes_into<C: ColRefLookup + ?Sized>(
        &self,
        row_idx: usize,
        col_map: &[Option<usize>],
        col_lookup: &C,
        slot_ranges: &mut Vec<(usize, usize)>,
        scratch1: &mut Vec<u8>,
        scratch2: &mut Vec<u8>,
        budget: &mut ByteBudget,
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        let code = *self.row_dispatch.get(row_idx).ok_or_else(|| {
            corrupt(
                "SkeletonRefZstd",
                format!(
                    "row_idx {row_idx} out of bounds (row_count = {})",
                    self.row_count
                ),
            )
        })?;
        if code == ROW_ABSENT_CODE {
            return Ok(false);
        }
        let local_idx = self.row_local_idx[row_idx] as usize;
        out.clear();
        slot_ranges.clear();
        if code == 0 {
            let stream = self.verbatim.as_ref().ok_or_else(|| {
                corrupt("SkeletonRefZstd", "verbatim row without verbatim stream")
            })?;
            stream.append_value(
                &self.body,
                local_idx,
                row_idx,
                col_map,
                &self.col_ref_table.paths,
                col_lookup,
                slot_ranges,
                scratch1,
                scratch2,
                budget,
                out,
            )?;
            return Ok(true);
        }

        let tpl = &self.templates[(code - 1) as usize];
        let want_cap = tpl
            .literal_bytes
            .len()
            .saturating_add(tpl.slot_count.saturating_mul(12))
            .min(budget.remaining)
            .min(64 * 1024);
        if out.capacity() < want_cap {
            out.reserve(want_cap - out.len());
        }
        let lit0 = tpl.literal(0);
        budget.charge(lit0.len())?;
        out.extend_from_slice(lit0);
        for (s, stream) in tpl.slots.iter().enumerate() {
            let slot_start = out.len();
            stream.append_value(
                &self.body,
                local_idx,
                row_idx,
                col_map,
                &self.col_ref_table.paths,
                col_lookup,
                slot_ranges,
                scratch1,
                scratch2,
                budget,
                out,
            )?;
            let slot_end = out.len();
            slot_ranges.push((slot_start, slot_end));
            let next_lit = tpl.literal(s + 1);
            budget.charge(next_lit.len())?;
            out.extend_from_slice(next_lit);
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_row_inner<C: ColRefLookup + ?Sized>(
        &self,
        row_idx: usize,
        col_map: &[Option<usize>],
        col_lookup: &C,
        slot_ranges: &mut Vec<(usize, usize)>,
        scratch1: &mut Vec<u8>,
        scratch2: &mut Vec<u8>,
        budget: &mut ByteBudget,
    ) -> Result<Option<String>> {
        let code = *self.row_dispatch.get(row_idx).ok_or_else(|| {
            corrupt(
                "SkeletonRefZstd",
                format!(
                    "row_idx {row_idx} out of bounds (row_count = {})",
                    self.row_count
                ),
            )
        })?;
        if code == ROW_ABSENT_CODE {
            return Ok(None);
        }
        let init_cap = if code == 0 {
            budget.remaining.min(128)
        } else {
            let tpl = &self.templates[(code - 1) as usize];
            tpl.literal_bytes
                .len()
                .saturating_add(tpl.slot_count.saturating_mul(12))
                .min(budget.remaining)
                .min(64 * 1024)
        };
        let mut out = Vec::with_capacity(init_cap);
        let present = self.decode_row_bytes_into(
            row_idx,
            col_map,
            col_lookup,
            slot_ranges,
            scratch1,
            scratch2,
            budget,
            &mut out,
        )?;
        if !present {
            return Ok(None);
        }
        let s = String::from_utf8(out).map_err(|e| {
            corrupt(
                "SkeletonRefZstd",
                format!("decoded row {row_idx} invalid UTF-8: {e}"),
            )
        })?;
        Ok(Some(s))
    }

    /// Decode a single row at `row_idx` into `scratch` with ZERO per-row `String` allocations,
    /// returning a borrowed `&str` slice bounded by [`MAX_SINGLE_ROW_DECODE_BYTES`] (`32 MiB`).
    pub fn decode_row_into<'s, C: ColRefLookup + ?Sized>(
        &self,
        row_idx: usize,
        col_map: &[Option<usize>],
        col_lookup: &C,
        scratch: &'s mut SkeletonRowDecodeScratch,
    ) -> Result<Option<&'s str>> {
        let mut budget = ByteBudget::new(MAX_SINGLE_ROW_DECODE_BYTES, "decoded row output");
        let present = self.decode_row_bytes_into(
            row_idx,
            col_map,
            col_lookup,
            &mut scratch.slot_ranges,
            &mut scratch.scratch1,
            &mut scratch.scratch2,
            &mut budget,
            &mut scratch.out,
        )?;
        if !present {
            return Ok(None);
        }
        #[cfg(test)]
        TEST_SKELETON_KW_ROWS_RECONSTRUCTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let s = std::str::from_utf8(&scratch.out).map_err(|e| {
            corrupt(
                "SkeletonRefZstd",
                format!("decoded row {row_idx} invalid UTF-8: {e}"),
            )
        })?;
        Ok(Some(s))
    }

    /// Decode a sparse subset `local_rows` reusing a single `col_map` and scratch buffers across
    /// every row (eliminates repeated `resolve_col_map` + per-row scratch allocations in
    /// selective mini-chunk hydration!).
    pub fn decode_selected_rows<C: ColRefLookup + ?Sized>(
        &self,
        col_lookup: &C,
        local_rows: &[u32],
    ) -> Result<Vec<(usize, String)>> {
        let col_map = self.resolve_col_map(col_lookup);
        let mut slot_ranges = Vec::with_capacity(64);
        let mut scratch1 = Vec::with_capacity(256);
        let mut scratch2 = Vec::with_capacity(256);
        let mut budget = ByteBudget::new(MAX_DECODE_OUTPUT_BYTES, "decoded selected rows output");
        let mut out = Vec::with_capacity(local_rows.len());
        for &r in local_rows {
            let ri = r as usize;
            if ri >= self.row_count {
                continue;
            }
            let row_cap = budget.remaining.min(MAX_SINGLE_ROW_DECODE_BYTES);
            let mut row_budget = ByteBudget::new(row_cap, "decoded row output");
            if let Some(s) = self.decode_row_inner(
                ri,
                &col_map,
                col_lookup,
                &mut slot_ranges,
                &mut scratch1,
                &mut scratch2,
                &mut row_budget,
            )? {
                let spent = row_cap - row_budget.remaining;
                budget.charge(spent)?;
                out.push((ri, s));
            }
        }
        Ok(out)
    }

    /// Sound zero-`ColRef`, zero-reconstruction first pass for keyword/substring evaluation over
    /// `candidate_local_rows` (`0% FN`, `0% FP`).
    ///
    /// Classifies each present candidate row into:
    /// - **Fast Path 1 (`matched_local_rows`)**: guaranteed match inside a template literal,
    ///   `Constant`, `Dict`, `PlainStrings`, `FixedWidth`, typed slot, residual, or Mode-C
    ///   verbatim stream — zero `ColRef` loads and zero full-row reconstructions!
    /// - **Fast Path 2 (omitted from both outputs)**: guaranteed non-match when no needle can
    ///   straddle template boundaries AND every slot (including `ColRef`s via `col_ref_states`
    ///   and `IntraSlotRef`s) is mathematically ruled out — zero `ColRef` loads and zero
    ///   reconstructions!
    /// - **Step C (`fallback_local_rows` + minimal `needed_col_ref_ids`)**: remaining candidate
    ///   rows requiring zero-alloc [`Self::decode_row_into`] verification.
    pub fn scan_keyword_rows_without_col_refs(
        &self,
        candidate_local_rows: &[u32],
        needles_lower_ascii: Option<&[&str]>,
        ascii_ac: Option<&aho_corasick::AhoCorasick>,
        col_ref_states: &[ColRefKeywordState],
        match_str: &dyn Fn(&str) -> bool,
    ) -> Result<SkeletonKeywordPrescan> {
        #[cfg(test)]
        TEST_SKELETON_KW_CHUNKS_SCANNED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut prescan = SkeletonKeywordPrescan::default();
        if candidate_local_rows.is_empty() || self.row_count == 0 {
            return Ok(prescan);
        }

        let valid_ascii_needles = needles_lower_ascii.filter(|ns| {
            !ns.is_empty()
                && ns
                    .iter()
                    .all(|n| !n.is_empty() && n.is_ascii() && n.bytes().all(|b| !b.is_ascii_uppercase()))
        });

        let mut verbatim_pairs: Vec<(u32, usize)> = Vec::new();
        let num_tpls = self.templates.len();
        let mut tpl_counts: Vec<usize> = vec![0usize; num_tpls];
        let mut total_tpl_rows = 0usize;

        for &r in candidate_local_rows {
            let ri = r as usize;
            if ri >= self.row_count {
                continue;
            }
            let code = self.row_dispatch[ri];
            if code == ROW_ABSENT_CODE {
                continue;
            }
            if code == 0 {
                verbatim_pairs.push((r, self.row_local_idx[ri] as usize));
            } else {
                let tid = (code - 1) as usize;
                if tid < num_tpls {
                    tpl_counts[tid] += 1;
                    total_tpl_rows += 1;
                }
            }
        }

        let mut slot_scratch: Vec<u8> = Vec::with_capacity(256);

        // Mode C verbatim rows never reference any `ColRef` or template literal: resolve 100%
        // right here with zero `ColRef` fetches and zero per-row `String` allocations!
        if !verbatim_pairs.is_empty() {
            let stream = self.verbatim.as_ref().ok_or_else(|| {
                corrupt("SkeletonRefZstd", "verbatim row without verbatim stream")
            })?;
            if let Some(needles) = valid_ascii_needles {
                #[cfg(test)]
                let before_matches = prescan.matched_local_rows.len();
                #[cfg(test)]
                let total_v = verbatim_pairs.len();
                scan_non_ref_leaf_stream(
                    &self.body,
                    stream,
                    &mut verbatim_pairs,
                    needles,
                    ascii_ac,
                    match_str,
                    &mut prescan.matched_local_rows,
                    &mut slot_scratch,
                )?;
                #[cfg(test)]
                {
                    let fast_m = prescan.matched_local_rows.len() - before_matches;
                    TEST_SKELETON_KW_ROWS_FAST_MATCHED
                        .fetch_add(fast_m as u64, std::sync::atomic::Ordering::Relaxed);
                    TEST_SKELETON_KW_ROWS_SKIPPED_NON_MATCH.fetch_add(
                        (total_v - fast_m) as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            } else {
                let mut empty_ranges = Vec::new();
                let mut s1 = Vec::new();
                let mut s2 = Vec::new();
                for &(ri, local_idx) in &verbatim_pairs {
                    slot_scratch.clear();
                    let mut budget =
                        ByteBudget::new(MAX_SINGLE_ROW_DECODE_BYTES, "decoded row output");
                    stream.append_value(
                        &self.body,
                        local_idx,
                        ri as usize,
                        &[],
                        &self.col_ref_table.paths,
                        &EmptyColRefLookup,
                        &mut empty_ranges,
                        &mut s1,
                        &mut s2,
                        &mut budget,
                        &mut slot_scratch,
                    )?;
                    let s = std::str::from_utf8(&slot_scratch).map_err(|e| {
                        corrupt(
                            "SkeletonRefZstd",
                            format!("decoded verbatim row invalid UTF-8: {e}"),
                        )
                    })?;
                    if match_str(s) {
                        prescan.matched_local_rows.push(ri);
                    }
                }
            }
        }

        if total_tpl_rows == 0 {
            return Ok(prescan);
        }

        // Compact CSR grouping of candidate template rows (1 flat allocation, O(N + T)).
        let mut tpl_offsets: Vec<usize> = Vec::with_capacity(num_tpls + 1);
        let mut acc = 0usize;
        for &c in &tpl_counts {
            tpl_offsets.push(acc);
            acc += c;
        }
        tpl_offsets.push(acc);
        let mut tpl_write = tpl_offsets[..num_tpls].to_vec();
        let mut grouped: Vec<(u32, usize)> = vec![(0u32, 0usize); total_tpl_rows];
        for &r in candidate_local_rows {
            let ri = r as usize;
            if ri >= self.row_count {
                continue;
            }
            let code = self.row_dispatch[ri];
            if code != ROW_ABSENT_CODE && code != 0 {
                let tid = (code - 1) as usize;
                if tid < num_tpls {
                    let dst = tpl_write[tid];
                    grouped[dst] = (r, self.row_local_idx[ri] as usize);
                    tpl_write[tid] = dst + 1;
                }
            }
        }

        let mut needed_col_flags = vec![false; self.col_ref_table.paths.len()];
        let mark_needed_cols = |tpl: &DecodedTemplate,
                                rem: &[(u32, usize)],
                                body: &[u8],
                                flags: &mut [bool]| {
            for stream in &tpl.slots {
                if let DecodedLeafStream::ColRef {
                    col_ref_id,
                    hit_rank,
                    ..
                } = stream
                {
                    let id = *col_ref_id as usize;
                    if id < flags.len() && !flags[id] {
                        let any_hit = match hit_rank {
                            None => true,
                            Some(rank) => rem.iter().any(|&(_, loc)| rank.get(body, loc)),
                        };
                        if any_hit {
                            flags[id] = true;
                        }
                    }
                }
            }
        };

        // Glob / non-ASCII fallback: defer template rows directly to zero-alloc `decode_row_into`,
        // still loading ONLY the `ColRef` columns hit by active templates!
        let Some(needles) = valid_ascii_needles else {
            for tid in 0..num_tpls {
                let start = tpl_offsets[tid];
                let end = tpl_offsets[tid + 1];
                if start == end {
                    continue;
                }
                let slice = &grouped[start..end];
                prescan
                    .fallback_local_rows
                    .extend(slice.iter().map(|&(ri, _)| ri));
                mark_needed_cols(&self.templates[tid], slice, &self.body, &mut needed_col_flags);
            }
            prescan.needed_col_ref_ids = needed_col_flags
                .iter()
                .enumerate()
                .filter_map(|(i, &need)| need.then_some(i))
                .collect();
            return Ok(prescan);
        };

        let mut res_pairs: Vec<(u32, usize)> = Vec::new();
        let mut res_matched: Vec<u32> = Vec::new();

        for tid in 0..num_tpls {
            let start = tpl_offsets[tid];
            let end = tpl_offsets[tid + 1];
            if start == end {
                continue;
            }
            let tpl = &self.templates[tid];
            let slice = &grouped[start..end];

            // Fast Path 1A: Static template literal match (0 ColRef fetches, 0 row decodes!).
            let lit_matched = (0..=tpl.slot_count)
                .any(|i| bytes_match_keyword(tpl.literal(i), ascii_ac, match_str));
            if lit_matched {
                prescan
                    .matched_local_rows
                    .extend(slice.iter().map(|&(ri, _)| ri));
                #[cfg(test)]
                TEST_SKELETON_KW_ROWS_FAST_MATCHED
                    .fetch_add(slice.len() as u64, std::sync::atomic::Ordering::Relaxed);
                continue;
            }

            let mut rem_pairs: Vec<(u32, usize)> = slice.to_vec();
            let may_straddle = template_may_straddle(tpl, needles);

            if may_straddle {
                // Even when boundary straddling is possible, O(1) `Constant` and O(dict_len)
                // `Dict` slots can still prove matches immediately (0% FP, reducing Step C rows!).
                #[cfg(test)]
                let before_m = prescan.matched_local_rows.len();
                for stream in &tpl.slots {
                    if rem_pairs.is_empty() {
                        break;
                    }
                    if matches!(
                        stream,
                        DecodedLeafStream::Constant(_) | DecodedLeafStream::Dict { .. }
                    ) {
                        scan_non_ref_leaf_stream(
                            &self.body,
                            stream,
                            &mut rem_pairs,
                            needles,
                            ascii_ac,
                            match_str,
                            &mut prescan.matched_local_rows,
                            &mut slot_scratch,
                        )?;
                    }
                }
                #[cfg(test)]
                {
                    let fast_m = prescan.matched_local_rows.len() - before_m;
                    if fast_m > 0 {
                        TEST_SKELETON_KW_ROWS_FAST_MATCHED
                            .fetch_add(fast_m as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if !rem_pairs.is_empty() {
                    prescan
                        .fallback_local_rows
                        .extend(rem_pairs.iter().map(|&(ri, _)| ri));
                    mark_needed_cols(tpl, &rem_pairs, &self.body, &mut needed_col_flags);
                }
                continue;
            }

            // Fast Path 1B + Fast Path 2 (`may_straddle == false`):
            // Resolve every slot independently without fetching `ColRef`s!
            #[cfg(test)]
            let before_m = prescan.matched_local_rows.len();
            let mut unresolved_any_slot = false;
            let mut slot_resolved_non_match = vec![false; tpl.slot_count];

            for (s, stream) in tpl.slots.iter().enumerate() {
                if rem_pairs.is_empty() {
                    break;
                }
                match stream {
                    DecodedLeafStream::ColRef {
                        col_ref_id,
                        transform,
                        hit_rank,
                        residuals,
                    } => {
                        if let (Some(rank), Some(res_stream)) = (hit_rank, residuals) {
                            res_pairs.clear();
                            for &(ri, loc) in &rem_pairs {
                                if !rank.get(&self.body, loc) {
                                    res_pairs.push((ri, rank.rank0(&self.body, loc)));
                                }
                            }
                            if !res_pairs.is_empty() {
                                res_matched.clear();
                                scan_non_ref_leaf_stream(
                                    &self.body,
                                    res_stream,
                                    &mut res_pairs,
                                    needles,
                                    ascii_ac,
                                    match_str,
                                    &mut res_matched,
                                    &mut slot_scratch,
                                )?;
                                if !res_matched.is_empty() {
                                    prescan.matched_local_rows.extend_from_slice(&res_matched);
                                    let mut m_idx = 0usize;
                                    rem_pairs.retain(|&(ri, _)| {
                                        if m_idx < res_matched.len() && res_matched[m_idx] == ri {
                                            m_idx += 1;
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    debug_assert_eq!(m_idx, res_matched.len());
                                }
                            }
                        }
                        if rem_pairs.is_empty() {
                            slot_resolved_non_match[s] = true;
                            break;
                        }
                        let any_hit = match hit_rank {
                            None => true,
                            Some(rank) => rem_pairs.iter().any(|&(_, loc)| rank.get(&self.body, loc)),
                        };
                        if !any_hit {
                            slot_resolved_non_match[s] = true;
                        } else {
                            let state = col_ref_states
                                .get(*col_ref_id as usize)
                                .copied()
                                .unwrap_or_default();
                            if col_ref_transform_ruled_out(*transform, state, needles) {
                                slot_resolved_non_match[s] = true;
                            } else {
                                unresolved_any_slot = true;
                            }
                        }
                    }
                    DecodedLeafStream::IntraSlotRef {
                        prev_slot,
                        transform,
                        hit_rank,
                        residuals,
                    } => {
                        if let (Some(rank), Some(res_stream)) = (hit_rank, residuals) {
                            res_pairs.clear();
                            for &(ri, loc) in &rem_pairs {
                                if !rank.get(&self.body, loc) {
                                    res_pairs.push((ri, rank.rank0(&self.body, loc)));
                                }
                            }
                            if !res_pairs.is_empty() {
                                res_matched.clear();
                                scan_non_ref_leaf_stream(
                                    &self.body,
                                    res_stream,
                                    &mut res_pairs,
                                    needles,
                                    ascii_ac,
                                    match_str,
                                    &mut res_matched,
                                    &mut slot_scratch,
                                )?;
                                if !res_matched.is_empty() {
                                    prescan.matched_local_rows.extend_from_slice(&res_matched);
                                    let mut m_idx = 0usize;
                                    rem_pairs.retain(|&(ri, _)| {
                                        if m_idx < res_matched.len() && res_matched[m_idx] == ri {
                                            m_idx += 1;
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    debug_assert_eq!(m_idx, res_matched.len());
                                }
                            }
                        }
                        if rem_pairs.is_empty() {
                            slot_resolved_non_match[s] = true;
                            break;
                        }
                        let any_hit = match hit_rank {
                            None => true,
                            Some(rank) => rem_pairs.iter().any(|&(_, loc)| rank.get(&self.body, loc)),
                        };
                        if !any_hit {
                            slot_resolved_non_match[s] = true;
                        } else {
                            let ruled_out = match transform {
                                IntraTransform::Exact => {
                                    slot_resolved_non_match[*prev_slot as usize]
                                }
                                IntraTransform::JsonQuotedBase64OfUnquoted => {
                                    needles_cannot_match_base64(needles, true, true)
                                }
                                IntraTransform::JsonQuotedBase64NoPadOfUnquoted => {
                                    needles_cannot_match_base64(needles, false, true)
                                }
                                IntraTransform::JsonQuote | IntraTransform::JsonUnquote => false,
                            };
                            if ruled_out {
                                slot_resolved_non_match[s] = true;
                            } else {
                                unresolved_any_slot = true;
                            }
                        }
                    }
                    other => {
                        scan_non_ref_leaf_stream(
                            &self.body,
                            other,
                            &mut rem_pairs,
                            needles,
                            ascii_ac,
                            match_str,
                            &mut prescan.matched_local_rows,
                            &mut slot_scratch,
                        )?;
                        slot_resolved_non_match[s] = true;
                    }
                }
            }

            #[cfg(test)]
            {
                let fast_m = prescan.matched_local_rows.len() - before_m;
                if fast_m > 0 {
                    TEST_SKELETON_KW_ROWS_FAST_MATCHED
                        .fetch_add(fast_m as u64, std::sync::atomic::Ordering::Relaxed);
                }
            }

            if !rem_pairs.is_empty() {
                if unresolved_any_slot {
                    prescan
                        .fallback_local_rows
                        .extend(rem_pairs.iter().map(|&(ri, _)| ri));
                    mark_needed_cols(tpl, &rem_pairs, &self.body, &mut needed_col_flags);
                } else {
                    // Fast Path 2: Every remaining row in `rem_pairs` is mathematically proven
                    // non-match (0 ColRef fetches, 0 row reconstructions!).
                    #[cfg(test)]
                    TEST_SKELETON_KW_ROWS_SKIPPED_NON_MATCH.fetch_add(
                        rem_pairs.len() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }
        }

        prescan.needed_col_ref_ids = needed_col_flags
            .iter()
            .enumerate()
            .filter_map(|(i, &need)| need.then_some(i))
            .collect();
        Ok(prescan)
    }

    /// Decode a single row at `row_idx` in `O(num_slots_of_row)` time, bounded by
    /// [`MAX_SINGLE_ROW_DECODE_BYTES`] (`32 MiB`).
    pub fn decode_row<C: ColRefLookup + ?Sized>(
        &self,
        row_idx: usize,
        col_lookup: &C,
    ) -> Result<Option<String>> {
        self.decode_row_with_cap(row_idx, col_lookup, MAX_SINGLE_ROW_DECODE_BYTES)
    }

    /// Decode a single row at `row_idx` with an explicit pre-allocation anti-amplification cap.
    pub fn decode_row_with_cap<C: ColRefLookup + ?Sized>(
        &self,
        row_idx: usize,
        col_lookup: &C,
        max_output_bytes: usize,
    ) -> Result<Option<String>> {
        let col_map = self.resolve_col_map(col_lookup);
        let mut slot_ranges = Vec::with_capacity(64);
        let mut scratch1 = Vec::with_capacity(256);
        let mut scratch2 = Vec::with_capacity(256);
        let mut budget = ByteBudget::new(max_output_bytes, "decoded row output");
        self.decode_row_inner(
            row_idx,
            &col_map,
            col_lookup,
            &mut slot_ranges,
            &mut scratch1,
            &mut scratch2,
            &mut budget,
        )
    }

    /// Decode all rows in the stripe in ascending row order, bounded by [`MAX_DECODE_OUTPUT_BYTES`].
    pub fn decode_all<C: ColRefLookup + ?Sized>(
        &self,
        col_lookup: &C,
    ) -> Result<Vec<Option<String>>> {
        self.decode_all_with_cap(col_lookup, MAX_DECODE_OUTPUT_BYTES)
    }

    /// Decode all rows in the stripe with an explicit pre-allocation anti-amplification byte cap
    /// enforced continuously inside every row and slot transform.
    pub fn decode_all_with_cap<C: ColRefLookup + ?Sized>(
        &self,
        col_lookup: &C,
        max_output_bytes: usize,
    ) -> Result<Vec<Option<String>>> {
        let col_map = self.resolve_col_map(col_lookup);
        let mut out = Vec::with_capacity(self.row_count);
        let mut slot_ranges = Vec::with_capacity(64);
        let mut scratch1 = Vec::with_capacity(256);
        let mut scratch2 = Vec::with_capacity(256);
        let mut budget = ByteBudget::new(max_output_bytes, "decoded stripe output");
        for row_idx in 0..self.row_count {
            let row_cap = budget.remaining.min(MAX_SINGLE_ROW_DECODE_BYTES);
            let mut row_budget = ByteBudget::new(row_cap, "decoded row output");
            let row = self.decode_row_inner(
                row_idx,
                &col_map,
                col_lookup,
                &mut slot_ranges,
                &mut scratch1,
                &mut scratch2,
                &mut row_budget,
            )?;
            let spent = row_cap - row_budget.remaining;
            budget.charge(spent)?;
            out.push(row);
        }
        Ok(out)
    }
}

/// Inspect the [`ColRefTable`] referenced by an encoded `SKR1` blob.
pub fn peek_col_ref_table(encoded: &[u8]) -> Result<ColRefTable> {
    Ok(PreparedSkeletonRef::open(encoded)?.col_ref_table)
}

/// Decode an entire `SKR1` stripe blob into exact `Vec<Option<String>>`.
pub fn decode_stripe<C: ColRefLookup + ?Sized>(
    encoded: &[u8],
    col_lookup: &C,
) -> Result<Vec<Option<String>>> {
    PreparedSkeletonRef::open(encoded)?.decode_all(col_lookup)
}

/// Decode a single row from an encoded `SKR1` stripe blob.
pub fn decode_row<C: ColRefLookup + ?Sized>(
    encoded: &[u8],
    row_idx: usize,
    col_lookup: &C,
) -> Result<Option<String>> {
    PreparedSkeletonRef::open(encoded)?.decode_row(row_idx, col_lookup)
}

// =============================================================================
// Comprehensive Unit Tests & Measured Benchmarks
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn b64_std(s: &str) -> String {
        let mut out = Vec::new();
        base64_encode_into(s.as_bytes(), true, &mut out);
        String::from_utf8(out).unwrap()
    }

    fn forced_cfg() -> SkeletonRefConfig {
        SkeletonRefConfig {
            race_against_plain: false,
            ..SkeletonRefConfig::l2_default()
        }
    }

    fn assert_full_round_trip<C: ColRefLookup + ?Sized>(
        rows: &[Option<&str>],
        lookup: &C,
        cfg: &SkeletonRefConfig,
    ) -> EncodedSkeletonRef {
        let encoded = encode_stripe_forced(rows, lookup, cfg).expect("encode_stripe_forced failed");
        verify_round_trip_sha256(rows, &encoded.bytes, lookup)
            .expect("verify_round_trip_sha256 failed");

        // Also test single-row random-access decode on sampled rows (first, middle, last, and every row for small stripes).
        let prep = PreparedSkeletonRef::open(&encoded.bytes).expect("open failed");
        assert_eq!(prep.row_count(), rows.len());
        assert_eq!(prep.col_ref_table(), &encoded.col_ref_table);

        let check_indices: Vec<usize> = if rows.len() <= 64 {
            (0..rows.len()).collect()
        } else {
            vec![0, 1, rows.len() / 3, rows.len() / 2, rows.len() - 2, rows.len() - 1]
        };
        for idx in check_indices {
            let single = prep.decode_row(idx, lookup).expect("decode_row failed");
            assert_eq!(
                single.as_deref(),
                rows[idx],
                "decode_row mismatch at row {idx}"
            );
        }
        encoded
    }

    #[test]
    fn test_base64_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            (
                "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
                "YTFiMmMzZDQtZTVmNi00Nzg5LWFiY2QtZWYwMTIzNDU2Nzg5",
            ),
        ];
        for (inp, exp) in vectors {
            assert_eq!(b64_std(inp), exp, "padded vector failed for {inp:?}");
            let mut nopad = Vec::new();
            base64_encode_into(inp.as_bytes(), false, &mut nopad);
            assert_eq!(
                String::from_utf8(nopad).unwrap(),
                exp.trim_end_matches('='),
                "unpadded vector failed for {inp:?}"
            );
        }
    }

    #[test]
    fn test_empty_and_all_none_and_empty_string_stripes() {
        let empty: Vec<Option<&str>> = vec![];
        assert_full_round_trip(&empty, &EmptyColRefLookup, &forced_cfg());

        let all_none = vec![None, None, None, None, None];
        assert_full_round_trip(&all_none, &EmptyColRefLookup, &forced_cfg());

        let mixed_empty_str = vec![None, Some(""), Some(""), None, Some("")];
        assert_full_round_trip(&mixed_empty_str, &EmptyColRefLookup, &forced_cfg());
    }

    #[test]
    fn test_json_corpora_sysmon_entra_cloudtrail_k8s_and_edge_cases() {
        let mut raw_owned: Vec<Option<String>> = Vec::new();
        let mut host_col: Vec<Option<String>> = Vec::new();
        let mut ip_col: Vec<Option<String>> = Vec::new();
        let mut user_col: Vec<Option<String>> = Vec::new();
        let mut uid_col: Vec<Option<String>> = Vec::new();
        let mut cmd_col: Vec<Option<String>> = Vec::new();
        let mut hash_col: Vec<Option<String>> = Vec::new();
        let mut op_col: Vec<Option<String>> = Vec::new();

        // 1. Sysmon JSON (with JSON-escaped Windows cmdline, uppercase hash, braced uppercase GUID).
        for i in 0..8 {
            let host = format!("WKSTN-{:02}.corp.local", i % 3);
            let user = format!("CORP\\jdoe{}", i % 2);
            let uid = format!("a1b2c3d4-e5f6-4789-abcd-ef012345{:04x}", i);
            let cmd = format!(r#"C:\Windows\System32\cmd.exe /c "whoami /all && echo row_{i}""#);
            let sha = format!("{:064x}", 0xdeadbeef_u128 + i as u128);
            let json = format!(
                r#"{{"EventID":1,"UtcTime":"2026-05-01 12:34:{:02}.123","ProcessGuid":"{{{}}}","ProcessId":{},"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"{}","User":"{}","Computer":"{}","Hashes":"{}","ParentProcessId":1024}}"#,
                i,
                uid.to_ascii_uppercase(),
                4000 + i,
                cmd.replace('\\', "\\\\").replace('"', "\\\""),
                user.replace('\\', "\\\\"),
                host,
                sha.to_ascii_uppercase(),
            );
            raw_owned.push(Some(json));
            host_col.push(Some(host));
            ip_col.push(None);
            user_col.push(Some(user));
            uid_col.push(Some(uid));
            cmd_col.push(Some(cmd));
            hash_col.push(Some(sha));
            op_col.push(None);
        }

        // 2. Azure / Entra Sign-In JSON with `uniqueTokenIdentifier == base64(id)`!
        for i in 0..8 {
            let id = format!("f47ac10b-58cc-4372-a567-0e02b2c3{:04x}", i);
            let tok = b64_std(&id);
            let ip = format!("198.51.100.{}", 10 + i);
            let user = format!("alice{}@contoso.com", i % 3);
            let json = format!(
                r#"{{"id":"{id}","uniqueTokenIdentifier":"{tok}","createdDateTime":"2026-05-01T12:35:{:02}Z","userPrincipalName":"{user}","ipAddress":"{ip}","appDisplayName":"Microsoft 365","status":{{"errorCode":0,"failureReason":null}},"conditionalAccessStatus":"success"}}"#,
                i
            );
            raw_owned.push(Some(json));
            host_col.push(None);
            ip_col.push(Some(ip));
            user_col.push(Some(user));
            uid_col.push(Some(id));
            cmd_col.push(None);
            hash_col.push(None);
            op_col.push(Some("Microsoft 365".into()));
        }

        // 3. AWS CloudTrail JSON (nested objects, arrays, duplicate-style fields).
        for i in 0..8 {
            let ip = format!("203.0.113.{}", 20 + i);
            let user = format!("svc-deploy-{}", i % 2);
            let op = if i % 2 == 0 { "AssumeRole" } else { "GetSecretValue" };
            let id = format!("ct-evt-{:08x}", i);
            let json = format!(
                r#"{{"eventVersion":"1.09","userIdentity":{{"type":"IAMUser","userName":"{user}","accountId":"123456789012"}},"eventTime":"2026-05-01T12:36:{:02}Z","eventSource":"sts.amazonaws.com","eventName":"{op}","awsRegion":"us-east-1","sourceIPAddress":"{ip}","userAgent":"aws-cli/2.15.0","requestID":"{id}","eventID":"{id}","resources":[{{"ARN":"arn:aws:iam::123456789012:role/prod-{i}","type":"AWS::IAM::Role"}}],"readOnly":false}}"#,
                i
            );
            raw_owned.push(Some(json));
            host_col.push(None);
            ip_col.push(Some(ip));
            user_col.push(Some(user));
            uid_col.push(Some(id));
            cmd_col.push(None);
            hash_col.push(None);
            op_col.push(Some(op.into()));
        }

        // 4. Kubernetes Audit JSON (with >8-element `groups` array -> opaque array slot!).
        for i in 0..6 {
            let ip = format!("10.244.1.{}", 10 + i);
            let user = format!("system:serviceaccount:prod:app-{}", i % 2);
            let id = format!("k8s-audit-{:04}", i);
            let json = format!(
                r#"{{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"{id}","stage":"ResponseComplete","verb":"create","user":{{"username":"{user}","groups":["g0","g1","g2","g3","g4","g5","g6","g7","g8","g9","g10"]}},"sourceIPs":["{ip}"],"objectRef":{{"resource":"pods","namespace":"prod","name":"pod-{i}"}},"responseStatus":{{"code":201}}}}"#
            );
            raw_owned.push(Some(json));
            host_col.push(None);
            ip_col.push(Some(ip));
            user_col.push(Some(user));
            uid_col.push(Some(id));
            cmd_col.push(None);
            hash_col.push(None);
            op_col.push(Some("create".into()));
        }

        // 5. Edge-case JSON rows: weird escapes, HTML escapes, unicode, pretty-printed CRLF,
        //    duplicate keys, trailing newlines, None row, deeply nested JSON (> depth 16).
        let weird_rows: Vec<Option<String>> = vec![
            Some("  {\r\n  \"html\": \"\\u003cscript\\u003ealert(1)\\u003c\\/script\\u003e\",\r\n  \"emoji\": \"🔥日本語\\uD83D\\uDE00\",\r\n  \"slash\": \"a\\/b\\\\c\\n\\t\\\"q\\\"\",\r\n  \"dup\": 1,\r\n  \"dup\": -0,\r\n  \"float\": 1.00,\r\n  \"exp\": 1e+05,\r\n  \"empty_obj\": { },\r\n  \"empty_arr\": [ ]\r\n}\n".into()),
            Some("{\"a\":1,\"a\":2,\"k\\u0020space\":\"val\"}".into()),
            None,
            Some("".into()),
            // Deeply nested JSON (depth 20 > default 16) -> must gracefully fall back to Mode C!
            Some(format!(
                "{}{}{}",
                "{\"n\":".repeat(20),
                "42",
                "}".repeat(20)
            )),
            // Malformed JSON-looking string -> Mode C / Mode B lossless!
            Some("{broken \"json\": [1, 2,}".into()),
        ];
        for r in weird_rows {
            raw_owned.push(r);
            host_col.push(None);
            ip_col.push(None);
            user_col.push(None);
            uid_col.push(None);
            cmd_col.push(None);
            hash_col.push(None);
            op_col.push(None);
        }

        let mut lookup = ColumnTableLookup::new();
        lookup
            .add_column("device.hostname", host_col)
            .add_column("src_endpoint.ip", ip_col)
            .add_column("actor.user.name", user_col)
            .add_column("metadata.uid", uid_col)
            .add_column("process.cmd_line", cmd_col)
            .add_column("process.file.hashes.sha256", hash_col)
            .add_column("api.operation", op_col);

        let raw_refs: Vec<Option<&str>> = raw_owned.iter().map(|o| o.as_deref()).collect();
        let encoded = assert_full_round_trip(&raw_refs, &lookup, &forced_cfg());

        // Verify Mode A handled JSON corpora, COL_REF fired, and deeply nested JSON hit Mode C!
        assert!(encoded.stats.mode_a_json_rows >= 30);
        assert!(encoded.stats.mode_c_verbatim_rows >= 1);
        assert!(
            encoded.stats.col_ref_slot_streams >= 8,
            "expected multiple COL_REF streams, got {}",
            encoded.stats.col_ref_slot_streams
        );
        assert!(
            encoded.col_ref_table.paths.contains(&"metadata.uid".to_string()),
            "expected metadata.uid in ColRefTable (Entra base64 + Sysmon GUID + CloudTrail): {:?}",
            encoded.col_ref_table.paths
        );

        // Verify projected decode (supplying ONLY the minimal referenced OCSF columns!).
        let projected = lookup.project(&encoded.col_ref_table).unwrap();
        verify_round_trip_sha256(&raw_refs, &encoded.bytes, &projected).unwrap();
    }

    #[test]
    fn test_non_json_corpora_syslog_auditd_winsec_xml_cef_leef_csv_long_lines() {
        let mut raw_owned: Vec<Option<String>> = Vec::new();
        let mut host_col: Vec<Option<String>> = Vec::new();
        let mut ip_col: Vec<Option<String>> = Vec::new();
        let mut user_col: Vec<Option<String>> = Vec::new();
        let mut pid_col: Vec<Option<String>> = Vec::new();
        let mut msg_col: Vec<Option<String>> = Vec::new();

        // 1. RFC3164 BSD Syslog with suffix matching `message` (including trailing `\n`).
        for i in 0..8 {
            let host = format!("fw-edge-{:02}", i % 3);
            let ip = format!("203.0.113.{}", 40 + i);
            let pid = format!("{}", 4800 + i);
            let msg = format!(
                "Failed password for invalid user admin from {ip} port {} ssh2",
                54000 + i
            );
            let line = format!("<134>May  1 12:34:{:02} {host} sshd[{pid}]: {msg}\n", i);
            raw_owned.push(Some(line));
            host_col.push(Some(host));
            ip_col.push(Some(ip));
            user_col.push(Some("admin".into()));
            pid_col.push(Some(pid));
            msg_col.push(Some(msg));
        }

        // 2. RFC5424 Syslog with suffix matching `message` (no trailing newline).
        for i in 0..8 {
            let host = format!("auth-{:02}.corp.local", i % 2);
            let ip = format!("10.0.1.{}", 10 + i);
            let user = if i % 2 == 0 { "jdoe" } else { "msmith" };
            let pid = format!("{}", 5100 + i);
            let msg = format!("User login failed for {user} from {ip} reason=bad_mfa");
            let line = format!(
                "<165>1 2026-05-01T12:35:{:02}.789Z {host} app-auth {pid} ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\"] {msg}",
                i
            );
            raw_owned.push(Some(line));
            host_col.push(Some(host));
            ip_col.push(Some(ip));
            user_col.push(Some(user.into()));
            pid_col.push(Some(pid));
            msg_col.push(Some(msg));
        }

        // 3. Linux auditd SYSCALL records.
        for i in 0..8 {
            let pid = format!("{}", 9000 + i);
            let line = format!(
                "type=SYSCALL msg=audit(174610289{}.{:03}:{}): arch=c000003e syscall=59 success=yes exit=0 a0=55f8a2b1c0{:02x} a1=55f8a2b1c1{:02x} items=2 ppid=1024 pid={pid} auid=1000 uid=0 gid=0 tty=pts0 ses=42 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"exec_net\"",
                i % 10,
                100 + i,
                48290 + i,
                i,
                i + 16
            );
            raw_owned.push(Some(line));
            host_col.push(None);
            ip_col.push(None);
            user_col.push(None);
            pid_col.push(Some(pid));
            msg_col.push(None);
        }

        // 4. Windows Event XML.
        for i in 0..8 {
            let host = format!("DC{:02}.corp.local", i % 2);
            let user = if i % 2 == 0 { "administrator" } else { "svc_backup" };
            let ip = format!("192.168.10.{}", 50 + i);
            let xml = format!(
                "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/><EventID>4625</EventID><TimeCreated SystemTime=\"2026-05-01T12:36:{:02}.1234567Z\"/><EventRecordID>{}</EventRecordID><Computer>{host}</Computer></System><EventData><Data Name=\"TargetUserName\">{user}</Data><Data Name=\"IpAddress\">{ip}</Data></EventData></Event>",
                i,
                981200 + i
            );
            raw_owned.push(Some(xml));
            host_col.push(Some(host));
            ip_col.push(Some(ip));
            user_col.push(Some(user.into()));
            pid_col.push(None);
            msg_col.push(None);
        }

        // 5. Multiline Windows Security text message.
        for i in 0..6 {
            let host = format!("DC{:02}.corp.local", i % 2);
            let ip = format!("192.168.20.{}", 10 + i);
            let text = format!(
                "An account failed to log on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n\tAccount Name:\t\t{host}$\r\n\r\nNetwork Information:\r\n\tSource Network Address:\t{ip}\r\n\tSource Port:\t\t{}\r\n\tStatus:\t\t\t0xc000006d",
                49152 + i
            );
            raw_owned.push(Some(text));
            host_col.push(Some(host));
            ip_col.push(Some(ip));
            user_col.push(None);
            pid_col.push(None);
            msg_col.push(None);
        }

        // 6. CEF, LEEF, CSV, KV, very long line (> 64 KB), and literal NUL/SOH bytes!
        for i in 0..6 {
            let ip = format!("10.1.2.{}", 10 + i);
            let cef = format!(
                "CEF:0|Palo Alto Networks|PAN-OS|11.1|TRAFFIC|end|3|src={ip} dst=198.51.100.22 spt={} dpt=443 proto=TCP act=allow in={} out={} cs1Label=Rule cs1=allow-https",
                50000 + i,
                1000 + i * 100,
                8000 + i * 250
            );
            raw_owned.push(Some(cef));
            host_col.push(None);
            ip_col.push(Some(ip));
            user_col.push(None);
            pid_col.push(None);
            msg_col.push(None);
        }
        for i in 0..4 {
            let ip = format!("10.2.3.{}", 20 + i);
            let leef = format!(
                "LEEF:2.0|IBM|QRadar|7.5|LoginFailed|^|src={ip}^dst=10.9.9.9^usrName=jdoe^sev=5"
            );
            raw_owned.push(Some(leef));
            host_col.push(None);
            ip_col.push(Some(ip));
            user_col.push(Some("jdoe".into()));
            pid_col.push(None);
            msg_col.push(None);
        }
        for i in 0..6 {
            let ip = format!("172.16.0.{}", 10 + i);
            let csv = format!(
                "2026-05-01T12:40:{:02}Z,allow,{ip},{},198.51.100.22,443,TCP,{},{},fw-01",
                i,
                40000 + i,
                500 + i,
                1200 + i
            );
            raw_owned.push(Some(csv));
            host_col.push(Some("fw-01".into()));
            ip_col.push(Some(ip));
            user_col.push(None);
            pid_col.push(None);
            msg_col.push(None);
        }

        // Very long line (> 72 KB) + raw `\x00`/`\x01` escape safety test + `{broken` JSON-like text.
        let long_line = format!("LONG_PAYLOAD:{}", "A1B2C3D4_".repeat(8_200));
        assert!(long_line.len() > 64 * 1024);
        let special_rows = vec![
            Some(long_line),
            Some("raw\x00with\x01control\x00\x01bytes 12345".into()),
            Some("{broken not valid json 10.0.0.1".into()),
            None,
        ];
        for r in special_rows {
            raw_owned.push(r);
            host_col.push(None);
            ip_col.push(None);
            user_col.push(None);
            pid_col.push(None);
            msg_col.push(None);
        }

        let mut lookup = ColumnTableLookup::new();
        lookup
            .add_column("device.hostname", host_col)
            .add_column("src_endpoint.ip", ip_col)
            .add_column("actor.user.name", user_col)
            .add_column("process.pid", pid_col)
            .add_column("message", msg_col);

        let raw_refs: Vec<Option<&str>> = raw_owned.iter().map(|o| o.as_deref()).collect();
        let encoded = assert_full_round_trip(&raw_refs, &lookup, &forced_cfg());

        assert!(encoded.stats.mode_b_non_json_rows >= 48);
        assert!(
            encoded.col_ref_table.paths.contains(&"message".to_string()),
            "expected syslog suffix-clone `message` in ColRefTable: {:?}",
            encoded.col_ref_table.paths
        );

        let projected = lookup.project(&encoded.col_ref_table).unwrap();
        verify_round_trip_sha256(&raw_refs, &encoded.bytes, &projected).unwrap();
    }

    #[test]
    fn test_intra_row_clone_and_partial_col_ref_hit_bitmap() {
        // Test IntraSlotRef (exact + base64 without ColRefLookup) AND partial COL_REF (~75% match).
        let mut raw_owned: Vec<Option<String>> = Vec::new();
        let mut host_col: Vec<Option<String>> = Vec::new();

        for i in 0..32 {
            let id = format!("evt-uuid-{:08x}", i);
            let b64 = b64_std(&id);
            let host = format!("node-{:02}.prod", i % 5);
            // Deliberately diverge `host_col` on every 4th row to force partial COL_REF bitmap + residuals!
            let col_host = if i % 4 == 0 {
                None
            } else {
                Some(host.clone())
            };
            // `dup_id` clones `id` exact; `b64_id` clones `base64(id)` via IntraSlotRef!
            let row = format!(
                r#"{{"id":"{id}","dup_id":"{id}","b64_id":"{b64}","host":"{host}","seq":{i}}}"#
            );
            raw_owned.push(Some(row));
            host_col.push(col_host);
        }

        let mut lookup = ColumnTableLookup::new();
        lookup.add_column("device.hostname", host_col);
        let raw_refs: Vec<Option<&str>> = raw_owned.iter().map(|o| o.as_deref()).collect();

        let encoded = assert_full_round_trip(&raw_refs, &lookup, &forced_cfg());
        assert!(
            encoded.stats.col_ref_slot_streams >= 1,
            "expected partial COL_REF on device.hostname"
        );
        assert!(
            encoded.stats.intra_ref_slot_streams >= 2,
            "expected IntraSlotRef on dup_id and b64_id, got {}",
            encoded.stats.intra_ref_slot_streams
        );
    }

    #[test]
    fn test_race_against_plain_never_expands() {
        // Tiny incompressible random-looking 3-row stripe: SkeletonRef header overhead makes
        // plain ZstdStrings smaller -> encode_stripe MUST return FallbackPlain!
        let rows = vec![Some("x9!kQ"), Some("z2@mP"), Some("w7#nL")];
        let cfg = SkeletonRefConfig::l2_default();
        match encode_stripe(&rows, &EmptyColRefLookup, &cfg).unwrap() {
            EncodeOutcome::FallbackPlain {
                plain_zstd_bytes,
                skeleton_ref_bytes_len,
                ..
            } => {
                assert!(plain_zstd_bytes.len() <= skeleton_ref_bytes_len);
            }
            EncodeOutcome::SkeletonRef(enc) => {
                let (plain, _) = encode_plain_zstd_strings(&rows, cfg.zstd_level).unwrap();
                assert!(
                    enc.bytes.len() < plain.len(),
                    "SkeletonRef must only win when strictly smaller than plain Zstd"
                );
            }
        }
    }

    #[test]
    fn test_tight_cap_scale_boundaries() {
        // Exercise tight caps near fixture sizes (CLAUDE.md scale-boundary invariant):
        // 10 distinct JSON skeletons under `max_json_skeletons = 3`,
        // 10 distinct non-JSON templates under `max_non_json_templates = 3`,
        // 6 candidate COL_REF columns under `max_col_refs = 2`,
        // wide JSON (> 4 slots) under `max_slots_per_template = 4`,
        // deep JSON (depth 4) under `max_json_depth = 3`,
        // and tight `max_template_table_bytes = 256`.
        let mut raw_owned: Vec<Option<String>> = Vec::new();
        let mut cols: Vec<Vec<Option<String>>> = vec![Vec::new(); 6];

        // 10 distinct JSON shapes (4 rows each -> 40 rows), each referencing 6 columns!
        for shape in 0..10 {
            for r in 0..4 {
                let v0 = format!("host-shape{shape}-{r}.corp.local");
                let v1 = format!("10.{shape}.0.{r}");
                let v2 = format!("user_{shape}_{r}");
                let v3 = format!("cmd_{shape}_row_{r}_payload_extra_bytes");
                let v4 = format!("op_{shape}_{r}");
                let v5 = format!("uid-{shape:02}-{r:04}");
                // Keep within 4 slots for shapes 0..8, exceed 4 slots on shapes 8..10.
                let json = if shape < 8 {
                    format!(
                        r#"{{"s{shape}_a":"{v0}","s{shape}_b":"{v1}","s{shape}_c":"{v2}","s{shape}_d":"{v3}"}}"#
                    )
                } else {
                    format!(
                        r#"{{"s{shape}_a":"{v0}","s{shape}_b":"{v1}","s{shape}_c":"{v2}","s{shape}_d":"{v3}","s{shape}_e":"{v4}","s{shape}_f":"{v5}"}}"#
                    )
                };
                raw_owned.push(Some(json));
                cols[0].push(Some(v0));
                cols[1].push(Some(v1));
                cols[2].push(Some(v2));
                cols[3].push(Some(v3));
                cols[4].push(Some(v4));
                cols[5].push(Some(v5));
            }
        }

        // 8 distinct non-JSON shapes (3 rows each -> 24 rows).
        for shape in 0..8 {
            for r in 0..3 {
                raw_owned.push(Some(format!(
                    "FMT{shape} tag{shape}=val_{shape}_{r} num={}",
                    100 + r
                )));
                for c in &mut cols {
                    c.push(None);
                }
            }
        }

        // Depth-4 JSON (exceeds tight max_json_depth = 3).
        raw_owned.push(Some(r#"{"a":{"b":{"c":{"d":1}}}}"#.into()));
        for c in &mut cols {
            c.push(None);
        }

        let mut lookup = ColumnTableLookup::new();
        for (idx, vals) in cols.into_iter().enumerate() {
            lookup.add_column(format!("col.{idx}"), vals);
        }

        let tight_cfg = SkeletonRefConfig {
            zstd_level: 3,
            max_col_refs: 2,
            max_json_depth: 3,
            max_slots_per_template: 4,
            max_json_skeletons: 3,
            max_non_json_templates: 3,
            max_template_table_bytes: 256,
            max_single_template_bytes: 128,
            max_expand_array_elems: 2,
            col_ref_min_match_pct: 50,
            race_against_plain: false,
        };

        let raw_refs: Vec<Option<&str>> = raw_owned.iter().map(|o| o.as_deref()).collect();
        let encoded = assert_full_round_trip(&raw_refs, &lookup, &tight_cfg);

        assert!(encoded.stats.json_skeleton_count <= 3);
        assert!(encoded.stats.non_json_template_count <= 3);
        assert!(encoded.col_ref_table.len() <= 2);
        assert!(
            encoded.stats.mode_c_verbatim_rows > 0,
            "excess templates/slots/depth must spill gracefully to Mode C"
        );
        assert!(estimate_worst_case_encoder_scratch_bytes(raw_refs.len(), &tight_cfg) > 0);
    }

    #[test]
    fn test_cf4_corrupt_input_hardening_zero_panics() {
        // Produce a valid baseline blob first.
        let mut lookup = ColumnTableLookup::new();
        lookup.add_present_column("device.hostname", vec!["host-01".into(), "host-02".into()]);
        let rows = vec![
            Some(r#"{"host":"host-01","n":1}"#),
            Some(r#"{"host":"host-02","n":2}"#),
        ];
        let valid = encode_stripe_forced(&rows, &lookup, &forced_cfg()).unwrap();

        // 1. Truncated headers at every length 0..20.
        for len in 0..SKELETON_REF_HEADER_LEN {
            assert!(
                PreparedSkeletonRef::open(&valid.bytes[..len]).is_err(),
                "expected Err for truncated header len={len}"
            );
        }

        // 2. Bad magic.
        let mut bad_magic = valid.bytes.clone();
        bad_magic[0] = b'X';
        assert!(PreparedSkeletonRef::open(&bad_magic).is_err());

        // 3. Unsupported version.
        let mut bad_ver = valid.bytes.clone();
        bad_ver[4] = 99;
        assert!(matches!(
            PreparedSkeletonRef::open(&bad_ver),
            Err(StorageError::UnsupportedVersion(99))
        ));

        // 4. Unknown flags.
        let mut bad_flags = valid.bytes.clone();
        bad_flags[5] = 0x80;
        assert!(PreparedSkeletonRef::open(&bad_flags).is_err());

        // 5. Non-zero reserved field.
        let mut bad_res = valid.bytes.clone();
        bad_res[6] = 1;
        assert!(PreparedSkeletonRef::open(&bad_res).is_err());

        // 6. Oversized declared uncompressed_len (> MAX_DECOMPRESSED_CHUNK_BYTES).
        let mut huge_len = valid.bytes.clone();
        let over = (MAX_DECOMPRESSED_CHUNK_BYTES as u32) + 1;
        huge_len[8..12].copy_from_slice(&over.to_le_bytes());
        assert!(PreparedSkeletonRef::open(&huge_len).is_err());

        // 7a. Corrupt body byte -> caught by xxh3_64 checksum BEFORE zstd decompression.
        let mut bitrot = valid.bytes.clone();
        *bitrot.last_mut().unwrap() ^= 0xFF;
        assert!(PreparedSkeletonRef::open(&bitrot).is_err());

        // 7b. P2-4: Tampering with declared `uncompressed_len` (even <= 64 MiB!) MUST fail
        //     outer xxh3_64 checksum BEFORE Zstd allocates any decompression buffer!
        let mut tampered_len = valid.bytes.clone();
        let inflated_len: u32 = 60 * 1024 * 1024;
        tampered_len[8..12].copy_from_slice(&inflated_len.to_le_bytes());
        let err = PreparedSkeletonRef::open(&tampered_len).unwrap_err();
        assert!(
            err.to_string().contains("checksum mismatch"),
            "expected checksum mismatch on forged uncompressed_len, got: {err}"
        );

        // Helper to wrap raw inner bytes into a checksum-valid uncompressed SKR1 envelope so we
        // can fuzz/test every inner parser guard!
        let wrap_raw = |inner: &[u8]| -> Vec<u8> {
            let mut env = Vec::with_capacity(SKELETON_REF_HEADER_LEN + inner.len());
            env.extend_from_slice(&SKELETON_REF_MAGIC);
            env.push(SKELETON_REF_FORMAT_VERSION);
            env.push(0u8); // raw uncompressed
            env.extend_from_slice(&0u16.to_le_bytes());
            env.extend_from_slice(&(inner.len() as u32).to_le_bytes());
            let csum = compute_envelope_checksum(&env[0..12], inner);
            env.extend_from_slice(&csum.to_le_bytes());
            env.extend_from_slice(inner);
            env
        };

        // 8. Corrupt Zstd stream with valid outer checksum.
        let mut bad_zstd = Vec::new();
        let garbage = b"not a valid zstd frame at all!";
        bad_zstd.extend_from_slice(&SKELETON_REF_MAGIC);
        bad_zstd.push(SKELETON_REF_FORMAT_VERSION);
        bad_zstd.push(FLAG_ZSTD_COMPRESSED);
        bad_zstd.extend_from_slice(&0u16.to_le_bytes());
        bad_zstd.extend_from_slice(&64u32.to_le_bytes());
        let bad_zstd_csum = compute_envelope_checksum(&bad_zstd[0..12], garbage);
        bad_zstd.extend_from_slice(&bad_zstd_csum.to_le_bytes());
        bad_zstd.extend_from_slice(garbage);
        assert!(PreparedSkeletonRef::open(&bad_zstd).is_err());

        // 9. Oversized row_count (> MAX_SKELETON_REF_ROWS).
        let mut inner = Vec::new();
        write_varint_u32((MAX_SKELETON_REF_ROWS + 1) as u32, &mut inner);
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 10. Oversized col_ref_count (> MAX_COL_REFS_HARD_CAP).
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner);
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32((MAX_COL_REFS_HARD_CAP + 1) as u32, &mut inner);
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 11. Oversized template_count (> MAX_TEMPLATES_HARD_CAP).
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner);
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner);
        write_varint_u32((MAX_TEMPLATES_HARD_CAP + 1) as u32, &mut inner);
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 12. Invalid col_ref_id out of bounds (col_ref_count == 0, leaf references col_ref_id 0).
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner); // 1 row
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner); // 0 col refs
        write_varint_u32(1, &mut inner); // 1 template
        inner.push(TemplateKind::JsonSkeleton as u8);
        write_varint_u32(1, &mut inner); // template = "\x00" (1 slot)
        inner.push(SKEL_SLOT_MARKER);
        inner.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner); // template 0
        inner.push(LEAF_COL_REF);
        write_varint_u32(0, &mut inner); // out of bounds!
        inner.push(ColRefTransform::Exact as u8);
        inner.push(1); // all_hit
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 13. Cyclic / self IntraSlotRef (`prev_slot == slot_idx == 0`).
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner);
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner);
        write_varint_u32(1, &mut inner);
        inner.push(TemplateKind::JsonSkeleton as u8);
        write_varint_u32(1, &mut inner);
        inner.push(SKEL_SLOT_MARKER);
        inner.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner);
        inner.push(LEAF_INTRA_REF);
        write_varint_u32(0, &mut inner); // invalid: prev_slot == 0 == slot_idx!
        inner.push(IntraTransform::Exact as u8);
        inner.push(1);
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 14. Trailing garbage byte after valid all-absent body.
        let mut inner = Vec::new();
        write_varint_u32(0, &mut inner);
        inner.push(PRESENCE_ALL_ABSENT);
        write_varint_u32(0, &mut inner);
        write_varint_u32(0, &mut inner);
        inner.push(0xAB);
        assert!(PreparedSkeletonRef::open(&wrap_raw(&inner)).is_err());

        // 15. Out-of-bounds row_idx on decode_row AND missing referenced column on decode!
        let prep = PreparedSkeletonRef::open(&valid.bytes).unwrap();
        assert!(prep.decode_row(2, &lookup).is_err());
        assert!(prep.decode_all(&EmptyColRefLookup).is_err());
    }

    /// Real measured benchmark on 8,192 rows of realistic JSON + non-JSON SIEM logs comparing
    /// `SkeletonRefZstd` (level 9) against plain `ZstdStrings` (level 9): verifies >= 2.0x
    /// reduction on `raw_data`, decode latency < 100 us/row, and 100% SHA-256 byte-exactness!
    #[test]
    fn test_benchmark_8192_rows_json_and_non_json_vs_plain_zstd9() {
        const N: usize = 8_192;
        let cfg = SkeletonRefConfig::l2_default(); // zstd level 9

        // ---------------------------------------------------------------------
        // Corpus 1: 8,192-row realistic JSON SIEM stripe (Sysmon + Entra + CloudTrail + K8s)
        // ---------------------------------------------------------------------
        let mut json_raw: Vec<Option<String>> = Vec::with_capacity(N);
        let mut j_host = Vec::with_capacity(N);
        let mut j_ip = Vec::with_capacity(N);
        let mut j_user = Vec::with_capacity(N);
        let mut j_uid = Vec::with_capacity(N);
        let mut j_cmd = Vec::with_capacity(N);
        let mut j_hash = Vec::with_capacity(N);
        let mut j_op = Vec::with_capacity(N);
        let mut j_pid = Vec::with_capacity(N);
        let mut j_ua = Vec::with_capacity(N);

        let hosts = [
            "wkstn-eng-01.corp.local",
            "wkstn-eng-02.corp.local",
            "srv-app-01.corp.local",
            "srv-app-02.corp.local",
            "dc-01.corp.local",
            "build-runner-04.corp.local",
        ];
        let users = [
            "alice@corp.local",
            "bob@corp.local",
            "svc-ci@corp.local",
            "charlie@corp.local",
            "dana@corp.local",
            "admin@corp.local",
        ];
        let ops = [
            "AssumeRole",
            "GetObject",
            "PutObject",
            "DescribeInstances",
            "GetSecretValue",
            "ListBuckets",
        ];
        let uas = [
            "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0",
            "Boto3/1.34.51 md/Botocore#1.34.51 ua/2.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        ];

        // Deterministic PRNG (xorshift64) for realistic high-entropy UUIDs, hashes, IPs, ports.
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for i in 0..N {
            let r1 = next_u64();
            let r2 = next_u64();
            let r3 = next_u64();
            let r4 = next_u64();
            let sec = i % 60;
            let min = (i / 60) % 60;
            let hr = 10 + (i / 3600) % 12;

            match i % 4 {
                0 => {
                    // Sysmon Process Create JSON
                    let host = hosts[(r1 as usize) % hosts.len()].to_string();
                    let user = format!("CORP\\{}", users[(r2 as usize) % users.len()].split('@').next().unwrap());
                    let uid = format!(
                        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
                        (r1 >> 32) as u32,
                        (r1 >> 16) as u16,
                        (r1 & 0x0FFF) as u16,
                        (r2 >> 48) as u16 & 0x0FFF,
                        r2 & 0xFFFF_FFFF_FFFF
                    );
                    let pid = format!("{}", 2000 + (r3 % 60000));
                    let cmd = format!(
                        r#"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoP -NonI -Command "Get-Process -Id {pid}; Write-Host 'job-{:08x}'""#,
                        (r3 >> 16) as u32
                    );
                    let sha = format!("{:016x}{:016x}{:016x}{:016x}", r1, r2, r3, r4);
                    let raw = format!(
                        r#"{{"EventID":1,"Version":5,"Level":4,"Channel":"Microsoft-Windows-Sysmon/Operational","UtcTime":"2026-05-01 {:02}:{:02}:{:02}.{:03}","ProcessGuid":"{{{}}}","ProcessId":{pid},"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"{}","CurrentDirectory":"C:\\Windows\\System32\\","User":"{}","LogonGuid":"{{11111111-2222-3333-4444-555555555555}}","IntegrityLevel":"High","Hashes":"{}","ParentProcessId":1024,"ParentImage":"C:\\Windows\\System32\\services.exe","Computer":"{host}"}}"#,
                        hr,
                        min,
                        sec,
                        i % 1000,
                        uid.to_ascii_uppercase(),
                        cmd.replace('\\', "\\\\").replace('"', "\\\""),
                        user.replace('\\', "\\\\"),
                        sha.to_ascii_uppercase(),
                    );
                    json_raw.push(Some(raw));
                    j_host.push(Some(host));
                    j_ip.push(None);
                    j_user.push(Some(user));
                    j_uid.push(Some(uid));
                    j_cmd.push(Some(cmd));
                    j_hash.push(Some(sha));
                    j_op.push(None);
                    j_pid.push(Some(pid));
                    j_ua.push(None);
                }
                1 => {
                    // Azure / Entra Sign-In JSON with `uniqueTokenIdentifier == base64(id)`!
                    let uid = format!(
                        "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
                        (r1 >> 32) as u32,
                        (r1 >> 16) as u16,
                        (r1 & 0x0FFF) as u16,
                        (r2 >> 48) as u16 & 0x0FFF,
                        r2 & 0xFFFF_FFFF_FFFF
                    );
                    let tok = b64_std(&uid);
                    let ip = format!(
                        "{}.{}.{}.{}",
                        10 + (r3 % 200),
                        (r3 >> 8) % 256,
                        (r3 >> 16) % 256,
                        1 + ((r3 >> 24) % 254)
                    );
                    let user = users[(r2 as usize) % users.len()].to_string();
                    let ua = uas[(r4 as usize) % uas.len()].to_string();
                    let raw = format!(
                        r#"{{"id":"{uid}","uniqueTokenIdentifier":"{tok}","createdDateTime":"2026-05-01T{:02}:{:02}:{:02}.{:03}Z","userDisplayName":"Corp User","userPrincipalName":"{user}","appDisplayName":"Microsoft 365 Exchange Online","ipAddress":"{ip}","clientAppUsed":"Browser","userAgent":"{ua}","correlationId":"{uid}","conditionalAccessStatus":"success","isInteractive":true,"riskState":"none","status":{{"errorCode":0,"failureReason":null,"additionalDetails":"MFA requirement satisfied by claim in the token"}}}}"#,
                        hr,
                        min,
                        sec,
                        i % 1000,
                    );
                    json_raw.push(Some(raw));
                    j_host.push(None);
                    j_ip.push(Some(ip));
                    j_user.push(Some(user));
                    j_uid.push(Some(uid));
                    j_cmd.push(None);
                    j_hash.push(None);
                    j_op.push(Some("Microsoft 365 Exchange Online".into()));
                    j_pid.push(None);
                    j_ua.push(Some(ua));
                }
                2 => {
                    // AWS CloudTrail JSON
                    let uid = format!(
                        "{:08x}-{:04x}-4{:03x}-9{:03x}-{:012x}",
                        (r1 >> 32) as u32,
                        (r1 >> 16) as u16,
                        (r1 & 0x0FFF) as u16,
                        (r2 >> 48) as u16 & 0x0FFF,
                        r2 & 0xFFFF_FFFF_FFFF
                    );
                    let ip = format!(
                        "198.51.{}.{}",
                        (r3 & 0xFF),
                        1 + ((r3 >> 8) % 254)
                    );
                    let user = users[(r2 as usize) % users.len()].to_string();
                    let op = ops[(r4 as usize) % ops.len()].to_string();
                    let ua = uas[(r4 as usize) % uas.len()].to_string();
                    let raw = format!(
                        r#"{{"eventVersion":"1.09","userIdentity":{{"type":"AssumedRole","principalId":"AROAJ{:012X}:{user}","arn":"arn:aws:sts::123456789012:assumed-role/prod-ops/{user}","accountId":"123456789012","userName":"{user}"}},"eventTime":"2026-05-01T{:02}:{:02}:{:02}Z","eventSource":"s3.amazonaws.com","eventName":"{op}","awsRegion":"us-east-1","sourceIPAddress":"{ip}","userAgent":"{ua}","requestID":"{uid}","eventID":"{uid}","readOnly":true,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"123456789012","tlsDetails":{{"tlsVersion":"TLSv1.3","cipherSuite":"TLS_AES_128_GCM_SHA256"}}}}"#,
                        r3 & 0xFFFF_FFFF_FFFF,
                        hr,
                        min,
                        sec,
                    );
                    json_raw.push(Some(raw));
                    j_host.push(None);
                    j_ip.push(Some(ip));
                    j_user.push(Some(user));
                    j_uid.push(Some(uid));
                    j_cmd.push(None);
                    j_hash.push(None);
                    j_op.push(Some(op));
                    j_pid.push(None);
                    j_ua.push(Some(ua));
                }
                _ => {
                    // Kubernetes Audit JSON
                    let uid = format!(
                        "{:08x}-{:04x}-4{:03x}-b{:03x}-{:012x}",
                        (r1 >> 32) as u32,
                        (r1 >> 16) as u16,
                        (r1 & 0x0FFF) as u16,
                        (r2 >> 48) as u16 & 0x0FFF,
                        r2 & 0xFFFF_FFFF_FFFF
                    );
                    let ip = format!("10.244.{}.{}", (r3 & 0x3F), 1 + ((r3 >> 8) % 254));
                    let user = format!("system:serviceaccount:prod:svc-{}", (r2 % 8));
                    let op = if r4 % 2 == 0 { "get" } else { "list" }.to_string();
                    let ua = "kube-controller-manager/v1.31.2 (linux/amd64)".to_string();
                    let raw = format!(
                        r#"{{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"{uid}","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod/pods","verb":"{op}","user":{{"username":"{user}","groups":["system:serviceaccounts","system:authenticated"]}},"sourceIPs":["{ip}"],"userAgent":"{ua}","objectRef":{{"resource":"pods","namespace":"prod","apiVersion":"v1"}},"responseStatus":{{"metadata":{{}},"code":200}},"requestReceivedTimestamp":"2026-05-01T{:02}:{:02}:{:02}.{:06}Z","stageTimestamp":"2026-05-01T{:02}:{:02}:{:02}.{:06}Z"}}"#,
                        hr,
                        min,
                        sec,
                        (i * 123) % 1_000_000,
                        hr,
                        min,
                        sec,
                        (i * 123 + 45) % 1_000_000,
                    );
                    json_raw.push(Some(raw));
                    j_host.push(None);
                    j_ip.push(Some(ip));
                    j_user.push(Some(user));
                    j_uid.push(Some(uid));
                    j_cmd.push(None);
                    j_hash.push(None);
                    j_op.push(Some(op));
                    j_pid.push(None);
                    j_ua.push(Some(ua));
                }
            }
        }

        let mut j_lookup = ColumnTableLookup::new();
        j_lookup
            .add_column("device.hostname", j_host)
            .add_column("src_endpoint.ip", j_ip)
            .add_column("actor.user.name", j_user)
            .add_column("metadata.uid", j_uid)
            .add_column("process.cmd_line", j_cmd)
            .add_column("process.file.hashes.sha256", j_hash)
            .add_column("api.operation", j_op)
            .add_column("process.pid", j_pid)
            .add_column("http_request.user_agent", j_ua);

        let j_refs: Vec<Option<&str>> = json_raw.iter().map(|o| o.as_deref()).collect();
        let (j_plain_bytes, _) = encode_plain_zstd_strings(&j_refs, cfg.zstd_level).unwrap();

        let t0 = Instant::now();
        let j_outcome = encode_stripe(&j_refs, &j_lookup, &cfg).unwrap();
        let j_enc_dur = t0.elapsed();
        let j_enc = match j_outcome {
            EncodeOutcome::SkeletonRef(e) => e,
            EncodeOutcome::FallbackPlain { .. } => {
                panic!("expected SkeletonRefZstd to crush 8,192 JSON rows vs plain Zstd-9")
            }
        };

        let j_proj = j_lookup.project(&j_enc.col_ref_table).unwrap();
        let t1 = Instant::now();
        let j_dec = decode_stripe(&j_enc.bytes, &j_proj).unwrap();
        let j_dec_dur = t1.elapsed();
        assert_eq!(rows_sha256(&j_refs), rows_sha256_owned(&j_dec));

        let j_raw_bytes = j_enc.stats.raw_input_bytes;
        let j_gain_vs_plain = j_plain_bytes.len() as f64 / j_enc.bytes.len() as f64;
        let j_enc_mb_s = (j_raw_bytes as f64 / 1_048_576.0) / j_enc_dur.as_secs_f64();
        let j_dec_mb_s = (j_raw_bytes as f64 / 1_048_576.0) / j_dec_dur.as_secs_f64();
        let j_dec_us_row = (j_dec_dur.as_secs_f64() * 1_000_000.0) / N as f64;

        println!(
            "[BENCH JSON 8192] raw={} B | plain_zstd9={} B | skeleton_ref9={} B | gain_vs_zstd9={:.2}x | raw_ratio={:.2}x | col_refs={} | enc={:.1} MB/s | dec={:.1} MB/s ({:.2} us/row)",
            j_raw_bytes,
            j_plain_bytes.len(),
            j_enc.bytes.len(),
            j_gain_vs_plain,
            j_raw_bytes as f64 / j_enc.bytes.len() as f64,
            j_enc.col_ref_table.len(),
            j_enc_mb_s,
            j_dec_mb_s,
            j_dec_us_row,
        );

        assert!(
            j_gain_vs_plain >= 2.0,
            "JSON 8192 gain vs plain Zstd-9 ({j_gain_vs_plain:.2}x) must be >= 2.0x"
        );
        assert!(
            j_dec_us_row < 100.0,
            "JSON 8192 decode latency ({j_dec_us_row:.2} us/row) must be < 100 us/row"
        );

        // ---------------------------------------------------------------------
        // Corpus 2: 8,192-row realistic Non-JSON SIEM stripe (Syslog + auditd + WinSec XML + CEF)
        // ---------------------------------------------------------------------
        let mut nj_raw: Vec<Option<String>> = Vec::with_capacity(N);
        let mut nj_host = Vec::with_capacity(N);
        let mut nj_ip = Vec::with_capacity(N);
        let mut nj_dst_ip = Vec::with_capacity(N);
        let mut nj_user = Vec::with_capacity(N);
        let mut nj_pid = Vec::with_capacity(N);
        let mut nj_msg = Vec::with_capacity(N);

        for i in 0..N {
            let r1 = next_u64();
            let r2 = next_u64();
            let sec = i % 60;
            let min = (i / 60) % 60;
            let hr = 10 + (i / 3600) % 12;
            let host = hosts[(r1 as usize) % hosts.len()].to_string();
            let src_ip = format!(
                "10.{}.{}.{}",
                (r1 >> 8) % 256,
                (r1 >> 16) % 256,
                1 + ((r1 >> 24) % 254)
            );
            let dst_ip = format!(
                "198.51.{}.{}",
                (r2 & 0xFF),
                1 + ((r2 >> 8) % 254)
            );
            let user = users[(r2 as usize) % users.len()]
                .split('@')
                .next()
                .unwrap()
                .to_string();
            let pid = format!("{}", 4000 + (i % 20000));

            match i % 4 {
                0 => {
                    // RFC3164 Syslog with suffix matching `message`!
                    let msg = format!(
                        "Failed password for invalid user {user} from {src_ip} port {} ssh2 [preauth sess={:08x}]",
                        30000 + (r2 % 30000),
                        (r1 >> 32) as u32
                    );
                    let raw = format!(
                        "<134>May  1 {:02}:{:02}:{:02} {host} sshd[{pid}]: {msg}",
                        hr, min, sec
                    );
                    nj_raw.push(Some(raw));
                    nj_host.push(Some(host));
                    nj_ip.push(Some(src_ip));
                    nj_dst_ip.push(None);
                    nj_user.push(Some(user));
                    nj_pid.push(Some(pid));
                    nj_msg.push(Some(msg));
                }
                1 => {
                    // Linux auditd SYSCALL
                    let raw = format!(
                        "type=SYSCALL msg=audit(174610{:04}.{:03}:{}): arch=c000003e syscall=59 success=yes exit=0 a0=55f8{:08x} a1=55f8{:08x} a2=7ffd{:08x} a3=8 items=2 ppid=1024 pid={pid} auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=42 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"exec_net\"",
                        2000 + (i / 10),
                        (i * 37) % 1000,
                        50000 + i,
                        (r1 & 0xFFFF_FFFF) as u32,
                        (r2 & 0xFFFF_FFFF) as u32,
                        ((r1 >> 32) & 0xFFFF_FFFF) as u32,
                    );
                    nj_raw.push(Some(raw));
                    nj_host.push(None);
                    nj_ip.push(None);
                    nj_dst_ip.push(None);
                    nj_user.push(None);
                    nj_pid.push(Some(pid));
                    nj_msg.push(None);
                }
                2 => {
                    // Windows Event XML
                    let raw = format!(
                        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/><EventID>4625</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><TimeCreated SystemTime=\"2026-05-01T{:02}:{:02}:{:02}.{:07}Z\"/><EventRecordID>{}</EventRecordID><Channel>Security</Channel><Computer>{host}</Computer></System><EventData><Data Name=\"TargetUserName\">{user}</Data><Data Name=\"TargetDomainName\">CORP</Data><Data Name=\"Status\">0xc000006d</Data><Data Name=\"LogonType\">3</Data><Data Name=\"IpAddress\">{src_ip}</Data><Data Name=\"IpPort\">{}</Data></EventData></Event>",
                        hr,
                        min,
                        sec,
                        (i * 997) % 10_000_000,
                        1_000_000 + i,
                        40000 + (r2 % 20000),
                    );
                    nj_raw.push(Some(raw));
                    nj_host.push(Some(host));
                    nj_ip.push(Some(src_ip));
                    nj_dst_ip.push(None);
                    nj_user.push(Some(user));
                    nj_pid.push(None);
                    nj_msg.push(None);
                }
                _ => {
                    // CEF Firewall Log
                    let raw = format!(
                        "CEF:0|Palo Alto Networks|PAN-OS|11.1|TRAFFIC|end|3|rt=May 01 2026 {:02}:{:02}:{:02} src={src_ip} dst={dst_ip} spt={} dpt=443 proto=TCP act=allow in={} out={} dvchost={host} suser={user} cs1Label=Rule cs1=allow-https",
                        hr,
                        min,
                        sec,
                        30000 + (r1 % 30000),
                        500 + (r2 % 50000),
                        1000 + ((r2 >> 16) % 100000),
                    );
                    nj_raw.push(Some(raw));
                    nj_host.push(Some(host));
                    nj_ip.push(Some(src_ip));
                    nj_dst_ip.push(Some(dst_ip));
                    nj_user.push(Some(user));
                    nj_pid.push(None);
                    nj_msg.push(None);
                }
            }
        }

        let mut nj_lookup = ColumnTableLookup::new();
        nj_lookup
            .add_column("device.hostname", nj_host)
            .add_column("src_endpoint.ip", nj_ip)
            .add_column("dst_endpoint.ip", nj_dst_ip)
            .add_column("actor.user.name", nj_user)
            .add_column("process.pid", nj_pid)
            .add_column("message", nj_msg);

        let nj_refs: Vec<Option<&str>> = nj_raw.iter().map(|o| o.as_deref()).collect();
        let (nj_plain_bytes, _) = encode_plain_zstd_strings(&nj_refs, cfg.zstd_level).unwrap();

        let t2 = Instant::now();
        let nj_outcome = encode_stripe(&nj_refs, &nj_lookup, &cfg).unwrap();
        let nj_enc_dur = t2.elapsed();
        let nj_enc = match nj_outcome {
            EncodeOutcome::SkeletonRef(e) => e,
            EncodeOutcome::FallbackPlain { .. } => {
                panic!("expected SkeletonRefZstd to crush 8,192 non-JSON rows vs plain Zstd-9")
            }
        };

        let nj_proj = nj_lookup.project(&nj_enc.col_ref_table).unwrap();
        let t3 = Instant::now();
        let nj_dec = decode_stripe(&nj_enc.bytes, &nj_proj).unwrap();
        let nj_dec_dur = t3.elapsed();
        assert_eq!(rows_sha256(&nj_refs), rows_sha256_owned(&nj_dec));

        let nj_raw_bytes = nj_enc.stats.raw_input_bytes;
        let nj_gain_vs_plain = nj_plain_bytes.len() as f64 / nj_enc.bytes.len() as f64;
        let nj_enc_mb_s = (nj_raw_bytes as f64 / 1_048_576.0) / nj_enc_dur.as_secs_f64();
        let nj_dec_mb_s = (nj_raw_bytes as f64 / 1_048_576.0) / nj_dec_dur.as_secs_f64();
        let nj_dec_us_row = (nj_dec_dur.as_secs_f64() * 1_000_000.0) / N as f64;

        println!(
            "[BENCH NON-JSON 8192] raw={} B | plain_zstd9={} B | skeleton_ref9={} B | gain_vs_zstd9={:.2}x | raw_ratio={:.2}x | col_refs={} | enc={:.1} MB/s | dec={:.1} MB/s ({:.2} us/row)",
            nj_raw_bytes,
            nj_plain_bytes.len(),
            nj_enc.bytes.len(),
            nj_gain_vs_plain,
            nj_raw_bytes as f64 / nj_enc.bytes.len() as f64,
            nj_enc.col_ref_table.len(),
            nj_enc_mb_s,
            nj_dec_mb_s,
            nj_dec_us_row,
        );

        assert!(
            nj_gain_vs_plain >= 2.0,
            "Non-JSON 8192 gain vs plain Zstd-9 ({nj_gain_vs_plain:.2}x) must be >= 2.0x"
        );
        assert!(
            nj_dec_us_row < 100.0,
            "Non-JSON 8192 decode latency ({nj_dec_us_row:.2} us/row) must be < 100 us/row"
        );
    }

    #[test]
    fn test_multibyte_utf8_prefix_suffix_cold_level19_and_anti_amplification_cap() {
        // Multi-byte UTF-8 strings whose shared bytes diverge mid-codepoint (tests char-boundary
        // snapping in common_prefix_suffix) + non-JSON backslash followed by emoji + cold level 19.
        let rows_owned: Vec<Option<String>> = vec![
            Some(r#"{"msg":"🔥日本語-001-🚀","tag":"αβγ-1"}"#.into()),
            Some(r#"{"msg":"🔥日本語-002-🚀","tag":"αβδ-2"}"#.into()),
            Some(r#"{"msg":"🔥日本A-003-🚀","tag":"αβε-3"}"#.into()),
            Some(r#"{"msg":"🔥日本B-004-🚀","tag":"αβζ-4"}"#.into()),
            Some("kv msg=\"foo\\🔥bar\" id=1001".into()),
            Some("kv msg=\"baz\\🚀qux\" id=1002".into()),
        ];
        let rows: Vec<Option<&str>> = rows_owned.iter().map(|o| o.as_deref()).collect();
        let cold_cfg = SkeletonRefConfig {
            race_against_plain: false,
            ..SkeletonRefConfig::cold_default()
        };
        let enc = assert_full_round_trip(&rows, &EmptyColRefLookup, &cold_cfg);

        // Verify `peek_col_ref_table` and top-level `decode_row`.
        assert_eq!(peek_col_ref_table(&enc.bytes).unwrap(), enc.col_ref_table);
        assert_eq!(
            decode_row(&enc.bytes, 4, &EmptyColRefLookup).unwrap().as_deref(),
            rows[4]
        );

        // Verify anti-amplification cap cleanly rejects when total decoded output exceeds ceiling.
        let prep = PreparedSkeletonRef::open(&enc.bytes).unwrap();
        assert!(prep.decode_all_with_cap(&EmptyColRefLookup, 32).is_err());

        // Verify anonymous positional ColRefLookup (column_path -> None) works seamlessly on decode.
        struct PositionalLookup(Vec<Vec<Option<String>>>);
        impl ColRefLookup for PositionalLookup {
            fn column_count(&self) -> usize {
                self.0.len()
            }
            fn column_path(&self, _col_idx: usize) -> Option<&str> {
                None
            }
            fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str> {
                self.0.get(col_idx)?.get(row_idx)?.as_deref()
            }
        }
        let mut named = ColumnTableLookup::new();
        named.add_present_column(
            "device.hostname",
            vec!["h-01.corp".into(), "h-02.corp".into(), "h-03.corp".into()],
        );
        let jrows = vec![
            Some(r#"{"host":"h-01.corp","n":1}"#),
            Some(r#"{"host":"h-02.corp","n":2}"#),
            Some(r#"{"host":"h-03.corp","n":3}"#),
        ];
        let jenc = encode_stripe_forced(&jrows, &named, &forced_cfg()).unwrap();
        assert_eq!(jenc.col_ref_table.paths, vec!["device.hostname"]);
        let pos = PositionalLookup(vec![vec![
            Some("h-01.corp".into()),
            Some("h-02.corp".into()),
            Some("h-03.corp".into()),
        ]]);
        verify_round_trip_sha256(&jrows, &jenc.bytes, &pos).unwrap();
    }

    fn wrap_test_envelope(inner: &[u8], compress: bool) -> Vec<u8> {
        let (flags, payload) = if compress {
            let comp = zstd_pool::compress(inner, 6).unwrap();
            (FLAG_ZSTD_COMPRESSED, comp)
        } else {
            (0u8, inner.to_vec())
        };
        let mut env = Vec::with_capacity(SKELETON_REF_HEADER_LEN + payload.len());
        env.extend_from_slice(&SKELETON_REF_MAGIC);
        env.push(SKELETON_REF_FORMAT_VERSION);
        env.push(flags);
        env.extend_from_slice(&0u16.to_le_bytes());
        env.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        let csum = compute_envelope_checksum(&env[0..12], &payload);
        env.extend_from_slice(&csum.to_le_bytes());
        env.extend_from_slice(&payload);
        env
    }

    /// P0-1 regression:
    /// 1. <250-byte `SKR1` blobs chaining 40 `IntraSlotRef(JsonQuote)` slots (>1.5 TiB) or 60
    ///    `IntraSlotRef(JsonQuotedBase64OfUnquoted)` slots are rejected immediately via
    ///    `MAX_INTRA_TRANSFORM_CHAIN_DEPTH` in `open()` (and top-level `decode_row`/`decode_stripe`)
    ///    with zero allocation.
    /// 2. A valid depth-1 parallel multiplicative bomb (1 `Constant(64 KiB)` of `"` referenced by
    ///    512 parallel `IntraSlotRef(0, JsonQuote)` slots = ~64 MiB in 1 row) passes `open()` and
    ///    is rejected mid-row BEFORE over-allocating by `ByteBudget` in BOTH `decode_row(0)`
    ///    (`MAX_SINGLE_ROW_DECODE_BYTES`) AND `decode_all_with_cap`!
    #[test]
    fn test_p0_1_single_row_intraslot_oom_bomb_rejected_before_alloc() {
        // 1. 40-hop exponential IntraSlotRef(JsonQuote) bomb -> rejected immediately in < 5ms!
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner); // 1 row
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner); // 0 col_refs
        write_varint_u32(1, &mut inner); // 1 template
        inner.push(TemplateKind::JsonSkeleton as u8);
        let hops = 40usize;
        write_varint_u32(hops as u32, &mut inner);
        for _ in 0..hops {
            inner.push(SKEL_SLOT_MARKER);
        }
        inner.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner); // template 0
        inner.push(LEAF_CONSTANT);
        write_varint_u32(4, &mut inner);
        inner.extend_from_slice(b"\"\"\"\"");
        for s in 1..hops {
            inner.push(LEAF_INTRA_REF);
            write_varint_u32((s - 1) as u32, &mut inner);
            inner.push(IntraTransform::JsonQuote as u8);
            inner.push(1u8); // all_hit
        }
        let bomb = wrap_test_envelope(&inner, false);
        assert!(bomb.len() < 250, "bomb blob should be tiny, got {} B", bomb.len());

        let t0 = Instant::now();
        assert!(matches!(
            decode_row(&bomb, 0, &EmptyColRefLookup),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_stripe(&bomb, &EmptyColRefLookup),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(
            t0.elapsed().as_secs_f64() < 0.25,
            "40-hop exponential OOM bomb must fail in milliseconds, took {:?}",
            t0.elapsed()
        );

        // 2. 60-hop IntraSlotRef(JsonQuotedBase64OfUnquoted) bomb -> rejected immediately!
        let mut inner2 = Vec::new();
        write_varint_u32(1, &mut inner2);
        inner2.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner2);
        write_varint_u32(1, &mut inner2);
        inner2.push(TemplateKind::JsonSkeleton as u8);
        let b64_hops = 60usize;
        write_varint_u32(b64_hops as u32, &mut inner2);
        for _ in 0..b64_hops {
            inner2.push(SKEL_SLOT_MARKER);
        }
        inner2.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner2);
        inner2.push(LEAF_CONSTANT);
        let seed = format!("\"{}\"", "A".repeat(256));
        write_varint_u32(seed.len() as u32, &mut inner2);
        inner2.extend_from_slice(seed.as_bytes());
        for s in 1..b64_hops {
            inner2.push(LEAF_INTRA_REF);
            write_varint_u32((s - 1) as u32, &mut inner2);
            inner2.push(IntraTransform::JsonQuotedBase64OfUnquoted as u8);
            inner2.push(1u8);
        }
        let bomb2 = wrap_test_envelope(&inner2, false);
        assert!(matches!(
            decode_row(&bomb2, 0, &EmptyColRefLookup),
            Err(StorageError::Corrupt { .. })
        ));

        // 3. Valid depth-1 parallel multiplicative bomb (passes `open()`, 512 parallel copies of
        //    64 KiB quoted -> ~64 MiB in 1 row > MAX_SINGLE_ROW_DECODE_BYTES = 32 MiB) MUST fail
        //    fast mid-row via `ByteBudget` in BOTH `decode_row(0)` and `decode_all_with_cap`!
        let mut inner3 = Vec::new();
        write_varint_u32(1, &mut inner3);
        inner3.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner3);
        write_varint_u32(1, &mut inner3);
        inner3.push(TemplateKind::JsonSkeleton as u8);
        let parallel_slots = 512usize;
        write_varint_u32(parallel_slots as u32, &mut inner3);
        inner3.resize(inner3.len() + parallel_slots, SKEL_SLOT_MARKER);
        inner3.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner3);
        inner3.push(LEAF_CONSTANT);
        let block = "\"".repeat(64 * 1024);
        write_varint_u32(block.len() as u32, &mut inner3);
        inner3.extend_from_slice(block.as_bytes());
        for _ in 1..parallel_slots {
            inner3.push(LEAF_INTRA_REF);
            write_varint_u32(0, &mut inner3); // depth 1 (valid!)
            inner3.push(IntraTransform::JsonQuote as u8);
            inner3.push(1u8);
        }
        let bomb3 = wrap_test_envelope(&inner3, true);
        let prep3 = PreparedSkeletonRef::open(&bomb3).expect("depth-1 blob opens cleanly");
        let t1 = Instant::now();
        assert!(matches!(
            prep3.decode_row(0, &EmptyColRefLookup),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            prep3.decode_all(&EmptyColRefLookup),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            prep3.decode_row_with_cap(0, &EmptyColRefLookup, 128 * 1024),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            prep3.decode_all_with_cap(&EmptyColRefLookup, 128 * 1024),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(
            t1.elapsed().as_secs_f64() < 2.0,
            "parallel depth-1 multiplicative bomb must fail fast, took {:?}",
            t1.elapsed()
        );
    }

    /// P1-1 regression: `encode_plain_zstd_strings` & `EncodeOutcome::FallbackPlain` MUST be
    /// byte-for-byte wire-compatible with `writer.rs::decode_plain_strings` AND
    /// `writer.rs::decode_plain_single_row` across all presence modes!
    #[test]
    fn test_p1_1_plain_zstd_strings_wire_compat_with_writer_rs() {
        use crate::storage::dremel::ColumnValues;
        use crate::storage::writer::{decode_plain_single_row, decode_plain_strings};

        let cases: Vec<Vec<Option<&str>>> = vec![
            vec![],
            vec![None, None, None],
            vec![Some("alpha"), Some("beta"), Some("")],
            vec![None, Some("one"), None, Some(""), Some("🔥utf8"), None],
        ];

        for rows in &cases {
            let (compressed, uncomp_len) = encode_plain_zstd_strings(rows, 6).unwrap();
            let raw = zstd_decompress_bounded(&compressed, uncomp_len as usize).unwrap();
            let (col_data, dedup_bm) = decode_plain_strings(&raw).unwrap();
            assert!(dedup_bm.is_none());
            assert_eq!(col_data.presence.len, rows.len());
            let ColumnValues::String(decoded_vals) = col_data.values else {
                panic!("expected ColumnValues::String");
            };
            assert_eq!(decoded_vals.len(), rows.len());
            for (i, expected) in rows.iter().enumerate() {
                assert_eq!(col_data.presence.get(i), expected.is_some());
                assert_eq!(decoded_vals[i].as_str(), expected.unwrap_or(""));
                let (single, dedup_bit) = decode_plain_single_row(&raw, i).unwrap();
                assert!(!dedup_bit);
                assert_eq!(single.as_deref(), *expected);
            }
        }

        // Also verify `EncodeOutcome::FallbackPlain` decodes directly via `writer.rs`!
        let tiny_rows = vec![Some("x9!kQ"), None, Some("w7#nL")];
        match encode_stripe(&tiny_rows, &EmptyColRefLookup, &SkeletonRefConfig::l2_default())
            .unwrap()
        {
            EncodeOutcome::FallbackPlain {
                plain_zstd_bytes,
                plain_uncompressed_len,
                ..
            } => {
                let raw =
                    zstd_decompress_bounded(&plain_zstd_bytes, plain_uncompressed_len as usize)
                        .unwrap();
                let (col_data, _) = decode_plain_strings(&raw).unwrap();
                let ColumnValues::String(vals) = col_data.values else {
                    panic!("expected ColumnValues::String");
                };
                assert_eq!(vals, vec!["x9!kQ", "", "w7#nL"]);
                assert!(col_data.presence.get(0));
                assert!(!col_data.presence.get(1));
                assert!(col_data.presence.get(2));
                assert_eq!(
                    decode_plain_single_row(&raw, 0).unwrap().0.as_deref(),
                    Some("x9!kQ")
                );
                assert_eq!(decode_plain_single_row(&raw, 1).unwrap().0, None);
                assert_eq!(
                    decode_plain_single_row(&raw, 2).unwrap().0.as_deref(),
                    Some("w7#nL")
                );
            }
            EncodeOutcome::SkeletonRef(_) => {
                panic!("expected tiny incompressible rows to select FallbackPlain")
            }
        }
    }

    /// P1-2 regression: adversarial `>` and `\"` runs in Mode B MUST execute in strictly O(N) time
    /// (milliseconds, zero quadratic blowup) and round-trip SHA-256 byte-exact.
    #[test]
    fn test_p1_2_mode_b_linear_time_no_quadratic_dos() {
        let gt_bomb = format!("{}{}", ">".repeat(65_536), "a".repeat(200_000));
        let quote_bomb = format!("{}{}", "\\\"".repeat(32_768), "a".repeat(200_000));
        let alt_gt = ">a".repeat(40_000);
        let rows = vec![
            Some(gt_bomb.as_str()),
            Some(quote_bomb.as_str()),
            Some(alt_gt.as_str()),
        ];

        let cfg = SkeletonRefConfig {
            zstd_level: 1,
            race_against_plain: false,
            ..SkeletonRefConfig::l2_default()
        };
        let t0 = Instant::now();
        let enc = assert_full_round_trip(&rows, &EmptyColRefLookup, &cfg);
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "Mode B linear-time DoS regression took too long: {elapsed:?}"
        );
        assert!(enc.stats.present_rows == 3);
    }

    /// P1-3 regression: `estimate_worst_case_encoder_scratch_bytes` honestly bounds peak scratch
    /// memory (slot slices + template cap + body/envelope/race) instead of underestimating 10x-40x.
    #[test]
    fn test_p1_3_encoder_scratch_budget_honest_bounds() {
        let l2 = SkeletonRefConfig::l2_default();
        let est_l2 = estimate_worst_case_encoder_scratch_bytes(8_192, &l2);
        // Must at least cover 8192 * 512 * 16 (64 MiB slot slices) + 64 MiB body = 128 MiB,
        // and race_against_plain adds up to 3 * 64 MiB = 192 MiB.
        assert!(
            est_l2 >= 192 * 1024 * 1024,
            "l2 worst-case scratch estimate {est_l2} must honestly bound peak allocations"
        );
        let no_race = SkeletonRefConfig {
            race_against_plain: false,
            ..l2
        };
        let est_no_race = estimate_worst_case_encoder_scratch_bytes(8_192, &no_race);
        assert!(est_no_race >= 128 * 1024 * 1024);
        assert!(est_l2 >= est_no_race);
    }

    /// P1-4 regression: tiny Zstd-compressed `SKR1` blob expanding 1-byte `LEAF_DELTA_I64` varints
    /// into >100 MiB of `Vec<i64>` metadata MUST be rejected inside `PreparedSkeletonRef::open()`!
    #[test]
    fn test_p1_4_open_metadata_ram_amplification_bomb_rejected() {
        // 1 template × 200 slots × 65,536 zero rows = ~13.1 MiB uncompressed (compresses to < 5 KiB!),
        // but would allocate 200 * 65,536 * 8 = 104.85 MiB of `Vec<i64>` (> 64 MiB MAX_OPEN_METADATA_BYTES)!
        let rows_n = 65_536u32;
        let slots_n = 200usize;
        let mut inner = Vec::with_capacity((rows_n as usize) * slots_n + 1024);
        write_varint_u32(rows_n, &mut inner);
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner); // 0 col_refs
        write_varint_u32(1, &mut inner); // 1 template
        inner.push(TemplateKind::JsonSkeleton as u8);
        write_varint_u32(slots_n as u32, &mut inner);
        inner.resize(inner.len() + slots_n, SKEL_SLOT_MARKER);
        inner.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner);
        for _ in 0..slots_n {
            inner.push(LEAF_DELTA_I64);
            inner.push(0); // unquoted
            inner.push(1); // delta mode
            inner.resize(inner.len() + rows_n as usize, 0u8); // 0-delta varint = 1 byte each
        }
        let compressed_bomb = wrap_test_envelope(&inner, true);
        assert!(
            compressed_bomb.len() < 16 * 1024,
            "expected tiny compressed metadata bomb, got {} B",
            compressed_bomb.len()
        );
        let err = PreparedSkeletonRef::open(&compressed_bomb).unwrap_err();
        assert!(
            err.to_string().contains("open metadata exceeded safety cap"),
            "expected metadata cap rejection, got: {err}"
        );

        // Also test tight `open_with_metadata_cap` on a tiny valid blob.
        let valid = encode_stripe_forced(
            &[Some(r#"{"a":1}"#), Some(r#"{"a":2}"#)],
            &EmptyColRefLookup,
            &forced_cfg(),
        )
        .unwrap();
        assert!(PreparedSkeletonRef::open_with_metadata_cap(&valid.bytes, 16).is_err());
    }

    /// P2-1 regression: asymmetric >64 MiB chunk cap in `encode_stripe` race — when plain
    /// `ZstdStrings` exceeds 64 MiB while `SkeletonRefZstd` fits cleanly inside 64 MiB,
    /// `encode_stripe` succeeds with `EncodeOutcome::SkeletonRef` instead of failing!
    #[test]
    fn test_p2_1_asymmetric_64mib_race_cap_handling() {
        // 1,040 rows × 65 KiB constant payload = ~66 MiB raw (> 64 MiB MAX_DECOMPRESSED_CHUNK_BYTES).
        // `encode_plain_zstd_strings` exceeds 64 MiB and returns Err, while `SkeletonRefZstd`
        // deduplicates the 65 KiB constant into ONE ~65 KiB body and succeeds cleanly!
        let big_payload = format!(r#"{{"payload":"{}"}}"#, "X".repeat(65 * 1024));
        let rows: Vec<Option<&str>> = vec![Some(big_payload.as_str()); 1_040];
        assert!(encode_plain_zstd_strings(&rows, 1).is_err());

        let cfg = SkeletonRefConfig {
            zstd_level: 1,
            race_against_plain: true,
            ..SkeletonRefConfig::l2_default()
        };
        let outcome = encode_stripe(&rows, &EmptyColRefLookup, &cfg).expect(
            "encode_stripe must keep SkeletonRefZstd when plain ZstdStrings exceeds 64 MiB cap",
        );
        match outcome {
            EncodeOutcome::SkeletonRef(enc) => {
                assert!(enc.bytes.len() < 4_096);
                verify_round_trip_sha256(&rows, &enc.bytes, &EmptyColRefLookup).unwrap();
            }
            EncodeOutcome::FallbackPlain { .. } => {
                panic!("plain ZstdStrings cannot fit >64 MiB here")
            }
        }
    }

    /// P2-2 regression: skip empty (`""`) and duplicate column paths on encode; reject duplicate
    /// column paths in `PreparedSkeletonRef::open()`.
    #[test]
    fn test_p2_2_empty_and_duplicate_col_paths_skipped_and_rejected() {
        let mut lookup = ColumnTableLookup::new();
        lookup
            .add_present_column("", vec!["empty-path-1".into(), "empty-path-2".into()])
            .add_present_column("device.hostname", vec!["host-01".into(), "host-02".into()])
            .add_present_column("device.hostname", vec!["alt-01".into(), "alt-02".into()]);

        let rows = vec![
            Some(r#"{"e":"empty-path-1","h1":"host-01","h2":"alt-01"}"#),
            Some(r#"{"e":"empty-path-2","h1":"host-02","h2":"alt-02"}"#),
        ];
        let enc = assert_full_round_trip(&rows, &lookup, &forced_cfg());
        assert!(!enc.col_ref_table.paths.iter().any(|p| p.is_empty()));
        assert_eq!(enc.col_ref_table.paths, vec!["device.hostname"]);

        // Crafted blob with duplicate col_ref paths MUST be rejected by `open()`.
        let mut inner = Vec::new();
        write_varint_u32(0, &mut inner);
        inner.push(PRESENCE_ALL_ABSENT);
        write_varint_u32(2, &mut inner); // 2 duplicate col_refs
        for _ in 0..2 {
            write_varint_u32(4, &mut inner);
            inner.extend_from_slice(b"host");
        }
        write_varint_u32(0, &mut inner);
        let dup_blob = wrap_test_envelope(&inner, false);
        let err = PreparedSkeletonRef::open(&dup_blob).unwrap_err();
        assert!(
            err.to_string().contains("duplicate col_ref path"),
            "expected duplicate col_ref path error, got: {err}"
        );
    }

    /// P2-3 regression: `ColRefTransform::JsonQuotedHtmlEscaped` MUST also match plain rows that
    /// contain no `<`/`>`/`&` so Go-escaped columns achieve `all_hit = 1` with zero residuals.
    #[test]
    fn test_p2_3_go_html_escaped_col_ref_matches_plain_rows_too() {
        let mut raw_owned = Vec::new();
        let mut vals = Vec::new();
        for i in 0..16 {
            let v = if i % 2 == 0 {
                format!("<a>item_{i}&ok</a>")
            } else {
                format!("plain_item_{i}")
            };
            let json_v = if i % 2 == 0 {
                format!(r#"\u003ca\u003eitem_{i}\u0026ok\u003c/a\u003e"#)
            } else {
                v.clone()
            };
            raw_owned.push(Some(format!(r#"{{"body":"{json_v}","seq":{i}}}"#)));
            vals.push(Some(v));
        }
        let mut lookup = ColumnTableLookup::new();
        lookup.add_column("message", vals);
        let rows: Vec<Option<&str>> = raw_owned.iter().map(|o| o.as_deref()).collect();

        let enc = assert_full_round_trip(&rows, &lookup, &forced_cfg());
        assert_eq!(enc.col_ref_table.paths, vec!["message"]);
        let prep = PreparedSkeletonRef::open(&enc.bytes).unwrap();
        // Verify slot 0 chose `ColRef { transform: JsonQuotedHtmlEscaped, hit_rank: None }` (100% all_hit!).
        match &prep.templates[0].slots[0] {
            DecodedLeafStream::ColRef {
                transform: ColRefTransform::JsonQuotedHtmlEscaped,
                hit_rank: None,
                residuals: None,
                ..
            } => {}
            other => panic!(
                "expected 100% all_hit JsonQuotedHtmlEscaped ColRef with zero residuals, got {other:?}"
            ),
        }
    }

    /// P2-5 regression: Mode B full-value clone enforces `max_slots == 0` / `max_tpl_bytes`,
    /// pre-copy template bounds reject huge keys immediately, and `LEAF_FIXED_WIDTH::parse`
    /// eagerly validates UTF-8 and `MAX_TRANSPOSE_WIDTH` inside `open()`.
    #[test]
    fn test_p2_5_full_clone_caps_precopy_bounds_and_eager_fixed_width_utf8() {
        // 1. Mode B full-value clone respects max_slots == 0 -> Mode C fallback, byte-exact!
        let mut lookup = ColumnTableLookup::new();
        lookup.add_present_column("message", vec!["hello world message".into()]);
        let rows = vec![Some("hello world message")];
        let zero_slots_cfg = SkeletonRefConfig {
            max_slots_per_template: 0,
            race_against_plain: false,
            ..SkeletonRefConfig::l2_default()
        };
        let enc = assert_full_round_trip(&rows, &lookup, &zero_slots_cfg);
        assert_eq!(enc.stats.mode_b_non_json_rows, 0);
        assert_eq!(enc.stats.mode_c_verbatim_rows, 1);

        // 2. Crafted `LEAF_FIXED_WIDTH` with invalid UTF-8 bytes rejected eagerly in `open()`
        //    (both non-transposed and transposed!).
        for transposed in [0u8, 1u8] {
            let mut inner = Vec::new();
            write_varint_u32(1, &mut inner); // 1 row
            inner.push(PRESENCE_ALL_PRESENT);
            write_varint_u32(0, &mut inner); // 0 col_refs
            write_varint_u32(1, &mut inner); // 1 template
            inner.push(TemplateKind::NonJsonTemplate as u8);
            write_varint_u32(1, &mut inner);
            inner.push(SKEL_SLOT_MARKER);
            inner.push(DISPATCH_UNIFORM);
            write_varint_u32(1, &mut inner);
            inner.push(LEAF_FIXED_WIDTH);
            inner.push(transposed);
            write_varint_u32(0, &mut inner); // prefix len
            write_varint_u32(0, &mut inner); // suffix len
            write_varint_u32(2, &mut inner); // fixed_len = 2
            inner.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8!
            let blob = wrap_test_envelope(&inner, false);
            assert!(
                PreparedSkeletonRef::open(&blob).is_err(),
                "invalid UTF-8 in LEAF_FIXED_WIDTH (transposed={transposed}) must fail in open()"
            );
        }

        // 3. Crafted `LEAF_FIXED_WIDTH` with transposed=1 and fixed_len > MAX_TRANSPOSE_WIDTH rejected in `open()`.
        let mut inner = Vec::new();
        write_varint_u32(1, &mut inner);
        inner.push(PRESENCE_ALL_PRESENT);
        write_varint_u32(0, &mut inner);
        write_varint_u32(1, &mut inner);
        inner.push(TemplateKind::NonJsonTemplate as u8);
        write_varint_u32(1, &mut inner);
        inner.push(SKEL_SLOT_MARKER);
        inner.push(DISPATCH_UNIFORM);
        write_varint_u32(1, &mut inner);
        inner.push(LEAF_FIXED_WIDTH);
        inner.push(1); // transposed
        write_varint_u32(0, &mut inner);
        write_varint_u32(0, &mut inner);
        write_varint_u32((MAX_TRANSPOSE_WIDTH + 1) as u32, &mut inner);
        inner.resize(inner.len() + MAX_TRANSPOSE_WIDTH + 1, b'a');
        let blob = wrap_test_envelope(&inner, false);
        assert!(PreparedSkeletonRef::open(&blob).is_err());
    }

    /// NAN-6535: Direct unit proof of `PreparedSkeletonRef::scan_keyword_rows_without_col_refs`
    /// and zero-alloc `decode_row_into` across ALL tricky encodings:
    /// - Static template literal / `Constant` / `Dict` / `PlainStrings` fast-path hits (0 ColRef, 0 fallback),
    /// - Guaranteed non-match chunks (0 ColRef, 0 fallback),
    /// - Adversarial boundary straddles (`lit -> slot`, `slot -> lit`, interior `:` / `=` literal),
    /// - JSON escape expansion counterexample (`"foo\nbar"` -> `JsonQuoted` contains `"nbar"`!),
    /// - Go HTML escape (`"a<b"` -> `JsonQuotedHtmlEscaped` contains `"u003c"` / `"cb"`!),
    /// - `Base64` `ColRef` & `IntraSlotRef` (O(1) prune when needle has non-Base64 char; fallback when Base64-compatible!),
    /// - Unicode case-folding (`\u{212A}` Kelvin sign `K` -> `k`, `\u{017F}` `ſ` -> `s`, `ß`),
    /// - Single-char needles, Multi-OR, Glob regex, and Mode C verbatim rows.
    #[test]
    fn nan_6535_skeleton_ref_prescan_and_decode_into_exhaustive() {
        let mut raw_rows: Vec<Option<String>> = Vec::new();
        let mut col_hosts: Vec<Option<String>> = Vec::new();
        let mut col_notes: Vec<Option<String>> = Vec::new();
        let mut col_ids: Vec<Option<String>> = Vec::new();
        let mut col_html: Vec<Option<String>> = Vec::new();

        for i in 0..120usize {
            let host = format!("prod-node-{:03}", i % 10);
            let id = format!("11112222-3333-4444-5555-{i:012x}");
            let note = if i == 17 {
                // Adversarial Theorem 1 counterexample: raw value has `\n` (NOT `"nbar"`),
                // but `JsonQuoted` escapes `\n` to `\\n` which DOES contain `"nbar"`!
                "foo\nbar_escaped_hit".to_string()
            } else if i == 19 {
                "quote\"inside\\backslash".to_string()
            } else {
                format!("clean-note-{i}")
            };
            let html = if i == 23 {
                "tag<bold>&ok".to_string()
            } else {
                format!("plain-{i}")
            };

            let mut b64_id = Vec::new();
            base64_encode_into(id.as_bytes(), true, &mut b64_id);
            let b64_str = String::from_utf8(b64_id).unwrap();

            let mut escaped_note = Vec::new();
            apply_col_ref_transform(ColRefTransform::JsonQuoted, &note, &mut escaped_note);
            let escaped_note_str = String::from_utf8(escaped_note).unwrap();

            let mut escaped_html = Vec::new();
            apply_col_ref_transform(
                ColRefTransform::JsonQuotedHtmlEscaped,
                &html,
                &mut escaped_html,
            );
            let escaped_html_str = String::from_utf8(escaped_html).unwrap();

            let bucket = if i % 3 == 0 {
                "corp-prod-artifacts"
            } else {
                "corp-staging-logs"
            };
            let extra = if i == 42 {
                "NANO_V2710_LOSSLESS_NEEDLE_SIG_98421_cold"
            } else if i == 55 {
                "kelvin_\u{212A}ey_long_\u{017F}tr_straße"
            } else {
                "ordinary_payload"
            };

            let raw = if i == 99 {
                // Mode C verbatim fallback (exceeds JSON depth cap 16)
                let open = "{\"a\":".repeat(20);
                let close = "}".repeat(20);
                format!("{open}\"verbatim_mode_c_hit_99\"{close}")
            } else if i == 100 {
                // Mode B non-JSON XML row
                format!(
                    "<Event><Data Name='TargetUserName'>svc-needle-{i}</Data><Data Name='Host'>{host}</Data></Event>"
                )
            } else {
                format!(
                    "{{\"id\":\"{id}\",\"token\":\"{b64_str}\",\"host\":\"{host}\",\"bucketName\":\"{bucket}\",\"note\":{escaped_note_str},\"html\":{escaped_html_str},\"extra\":\"{extra}\",\"ip\":\"198.51.100.{}\",\"code\":{}}}",
                    (i % 200) + 1,
                    1000 + i
                )
            };

            raw_rows.push(Some(raw));
            col_hosts.push(Some(host));
            col_notes.push(Some(note));
            col_ids.push(Some(id));
            col_html.push(Some(html));
        }
        // Also include an absent row!
        raw_rows.push(None);
        col_hosts.push(None);
        col_notes.push(None);
        col_ids.push(None);
        col_html.push(None);

        let mut lookup = ColumnTableLookup::new();
        lookup
            .add_column("device.hostname", col_hosts)
            .add_column("unmapped.note", col_notes)
            .add_column("metadata.uid", col_ids)
            .add_column("unmapped.html", col_html);

        let mut cfg = SkeletonRefConfig::l2_default();
        cfg.race_against_plain = false;
        let raw_refs: Vec<Option<&str>> = raw_rows.iter().map(|r| r.as_deref()).collect();
        let encoded = encode_stripe_forced(&raw_refs, &lookup, &cfg).unwrap();
        let prepared = PreparedSkeletonRef::open(&encoded.bytes).unwrap();
        let proj = lookup.project(prepared.col_ref_table()).unwrap();

        // Confirm byte-exact `decode_row_into` matches `raw_rows` for every single row.
        let col_map = prepared.resolve_col_map_for(&proj);
        let mut scratch = SkeletonRowDecodeScratch::new();
        for (ri, expected) in raw_rows.iter().enumerate() {
            let got = prepared.decode_row_into(ri, &col_map, &proj, &mut scratch).unwrap();
            assert_eq!(got, expected.as_deref(), "decode_row_into mismatch at row {ri}");
        }

        let all_rows: Vec<u32> = (0..raw_rows.len() as u32).collect();

        // Helper: compute exact per-ColRefKeywordState simulating Tier 1/2 having ALREADY scanned
        // every ColRef column over `remaining_rows`!
        let mut run_parity = |needle_lower: &str,
                          is_glob: bool,
                          expect_zero_colref: bool,
                          expect_zero_fallback: bool| {
            let ac = if !is_glob && needle_lower.is_ascii() {
                Some(
                    aho_corasick::AhoCorasickBuilder::new()
                        .ascii_case_insensitive(true)
                        .build([needle_lower])
                        .unwrap(),
                )
            } else {
                None
            };
            let glob_re = is_glob.then(|| {
                let pat = format!("(?is){}", needle_lower.replace('*', ".*"));
                regex::Regex::new(&pat).unwrap()
            });
            let match_str = |s: &str| -> bool {
                if let Some(ref re) = glob_re {
                    re.is_match(s)
                } else if let Some(ref a) = ac {
                    if s.is_ascii() {
                        a.is_match(s)
                    } else {
                        s.to_lowercase().contains(needle_lower)
                    }
                } else {
                    s.to_lowercase().contains(needle_lower)
                }
            };

            // Simulate Tier 1/2 eliminating rows that ALREADY matched in any ColRef column,
            // leaving only rows NOT matching any ColRef column!
            let mut tier12_matched = vec![false; raw_rows.len()];
            let mut col_states = Vec::with_capacity(prepared.referenced_columns().len());
            for (cidx, _path) in prepared.referenced_columns().iter().enumerate() {
                let mut no_json = true;
                let mut no_html = true;
                for ri in 0..raw_rows.len() {
                    if let Some(v) = proj.get_col_value(cidx, ri) {
                        if match_str(v) {
                            tier12_matched[ri] = true;
                        }
                        if v.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
                            no_json = false;
                        }
                        if v.bytes().any(|b| matches!(b, b'<' | b'>' | b'&')) {
                            no_html = false;
                        }
                    }
                }
                col_states.push(ColRefKeywordState {
                    already_ruled_out: true,
                    no_json_escapes: no_json,
                    no_html_escapes: no_html,
                });
            }

            let cand_rows: Vec<u32> = all_rows
                .iter()
                .copied()
                .filter(|&r| !tier12_matched[r as usize])
                .collect();

            let needles_arr = [needle_lower];
            let needles_opt = if !is_glob && needle_lower.is_ascii() {
                Some(needles_arr.as_slice())
            } else {
                None
            };
            let prescan = prepared
                .scan_keyword_rows_without_col_refs(
                    &cand_rows,
                    needles_opt,
                    ac.as_ref(),
                    &col_states,
                    &match_str,
                )
                .unwrap();

            if expect_zero_colref {
                assert!(
                    prescan.needed_col_ref_ids.is_empty(),
                    "needle={needle_lower:?} expected 0 needed_col_ref_ids, got {:?}",
                    prescan.needed_col_ref_ids
                );
            }
            if expect_zero_fallback {
                assert!(
                    prescan.fallback_local_rows.is_empty(),
                    "needle={needle_lower:?} expected 0 fallback_local_rows, got {}",
                    prescan.fallback_local_rows.len()
                );
            }

            let mut fast_matched = tier12_matched.clone();
            for r in prescan.matched_local_rows {
                fast_matched[r as usize] = true;
            }
            for r in prescan.fallback_local_rows {
                if let Some(s) = prepared
                    .decode_row_into(r as usize, &col_map, &proj, &mut scratch)
                    .unwrap()
                {
                    if match_str(s) {
                        fast_matched[r as usize] = true;
                    }
                }
            }

            // Ground-truth brute-force match across ColRefs + raw_rows.
            let mut ref_matched = tier12_matched;
            for (ri, raw_opt) in raw_rows.iter().enumerate() {
                if let Some(raw) = raw_opt {
                    if match_str(raw) {
                        ref_matched[ri] = true;
                    }
                }
            }
            assert_eq!(
                fast_matched, ref_matched,
                "BIT-EXACT PARITY FAILURE for needle={needle_lower:?} (is_glob={is_glob})"
            );
        };

        // 1. Dict / Constant / SlotVar hits & non-matches:
        // Notice `unmapped.note` has `\n` so `no_json_escapes = false` on that column -> when
        // testing zero-fallback we also test a clean-ColRef chunk below; here verify 100% parity!
        run_parity("corp-prod-artifacts", false, false, false);
        run_parity("nano_v2710_lossless_needle_sig_98421_cold", false, false, false);
        run_parity("nonexistent_needle_xyz_99999", false, false, false);
        // 2. Adversarial JSON escape & HTML escape counterexamples!
        run_parity("nbar_escaped_hit", false, false, false);
        run_parity("\\nbar", false, false, false);
        run_parity("u003c", false, false, false);
        run_parity("cb", false, false, false);
        run_parity("quote\\\"inside\\\\backslash", false, false, false);
        // 3. Adversarial boundary straddles!
        run_parity("\"bucketname\":\"corp-prod-artifacts\"", false, false, false);
        run_parity("\"host\":\"prod-node-003\"", false, false, false);
        run_parity("corp-prod-artifacts\",\"note\"", false, false, false);
        run_parity("targetusername'>svc-needle-100", false, false, false);
        run_parity("svc-needle-100</data>", false, false, false);
        // 4. Base64 IntraSlotRef / ColRef match (substring ONLY in Base64 of UUID, NOT in UUID!).
        let mut sample_b64 = Vec::new();
        base64_encode_into(b"11112222-3333-4444-5555-000000000005", true, &mut sample_b64);
        let sample_b64_sub = String::from_utf8(sample_b64[4..14].to_vec())
            .unwrap()
            .to_ascii_lowercase();
        run_parity(&sample_b64_sub, false, false, false);
        // 5. Mode C verbatim row hit!
        run_parity("verbatim_mode_c_hit_99", false, false, false);
        // 6. Unicode case-folding & non-ASCII needles!
        run_parity("kelvin_key", false, false, false);
        run_parity("long_str", false, false, false);
        run_parity("straße", false, false, false);
        // 7. Single-char needles!
        run_parity("z", false, false, false);
        run_parity("9", false, false, false);
        run_parity("\"", false, false, false);
        // 8. Glob regex matchers!
        run_parity("*corp*artifacts*", true, false, false);
        run_parity("*svc-needle*prod-node*", true, false, false);

        // 9. Clean-ColRef chunk: assert STRICT ZERO `needed_col_ref_ids` AND ZERO `fallback_local_rows`
        // for BOTH high-match (`"corp-prod-artifacts"`), rare SlotVar hit, and total non-match!
        let mut clean_rows: Vec<Option<String>> = Vec::new();
        let mut clean_hosts: Vec<Option<String>> = Vec::new();
        let mut clean_ids: Vec<Option<String>> = Vec::new();
        for i in 0..100usize {
            let host = format!("wkstn-{:03}.corp.local", i % 8);
            let id = format!("aaaaaaaa-bbbb-cccc-dddd-{i:012x}");
            let extra = if i == 77 {
                "NANO_V2710_LOSSLESS_NEEDLE_SIG_98421_cold"
            } else {
                "telemetry_normal_row"
            };
            clean_rows.push(Some(format!(
                "{{\"id\":\"{id}\",\"host\":\"{host}\",\"bucketName\":\"corp-prod-artifacts\",\"detail\":\"{extra}\"}}"
            )));
            clean_hosts.push(Some(host));
            clean_ids.push(Some(id));
        }
        let mut clean_lookup = ColumnTableLookup::new();
        clean_lookup
            .add_column("device.hostname", clean_hosts)
            .add_column("metadata.uid", clean_ids);
        let clean_refs: Vec<Option<&str>> = clean_rows.iter().map(|r| r.as_deref()).collect();
        let clean_enc = encode_stripe_forced(&clean_refs, &clean_lookup, &cfg).unwrap();
        let clean_prep = PreparedSkeletonRef::open(&clean_enc.bytes).unwrap();
        let clean_all: Vec<u32> = (0..clean_rows.len() as u32).collect();
        let clean_states = vec![
            ColRefKeywordState {
                already_ruled_out: true,
                no_json_escapes: true,
                no_html_escapes: true,
            };
            clean_prep.referenced_columns().len()
        ];

        for (needle, expected_hits) in [
            ("corp-prod-artifacts", 100usize),
            ("nano_v2710_lossless_needle_sig_98421_cold", 1usize),
            ("totally_absent_needle_xyz", 0usize),
        ] {
            let ac = aho_corasick::AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build([needle])
                .unwrap();
            let prescan = clean_prep
                .scan_keyword_rows_without_col_refs(
                    &clean_all,
                    Some(&[needle]),
                    Some(&ac),
                    &clean_states,
                    &|s| s.to_lowercase().contains(needle),
                )
                .unwrap();
            assert_eq!(prescan.matched_local_rows.len(), expected_hits);
            assert!(
                prescan.fallback_local_rows.is_empty(),
                "clean chunk needle={needle:?} MUST have 0 fallback rows, got {}",
                prescan.fallback_local_rows.len()
            );
            assert!(
                prescan.needed_col_ref_ids.is_empty(),
                "clean chunk needle={needle:?} MUST have 0 needed ColRefs, got {:?}",
                prescan.needed_col_ref_ids
            );
        }
    }
}
