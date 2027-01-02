// SPDX-License-Identifier: AGPL-3.0-or-later

//! Intra-Stripe Clone & Functional-Dependency (FD) Column Elision (`NAN-6529`):
//!
//! Clean-room, zero-`unsafe`, 100% byte-exact lossless stripe-level duplicate, derived-transform,
//! and functional-dependency column elision for L2/cold compaction:
//!
//! 1. **Exact Row-Wise Clone Pairs (`OCSF_CLONE_PAIRS`):**
//!    - `actor.session.uid` <-> `metadata.uid`
//!    - `status_detail` <-> `unmapped.error_message`
//!    - `actor.process.name` <-> `process.parent_process.name`
//!    - `actor.process.cmd_line` <-> `process.parent_process.cmd_line`
//!    - `actor.process.pid` <-> `process.parent_process.pid` (`Int64`)
//!    - `actor.process.file.path` <-> `process.parent_process.file.path`
//!    - `actor.user.name` <-> `user.name`
//!    - `device.ip` <-> `src_endpoint.ip`
//!    Stores a 0-byte `AllMatch` marker when 100% of rows match, or a 1-bit `is_clone` bitmap +
//!    compact residual exceptions only when `is_clone == 0`.
//! 2. **Reversible Derived Transform Pairs (`DerivedTransform`):**
//!    - `Base64OfUtf8` (RFC 4648 Standard / URL-safe, Padded / NoPad)
//!    - `Base64OfUuid16` (RFC 4122 big-endian OR Microsoft `.NET Guid.ToByteArray()` mixed-endian
//!      16-byte binary UUIDs — e.g. Entra ID `uniqueTokenIdentifier == base64(id)`!)
//! 3. **Functional Dependency (FD) Table Elision (`OCSF_FD_PAIRS`):**
//!    - `type_uid -> activity_name`
//!    - `class_uid -> class_name`
//!    - `category_uid -> category_name`
//!    - `severity_id -> severity`
//!    - `status_id -> status`
//!    When a small `key -> value` lookup table (`<= 256` entries) explains `>= 95%` of non-null
//!    rows, stores only the tiny sorted FD table (+ 1-bit `matches_fd` bitmap + residual
//!    exceptions only if any exceptions exist), and exposes [`eval_fd_eq_keys`] for `O(|X|)`
//!    integer-key predicate pushdown!

use crate::storage::uuid_codec::{
    encode_plain_zstd_strings_baseline_if_fits, parse_uuid_any_case, read_varint_u32_with_kind,
    varint_u32_len, write_varint_u32, zstd_decompress_exact_checked,
};
use crate::storage::{zstd_pool, Result, StorageError, MAX_DECOMPRESSED_CHUNK_BYTES};
use std::collections::HashMap;

/// 4-byte magic header for clone / derived-transform residual payloads.
pub const CLONE_CODEC_MAGIC: [u8; 4] = *b"CLN1";
/// Current wire version for `CLN1` payloads.
pub const CLONE_CODEC_VERSION: u8 = 1;
/// Fixed preamble length for `CLN1` payloads:
/// `[magic: 4B][version: 1B][transform_tag: 1B][flags: 1B][reserved: 1B][row_count: u32 LE][uncompressed_body_len: u32 LE]`.
pub const CLONE_CODEC_HEADER_LEN: usize = 16;

/// 4-byte magic header for functional-dependency (`FDE1`) payloads.
pub const FD_CODEC_MAGIC: [u8; 4] = *b"FDE1";
/// Current wire version for `FDE1` payloads.
pub const FD_CODEC_VERSION: u8 = 1;
/// Fixed preamble length for `FDE1` payloads:
/// `[magic: 4B][version: 1B][flags: 1B][row_count: u32 LE][uncompressed_body_len: u32 LE]`.
pub const FD_CODEC_HEADER_LEN: usize = 14;

/// Hard CF4 cap on rows per clone or FD column chunk.
pub const MAX_ELISION_ROWS: usize = 1_048_576;
/// Maximum `key -> value` entries permitted in a single stripe's FD lookup table.
pub const MAX_FD_ENTRIES: usize = 256;
/// Minimum percentage (`95%`) of non-null rows an FD table must explain to qualify.
pub const FD_MIN_EXPLAINED_PCT: usize = 95;
/// Hard CF4 cap on any single FD lookup string value (`64 KiB`).
pub const MAX_FD_VALUE_BYTES: usize = 65_536;
/// Hard CF4 cap on uncompressed body size (aligns with `MAX_DECOMPRESSED_CHUNK_BYTES`).
pub const MAX_ELISION_UNCOMPRESSED_BYTES: usize = MAX_DECOMPRESSED_CHUNK_BYTES;

/// Sample size inspected when auto-detecting derived transforms.
const DERIVED_SAMPLE_LIMIT: usize = 64;

// `CLN1` flags byte layout:
const CLONE_FLAG_ALL_MATCH: u8 = 1 << 0;
const CLONE_FLAG_COMPRESSED: u8 = 1 << 1;
const CLONE_NULL_MODE_SHIFT: u8 = 2;
const CLONE_NULL_MODE_MASK: u8 = 0b0000_1100;
const CLONE_KNOWN_FLAGS_MASK: u8 =
    CLONE_FLAG_ALL_MATCH | CLONE_FLAG_COMPRESSED | CLONE_NULL_MODE_MASK;

// `FDE1` flags byte layout:
const FD_FLAG_HAS_EXCEPTIONS: u8 = 1 << 0;
const FD_FLAG_COMPRESSED: u8 = 1 << 1;
const FD_NULL_MODE_SHIFT: u8 = 2;
const FD_NULL_MODE_MASK: u8 = 0b0000_1100;
const FD_KNOWN_FLAGS_MASK: u8 = FD_FLAG_HAS_EXCEPTIONS | FD_FLAG_COMPRESSED | FD_NULL_MODE_MASK;

// Residual / exception null-mode sub-codes (2 bits):
const NULL_MODE_ALL_SOME: u8 = 0;
const NULL_MODE_ALL_NONE: u8 = 1;
const NULL_MODE_MIXED: u8 = 2;

/// Column scalar type for verified OCSF clone pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneValueKind {
    String,
    Int64,
}

/// Verified OCSF intra-stripe duplicate column pair specification (`target` elided against `source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcsfClonePairSpec {
    pub target_col: &'static str,
    pub source_col: &'static str,
    pub kind: CloneValueKind,
}

/// Verified OCSF duplicate column pairs eligible for exact row-wise clone elision.
pub const OCSF_CLONE_PAIRS: &[OcsfClonePairSpec] = &[
    OcsfClonePairSpec {
        target_col: "actor.session.uid",
        source_col: "metadata.uid",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "unmapped.error_message",
        source_col: "status_detail",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "actor.process.name",
        source_col: "process.parent_process.name",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "actor.process.cmd_line",
        source_col: "process.parent_process.cmd_line",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "actor.process.pid",
        source_col: "process.parent_process.pid",
        kind: CloneValueKind::Int64,
    },
    OcsfClonePairSpec {
        target_col: "actor.process.file.path",
        source_col: "process.parent_process.file.path",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "actor.user.name",
        source_col: "user.name",
        kind: CloneValueKind::String,
    },
    OcsfClonePairSpec {
        target_col: "device.ip",
        source_col: "src_endpoint.ip",
        kind: CloneValueKind::String,
    },
];

/// Verified OCSF derived-transform column pairs (`(target_col, source_col)`), e.g. Entra ID
/// `uniqueTokenIdentifier == base64(id)`.
///
/// **Depth-1 Planner Invariant:** Because `OCSF_CLONE_PAIRS` may elide `actor.session.uid` from
/// `metadata.uid`, `metadata.uid` is intentionally listed BEFORE `actor.session.uid` for each
/// derived target. A stripe planner enforcing 1-hop reconstruction (`source_col` must be stored
/// physically, never itself elided) MUST prefer the first eligible un-elided source in order,
/// resolving `unmapped.uniqueTokenIdentifier -> metadata.uid` in 1 hop whenever both exist and
/// falling back to `actor.session.uid` only when `actor.session.uid` is stored directly.
pub const OCSF_DERIVED_PAIRS: &[(&str, &str)] = &[
    ("unmapped.uniqueTokenIdentifier", "metadata.uid"),
    ("unmapped.uniqueTokenIdentifier", "actor.session.uid"),
    ("unmapped.unique_token_identifier", "metadata.uid"),
    ("unmapped.unique_token_identifier", "actor.session.uid"),
];

/// Verified OCSF functional-dependency column pairs (`(key_col: i64, value_col: String)`).
pub const OCSF_FD_PAIRS: &[(&str, &str)] = &[
    ("type_uid", "activity_name"),
    ("class_uid", "class_name"),
    ("category_uid", "category_name"),
    ("severity_id", "severity"),
    ("status_id", "status"),
];

/// RFC 4648 Base64 alphabet variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base64Alphabet {
    /// Standard `+` `/` alphabet.
    Standard,
    /// URL- and filename-safe `-` `_` alphabet.
    UrlSafe,
}

/// RFC 4648 Base64 trailing `=` padding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base64Padding {
    /// Emit `=` padding to a multiple of 4 chars.
    Padded,
    /// Omit trailing `=` padding chars.
    NoPad,
}

/// Byte order used when converting a 16-byte UUID to bytes before Base64 encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidByteOrder {
    /// RFC 4122 / RFC 9562 network big-endian byte order.
    BigEndian,
    /// Microsoft `.NET Guid.ToByteArray()` mixed-endian order (u32 LE, u16 LE, u16 LE, 8B BE).
    MicrosoftMixedEndian,
}

/// Exact deterministic row-wise derivation from `source` to `target` for string columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DerivedTransform {
    /// Exact identity clone (`target[i] == source[i]`).
    ExactClone,
    /// `target[i] == base64(source[i].as_bytes())`.
    Base64OfUtf8 {
        alphabet: Base64Alphabet,
        padding: Base64Padding,
    },
    /// `target[i] == base64(uuid16_bytes(source[i], byte_order))`.
    Base64OfUuid16 {
        byte_order: UuidByteOrder,
        alphabet: Base64Alphabet,
        padding: Base64Padding,
    },
}

impl DerivedTransform {
    const ALL_STRING_CANDIDATES: &'static [DerivedTransform] = &[
        DerivedTransform::ExactClone,
        DerivedTransform::Base64OfUtf8 {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUtf8 {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::NoPad,
        },
        DerivedTransform::Base64OfUtf8 {
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUtf8 {
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::NoPad,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::BigEndian,
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::BigEndian,
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::NoPad,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::BigEndian,
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::BigEndian,
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::NoPad,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::MicrosoftMixedEndian,
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::MicrosoftMixedEndian,
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::NoPad,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::MicrosoftMixedEndian,
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::Padded,
        },
        DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::MicrosoftMixedEndian,
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::NoPad,
        },
    ];

    const fn wire_tag(self) -> u8 {
        match self {
            Self::ExactClone => 0,
            Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            } => 2,
            Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            } => 3,
            Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            } => 4,
            Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            } => 5,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            } => 6,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            } => 7,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            } => 8,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            } => 9,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            } => 10,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            } => 11,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            } => 12,
            Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            } => 13,
        }
    }

    const fn from_str_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::ExactClone),
            2 => Some(Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            }),
            3 => Some(Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            }),
            4 => Some(Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            }),
            5 => Some(Self::Base64OfUtf8 {
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            }),
            6 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            }),
            7 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            }),
            8 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            }),
            9 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::BigEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            }),
            10 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::Padded,
            }),
            11 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::Standard,
                padding: Base64Padding::NoPad,
            }),
            12 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::Padded,
            }),
            13 => Some(Self::Base64OfUuid16 {
                byte_order: UuidByteOrder::MicrosoftMixedEndian,
                alphabet: Base64Alphabet::UrlSafe,
                padding: Base64Padding::NoPad,
            }),
            _ => None,
        }
    }
}

const WIRE_TAG_I64_EXACT_CLONE: u8 = 1;

/// Pure-Rust RFC 4648 Base64 encoder (zero `unsafe`, zero new crates).
pub fn base64_encode_variant(
    input: &[u8],
    alphabet: Base64Alphabet,
    padding: Base64Padding,
) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = match alphabet {
        Base64Alphabet::Standard => STD,
        Base64Alphabet::UrlSafe => URL,
    };
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(table[((n >> 18) & 0x3F) as usize]);
        out.push(table[((n >> 12) & 0x3F) as usize]);
        out.push(table[((n >> 6) & 0x3F) as usize]);
        out.push(table[(n & 0x3F) as usize]);
    }
    match chunks.remainder() {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(table[((n >> 18) & 0x3F) as usize]);
            out.push(table[((n >> 12) & 0x3F) as usize]);
            if padding == Base64Padding::Padded {
                out.push(b'=');
                out.push(b'=');
            }
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(table[((n >> 18) & 0x3F) as usize]);
            out.push(table[((n >> 12) & 0x3F) as usize]);
            out.push(table[((n >> 6) & 0x3F) as usize]);
            if padding == Base64Padding::Padded {
                out.push(b'=');
            }
        }
        _ => {}
    }
    // Every emitted byte is strictly ASCII.
    String::from_utf8(out).expect("Base64 emits valid ASCII")
}

/// Reorder an RFC 4122 big-endian UUID into Microsoft `.NET Guid.ToByteArray()` mixed-endian order.
#[inline]
pub const fn uuid_be_to_ms_mixed_endian(be: [u8; 16]) -> [u8; 16] {
    [
        be[3], be[2], be[1], be[0], // u32 LE
        be[5], be[4], // u16 LE
        be[7], be[6], // u16 LE
        be[8], be[9], be[10], be[11], be[12], be[13], be[14], be[15], // 8B BE
    ]
}

/// Apply `transform` deterministically to a single source value.
///
/// Returns `Some(derived_opt)` when the transform is defined for `source`, or `None` if `source`
/// cannot be transformed (e.g., `Base64OfUuid16` on a non-UUID source string).
pub fn apply_derived_transform(
    transform: DerivedTransform,
    source: Option<&str>,
) -> Option<Option<String>> {
    let Some(src) = source else {
        return Some(None);
    };
    match transform {
        DerivedTransform::ExactClone => Some(Some(src.to_owned())),
        DerivedTransform::Base64OfUtf8 { alphabet, padding } => {
            Some(Some(base64_encode_variant(src.as_bytes(), alphabet, padding)))
        }
        DerivedTransform::Base64OfUuid16 {
            byte_order,
            alphabet,
            padding,
        } => {
            let (be, _, _) = parse_uuid_any_case(src)?;
            let ordered = match byte_order {
                UuidByteOrder::BigEndian => be,
                UuidByteOrder::MicrosoftMixedEndian => uuid_be_to_ms_mixed_endian(be),
            };
            Some(Some(base64_encode_variant(&ordered, alphabet, padding)))
        }
    }
}

#[inline]
fn row_matches_transform(
    transform: DerivedTransform,
    source: Option<&str>,
    target: Option<&str>,
) -> bool {
    match (source, target) {
        (None, None) => true,
        (None, Some(_)) | (Some(_), None) => false,
        (Some(s), Some(t)) => match transform {
            DerivedTransform::ExactClone => s == t,
            DerivedTransform::Base64OfUtf8 { alphabet, padding } => {
                let expected_len = match padding {
                    Base64Padding::Padded => s.len().div_ceil(3) * 4,
                    Base64Padding::NoPad => {
                        let rem = s.len() % 3;
                        (s.len() / 3) * 4 + if rem == 0 { 0 } else { rem + 1 }
                    }
                };
                t.len() == expected_len && base64_encode_variant(s.as_bytes(), alphabet, padding) == t
            }
            DerivedTransform::Base64OfUuid16 {
                byte_order,
                alphabet,
                padding,
            } => {
                let expected_len = match padding {
                    Base64Padding::Padded => 24,
                    Base64Padding::NoPad => 22,
                };
                if t.len() != expected_len {
                    return false;
                }
                let Some((be, _, _)) = parse_uuid_any_case(s) else {
                    return false;
                };
                let ordered = match byte_order {
                    UuidByteOrder::BigEndian => be,
                    UuidByteOrder::MicrosoftMixedEndian => uuid_be_to_ms_mixed_endian(be),
                };
                base64_encode_variant(&ordered, alphabet, padding) == t
            }
        },
    }
}

// =============================================================================
// String Clone & Derived-Transform Elision API
// =============================================================================

/// Encoded intra-stripe string clone / derived-transform representation.
///
/// When 100% of rows match the source/transform, [`StrCloneChunk::AllMatch`] requires **0 payload
/// bytes** on disk (the stripe footer only records `(source_col, transform)`!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrCloneChunk {
    /// 100% of rows match `apply_derived_transform(transform, source[i])` — 0 payload bytes!
    AllMatch {
        transform: DerivedTransform,
        row_count: usize,
    },
    /// Partial match: compact `CLN1` payload containing 1-bit `is_clone` bitmap + residual values.
    Residual {
        transform: DerivedTransform,
        matched_rows: usize,
        row_count: usize,
        bytes: Vec<u8>,
    },
}

impl StrCloneChunk {
    /// Exact payload byte size (`0` for [`StrCloneChunk::AllMatch`]).
    #[inline]
    pub fn payload_bytes(&self) -> usize {
        match self {
            Self::AllMatch { .. } => 0,
            Self::Residual { bytes, .. } => bytes.len(),
        }
    }

    /// Transform used by this clone chunk.
    #[inline]
    pub fn transform(&self) -> DerivedTransform {
        match self {
            Self::AllMatch { transform, .. } | Self::Residual { transform, .. } => *transform,
        }
    }

    /// Returns `true` iff 100% of rows matched with 0 payload bytes.
    #[inline]
    pub fn is_all_match(&self) -> bool {
        matches!(self, Self::AllMatch { .. })
    }

    /// Serialize into a self-contained `CLN1` byte blob (16 bytes for `AllMatch`, or the `CLN1`
    /// residual blob for `Residual`).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::AllMatch {
                transform,
                row_count,
            } => encode_clone_header_only(transform.wire_tag(), *row_count),
            Self::Residual { bytes, .. } => Ok(bytes.clone()),
        }
    }
}

/// Fast sample detector for the best [`DerivedTransform`] between `source` and `target`.
///
/// Inspects up to 64 rows where both `source[i]` and `target[i]` are `Some`, returning the
/// highest-matching candidate when it explains at least 50% of sampled non-null pairs (or
/// `ExactClone` if every row in both columns is `None`).
pub fn detect_str_derived_transform(
    source: &[Option<&str>],
    target: &[Option<&str>],
) -> Option<DerivedTransform> {
    if source.len() != target.len() || source.is_empty() {
        return None;
    }

    let mut sampled = 0usize;
    let mut hits = [0usize; 13];
    debug_assert_eq!(hits.len(), DerivedTransform::ALL_STRING_CANDIDATES.len());

    let mut any_non_null = false;
    for (&s, &t) in source.iter().zip(target.iter()) {
        if s.is_some() || t.is_some() {
            any_non_null = true;
        }
        if s.is_some() && t.is_some() {
            sampled += 1;
            for (idx, &cand) in DerivedTransform::ALL_STRING_CANDIDATES.iter().enumerate() {
                if row_matches_transform(cand, s, t) {
                    hits[idx] += 1;
                }
            }
            if sampled >= DERIVED_SAMPLE_LIMIT {
                break;
            }
        }
    }

    if !any_non_null {
        return Some(DerivedTransform::ExactClone);
    }
    if sampled == 0 {
        return None;
    }

    let mut best_idx = 0usize;
    let mut best_hits = 0usize;
    for (idx, &h) in hits.iter().enumerate() {
        if h > best_hits {
            best_hits = h;
            best_idx = idx;
        }
    }
    // Require >= 50% sample hit rate before running a full-column encoding trial.
    if best_hits.saturating_mul(2) >= sampled {
        Some(DerivedTransform::ALL_STRING_CANDIDATES[best_idx])
    } else {
        None
    }
}

/// Auto-detect and encode `target` as a clone or reversible Base64 derivation of `source`.
///
/// Returns `Ok(Some(chunk))` when 100% match (`AllMatch`, 0 payload bytes) OR when the residual
/// `CLN1` payload is strictly smaller than plain `ZstdStrings` at `zstd_level`.
pub fn encode_str_clone_column(
    source: &[Option<&str>],
    target: &[Option<&str>],
    zstd_level: i32,
) -> Result<Option<StrCloneChunk>> {
    if source.len() != target.len() {
        return Err(corrupt_clone(format!(
            "source/target row count mismatch: {} != {}",
            source.len(),
            target.len()
        )));
    }
    if source.is_empty() {
        return Ok(None);
    }
    let Some(transform) = detect_str_derived_transform(source, target) else {
        return Ok(None);
    };
    encode_str_clone_with_transform(source, target, transform, zstd_level)
}

/// Encode `target` against `source` using a caller-specified [`DerivedTransform`].
///
/// Returns `Ok(Some(StrCloneChunk::AllMatch { .. }))` on 100% match, `Ok(Some(Residual { .. }))`
/// if strictly smaller than plain `ZstdStrings`, or `Ok(None)` otherwise.
pub fn encode_str_clone_with_transform(
    source: &[Option<&str>],
    target: &[Option<&str>],
    transform: DerivedTransform,
    zstd_level: i32,
) -> Result<Option<StrCloneChunk>> {
    if source.len() != target.len() {
        return Err(corrupt_clone(format!(
            "source/target row count mismatch: {} != {}",
            source.len(),
            target.len()
        )));
    }
    let n = source.len();
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_ELISION_ROWS {
        return Err(corrupt_clone(format!(
            "row count {n} exceeds MAX_ELISION_ROWS {MAX_ELISION_ROWS}"
        )));
    }

    let mut is_match = vec![0u8; n.div_ceil(8)];
    let mut matched_rows = 0usize;
    let mut residuals: Vec<Option<&str>> = Vec::new();

    for (i, (&s, &t)) in source.iter().zip(target.iter()).enumerate() {
        if row_matches_transform(transform, s, t) {
            is_match[i / 8] |= 1u8 << (i % 8);
            matched_rows += 1;
        } else {
            residuals.push(t);
        }
    }

    if residuals.is_empty() {
        return Ok(Some(StrCloneChunk::AllMatch {
            transform,
            row_count: n,
        }));
    }

    let wire = encode_str_residual_wire(transform.wire_tag(), n, &is_match, &residuals, zstd_level)?;
    match encode_plain_zstd_strings_baseline_if_fits(target, zstd_level)? {
        Some(baseline) if wire.len() >= baseline.len() => Ok(None),
        Some(_) | None => Ok(Some(StrCloneChunk::Residual {
            transform,
            matched_rows,
            row_count: n,
            bytes: wire,
        })),
    }
}

/// Reconstruct the exact original `target` string column from a [`StrCloneChunk`] and `source`.
pub fn decode_str_clone_column(
    chunk: &StrCloneChunk,
    source: &[Option<&str>],
) -> Result<Vec<Option<String>>> {
    match chunk {
        StrCloneChunk::AllMatch {
            transform,
            row_count,
        } => {
            if *row_count != source.len() {
                return Err(corrupt_clone(format!(
                    "AllMatch row_count {row_count} != source.len() {}",
                    source.len()
                )));
            }
            let mut out = Vec::with_capacity(source.len());
            for &s in source {
                let derived = apply_derived_transform(*transform, s).ok_or_else(|| {
                    corrupt_clone("source value incompatible with declared DerivedTransform")
                })?;
                out.push(derived);
            }
            Ok(out)
        }
        StrCloneChunk::Residual { bytes, .. } => decode_str_clone_bytes(bytes, source),
    }
}

/// Reconstruct the exact original `target` string column from a self-contained `CLN1` byte blob.
pub fn decode_str_clone_bytes(
    bytes: &[u8],
    source: &[Option<&str>],
) -> Result<Vec<Option<String>>> {
    let hdr = parse_clone_header(bytes, source.len())?;
    let transform = DerivedTransform::from_str_wire_tag(hdr.transform_tag).ok_or_else(|| {
        corrupt_clone(format!(
            "invalid string clone transform tag {}",
            hdr.transform_tag
        ))
    })?;
    let n = hdr.row_count;
    if hdr.all_match {
        if bytes.len() != CLONE_CODEC_HEADER_LEN {
            return Err(corrupt_clone("trailing bytes after AllMatch CLN1 header"));
        }
        return decode_str_clone_column(
            &StrCloneChunk::AllMatch {
                transform,
                row_count: n,
            },
            source,
        );
    }

    let body = decode_clone_body(bytes, &hdr)?;
    let mut pos = 0usize;
    let is_match = read_bitmap(&body, &mut pos, n, "is_clone", "CloneElision")?;
    let matched = count_bitmap_ones(is_match, n);
    let residual_count = n.saturating_sub(matched);
    if residual_count == 0 {
        return Err(corrupt_clone(
            "CLN1 residual payload has 0 residuals without ALL_MATCH flag",
        ));
    }

    let residuals = read_optional_strings(
        &body,
        &mut pos,
        residual_count,
        hdr.null_mode,
        "CloneElision",
    )?;
    if pos != body.len() {
        return Err(corrupt_clone(format!(
            "trailing bytes in CLN1 string body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(n);
    let mut r_iter = residuals.into_iter();
    for (i, &s) in source.iter().enumerate() {
        if get_bit(is_match, i) {
            let derived = apply_derived_transform(transform, s).ok_or_else(|| {
                corrupt_clone("source value incompatible with declared DerivedTransform")
            })?;
            out.push(derived);
        } else {
            let r = r_iter
                .next()
                .ok_or_else(|| corrupt_clone("internal residual count mismatch"))?;
            out.push(r);
        }
    }
    Ok(out)
}

#[inline]
fn count_bitmap_zeros_before(bm: &[u8], idx: usize) -> usize {
    let full_bytes = idx >> 3;
    let mut ones = 0usize;
    for &b in &bm[..full_bytes] {
        ones += b.count_ones() as usize;
    }
    let rem = idx & 7;
    if rem != 0 {
        let mask = (1u8 << rem) - 1;
        ones += (bm[full_bytes] & mask).count_ones() as usize;
    }
    idx - ones
}

/// Sparsely reconstruct ONLY `selected_rows` from a self-contained string `CLN1` blob without
/// inspecting unhydrated source rows outside `selected_rows`. Validates the entire `CLN1` header,
/// body, bitmap, and residual count so corrupt blobs fail closed identically to full decode.
pub fn decode_str_clone_bytes_for_rows<'a, F>(
    bytes: &[u8],
    row_count: usize,
    selected_rows: &[u32],
    source_at: F,
) -> Result<Vec<(u32, Option<String>)>>
where
    F: Fn(usize) -> Result<Option<std::borrow::Cow<'a, str>>>,
{
    let hdr = parse_clone_header(bytes, row_count)?;
    let transform = DerivedTransform::from_str_wire_tag(hdr.transform_tag).ok_or_else(|| {
        corrupt_clone(format!(
            "invalid string clone transform tag {}",
            hdr.transform_tag
        ))
    })?;
    let n = hdr.row_count;
    if hdr.all_match {
        if bytes.len() != CLONE_CODEC_HEADER_LEN {
            return Err(corrupt_clone("trailing bytes after AllMatch CLN1 header"));
        }
        let mut out = Vec::with_capacity(selected_rows.len());
        for &r in selected_rows {
            let ri = r as usize;
            if ri >= n {
                return Err(corrupt_clone(format!(
                    "selected row {ri} out of bounds for row_count {n}"
                )));
            }
            let src = source_at(ri)?;
            let derived = apply_derived_transform(transform, src.as_deref()).ok_or_else(|| {
                corrupt_clone("source value incompatible with declared DerivedTransform")
            })?;
            out.push((r, derived));
        }
        return Ok(out);
    }

    let body = decode_clone_body(bytes, &hdr)?;
    let mut pos = 0usize;
    let is_match = read_bitmap(&body, &mut pos, n, "is_clone", "CloneElision")?;
    let matched = count_bitmap_ones(is_match, n);
    let residual_count = n.saturating_sub(matched);
    if residual_count == 0 {
        return Err(corrupt_clone(
            "CLN1 residual payload has 0 residuals without ALL_MATCH flag",
        ));
    }
    let residuals = read_optional_strings(
        &body,
        &mut pos,
        residual_count,
        hdr.null_mode,
        "CloneElision",
    )?;
    if pos != body.len() {
        return Err(corrupt_clone(format!(
            "trailing bytes in CLN1 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(selected_rows.len());
    for &r in selected_rows {
        let ri = r as usize;
        if ri >= n {
            return Err(corrupt_clone(format!(
                "selected row {ri} out of bounds for row_count {n}"
            )));
        }
        if get_bit(is_match, ri) {
            let src = source_at(ri)?;
            let derived = apply_derived_transform(transform, src.as_deref()).ok_or_else(|| {
                corrupt_clone("source value incompatible with declared DerivedTransform")
            })?;
            out.push((r, derived));
        } else {
            let res_idx = count_bitmap_zeros_before(is_match, ri);
            let val = residuals
                .get(res_idx)
                .cloned()
                .ok_or_else(|| corrupt_clone("internal residual rank out of bounds"))?;
            out.push((r, val));
        }
    }
    Ok(out)
}

// =============================================================================
// Int64 Clone Elision API (e.g. `actor.process.pid` <-> `process.parent_process.pid`)
// =============================================================================

/// Encoded intra-stripe `i64` exact-clone representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I64CloneChunk {
    /// 100% of rows match `source[i]` — 0 payload bytes!
    AllMatch { row_count: usize },
    /// Partial match: compact `CLN1` payload containing 1-bit `is_clone` bitmap + zigzag residuals.
    Residual {
        matched_rows: usize,
        row_count: usize,
        bytes: Vec<u8>,
    },
}

impl I64CloneChunk {
    #[inline]
    pub fn payload_bytes(&self) -> usize {
        match self {
            Self::AllMatch { .. } => 0,
            Self::Residual { bytes, .. } => bytes.len(),
        }
    }

    #[inline]
    pub fn is_all_match(&self) -> bool {
        matches!(self, Self::AllMatch { .. })
    }

    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::AllMatch { row_count } => {
                encode_clone_header_only(WIRE_TAG_I64_EXACT_CLONE, *row_count)
            }
            Self::Residual { bytes, .. } => Ok(bytes.clone()),
        }
    }
}

fn encode_plain_zstd_i64_baseline_if_fits(
    values: &[Option<i64>],
    zstd_level: i32,
) -> Result<Option<Vec<u8>>> {
    let n = values.len();
    let Ok(n_u32) = u32::try_from(n) else {
        return Ok(None);
    };
    let present_count = values.iter().filter(|v| v.is_some()).count();
    let presence_mode: u8 = if present_count == n {
        1
    } else if present_count == 0 {
        2
    } else {
        0
    };
    let mut raw_len: usize = 5;
    if presence_mode == 0 {
        let Some(next) = raw_len.checked_add(n.div_ceil(8)) else {
            return Ok(None);
        };
        raw_len = next;
    }
    let Some(vals_bytes) = n.checked_mul(8) else {
        return Ok(None);
    };
    let Some(raw_len) = raw_len.checked_add(vals_bytes) else {
        return Ok(None);
    };
    if raw_len > MAX_ELISION_UNCOMPRESSED_BYTES {
        return Ok(None);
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
    for v in values {
        raw.extend_from_slice(&v.unwrap_or(0).to_le_bytes());
    }
    debug_assert_eq!(raw.len(), raw_len);
    Ok(Some(zstd_pool::compress(&raw, zstd_level)?))
}

/// Baseline Zstd encoding for an `Option<i64>` column (matching `writer.rs::write_presence` +
/// raw LE `i64` values) used for strict size racing in [`encode_i64_clone_column`].
///
/// Pre-validates uncompressed size with checked arithmetic before allocating.
pub fn encode_plain_zstd_i64_baseline(values: &[Option<i64>], zstd_level: i32) -> Result<Vec<u8>> {
    encode_plain_zstd_i64_baseline_if_fits(values, zstd_level)?.ok_or_else(|| {
        corrupt_clone(format!(
            "i64 baseline uncompressed size exceeds safety cap {MAX_ELISION_UNCOMPRESSED_BYTES}"
        ))
    })
}

/// Encode an `i64` column (`actor.process.pid`) as an exact clone of `source`
/// (`process.parent_process.pid`).
pub fn encode_i64_clone_column(
    source: &[Option<i64>],
    target: &[Option<i64>],
    zstd_level: i32,
) -> Result<Option<I64CloneChunk>> {
    if source.len() != target.len() {
        return Err(corrupt_clone(format!(
            "source/target i64 row count mismatch: {} != {}",
            source.len(),
            target.len()
        )));
    }
    let n = source.len();
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_ELISION_ROWS {
        return Err(corrupt_clone(format!(
            "i64 row count {n} exceeds MAX_ELISION_ROWS {MAX_ELISION_ROWS}"
        )));
    }

    let mut is_match = vec![0u8; n.div_ceil(8)];
    let mut matched_rows = 0usize;
    let mut residuals: Vec<Option<i64>> = Vec::new();
    for (i, (&s, &t)) in source.iter().zip(target.iter()).enumerate() {
        if s == t {
            is_match[i / 8] |= 1u8 << (i % 8);
            matched_rows += 1;
        } else {
            residuals.push(t);
        }
    }

    if residuals.is_empty() {
        return Ok(Some(I64CloneChunk::AllMatch { row_count: n }));
    }

    let wire = encode_i64_residual_wire(n, &is_match, &residuals, zstd_level)?;
    match encode_plain_zstd_i64_baseline_if_fits(target, zstd_level)? {
        Some(baseline) if wire.len() >= baseline.len() => Ok(None),
        Some(_) | None => Ok(Some(I64CloneChunk::Residual {
            matched_rows,
            row_count: n,
            bytes: wire,
        })),
    }
}

/// Reconstruct the exact original `i64` column from an [`I64CloneChunk`] and `source`.
pub fn decode_i64_clone_column(
    chunk: &I64CloneChunk,
    source: &[Option<i64>],
) -> Result<Vec<Option<i64>>> {
    match chunk {
        I64CloneChunk::AllMatch { row_count } => {
            if *row_count != source.len() {
                return Err(corrupt_clone(format!(
                    "i64 AllMatch row_count {row_count} != source.len() {}",
                    source.len()
                )));
            }
            Ok(source.to_vec())
        }
        I64CloneChunk::Residual { bytes, .. } => decode_i64_clone_bytes(bytes, source),
    }
}

/// Reconstruct the exact original `i64` column from a self-contained `CLN1` byte blob.
pub fn decode_i64_clone_bytes(bytes: &[u8], source: &[Option<i64>]) -> Result<Vec<Option<i64>>> {
    let hdr = parse_clone_header(bytes, source.len())?;
    if hdr.transform_tag != WIRE_TAG_I64_EXACT_CLONE {
        return Err(corrupt_clone(format!(
            "expected i64 exact clone tag {WIRE_TAG_I64_EXACT_CLONE}, got {}",
            hdr.transform_tag
        )));
    }
    let n = hdr.row_count;
    if hdr.all_match {
        if bytes.len() != CLONE_CODEC_HEADER_LEN {
            return Err(corrupt_clone(
                "trailing bytes after i64 AllMatch CLN1 header",
            ));
        }
        return Ok(source.to_vec());
    }

    let body = decode_clone_body(bytes, &hdr)?;
    let mut pos = 0usize;
    let is_match = read_bitmap(&body, &mut pos, n, "is_clone", "CloneElision")?;
    let matched = count_bitmap_ones(is_match, n);
    let residual_count = n.saturating_sub(matched);
    if residual_count == 0 {
        return Err(corrupt_clone(
            "CLN1 i64 residual payload has 0 residuals without ALL_MATCH flag",
        ));
    }

    let residuals = read_optional_i64s(&body, &mut pos, residual_count, hdr.null_mode)?;
    if pos != body.len() {
        return Err(corrupt_clone(format!(
            "trailing bytes in CLN1 i64 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(n);
    let mut r_iter = residuals.into_iter();
    for (i, &s) in source.iter().enumerate() {
        if get_bit(is_match, i) {
            out.push(s);
        } else {
            let r = r_iter
                .next()
                .ok_or_else(|| corrupt_clone("internal i64 residual count mismatch"))?;
            out.push(r);
        }
    }
    Ok(out)
}

/// Sparsely reconstruct ONLY `selected_rows` from a self-contained `i64` `CLN1` blob.
pub fn decode_i64_clone_bytes_for_rows<F>(
    bytes: &[u8],
    row_count: usize,
    selected_rows: &[u32],
    source_at: F,
) -> Result<Vec<(u32, Option<i64>)>>
where
    F: Fn(usize) -> Result<Option<i64>>,
{
    let hdr = parse_clone_header(bytes, row_count)?;
    if hdr.transform_tag != WIRE_TAG_I64_EXACT_CLONE {
        return Err(corrupt_clone(format!(
            "expected i64 exact clone tag {WIRE_TAG_I64_EXACT_CLONE}, got {}",
            hdr.transform_tag
        )));
    }
    let n = hdr.row_count;
    if hdr.all_match {
        if bytes.len() != CLONE_CODEC_HEADER_LEN {
            return Err(corrupt_clone(
                "trailing bytes after i64 AllMatch CLN1 header",
            ));
        }
        let mut out = Vec::with_capacity(selected_rows.len());
        for &r in selected_rows {
            let ri = r as usize;
            if ri >= n {
                return Err(corrupt_clone(format!(
                    "selected row {ri} out of bounds for row_count {n}"
                )));
            }
            out.push((r, source_at(ri)?));
        }
        return Ok(out);
    }

    let body = decode_clone_body(bytes, &hdr)?;
    let mut pos = 0usize;
    let is_match = read_bitmap(&body, &mut pos, n, "is_clone", "CloneElision")?;
    let matched = count_bitmap_ones(is_match, n);
    let residual_count = n.saturating_sub(matched);
    if residual_count == 0 {
        return Err(corrupt_clone(
            "CLN1 i64 residual payload has 0 residuals without ALL_MATCH flag",
        ));
    }
    let residuals = read_optional_i64s(&body, &mut pos, residual_count, hdr.null_mode)?;
    if pos != body.len() {
        return Err(corrupt_clone(format!(
            "trailing bytes in CLN1 i64 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(selected_rows.len());
    for &r in selected_rows {
        let ri = r as usize;
        if ri >= n {
            return Err(corrupt_clone(format!(
                "selected row {ri} out of bounds for row_count {n}"
            )));
        }
        if get_bit(is_match, ri) {
            out.push((r, source_at(ri)?));
        } else {
            let res_idx = count_bitmap_zeros_before(is_match, ri);
            let val = *residuals
                .get(res_idx)
                .ok_or_else(|| corrupt_clone("internal i64 residual rank out of bounds"))?;
            out.push((r, val));
        }
    }
    Ok(out)
}

// =============================================================================
// Functional Dependency (FD) Table Elision API (`FDE1`)
// =============================================================================

/// Compact, sorted `key: i64 -> value: String` lookup table (`<= 256` entries) for functional
/// dependency elision (`type_uid -> activity_name`, `class_uid -> class_name`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdTable {
    /// Strictly ascending unique `i64` keys mapped to their canonical string labels.
    entries: Vec<(i64, String)>,
}

impl FdTable {
    /// Build a validated [`FdTable`] from `(key, value)` pairs, sorting by key and rejecting
    /// duplicate keys or oversized tables (`> MAX_FD_ENTRIES`).
    pub fn from_entries(mut entries: Vec<(i64, String)>) -> Result<Self> {
        if entries.len() > MAX_FD_ENTRIES {
            return Err(corrupt_fd(format!(
                "FD table entries {} exceeds cap {MAX_FD_ENTRIES}",
                entries.len()
            )));
        }
        entries.sort_by_key(|(k, _)| *k);
        for w in entries.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(corrupt_fd(format!("duplicate key {} in FD table", w[0].0)));
            }
        }
        Ok(Self { entries })
    }

    #[inline]
    pub fn entries(&self) -> &[(i64, String)] {
        &self.entries
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `O(log |X|)` binary-search lookup of `key` in the sorted FD table.
    #[inline]
    pub fn lookup(&self, key: i64) -> Option<&str> {
        self.entries
            .binary_search_by_key(&key, |(k, _)| *k)
            .ok()
            .map(|idx| self.entries[idx].1.as_str())
    }
}

/// `O(|X|)` predicate pushdown helper: returns all `i64` keys in `fd_table` whose mapped label
/// equals `target_val` exactly (in sorted ascending key order).
///
/// # Precondition
/// Pure integer-key pushdown using `eval_fd_eq_keys` alone is sound **ONLY** when
/// [`decode_fd_table`] reports `has_exceptions == false`. Whenever `has_exceptions == true`,
/// callers **MUST** evaluate residual exceptions via [`eval_fd_eq_mask`] (an exception row may
/// hold `target_val` with a `None` or different key, or override a matching key to another label
/// or `None`).
pub fn eval_fd_eq_keys(fd_table: &FdTable, target_val: &str) -> Vec<i64> {
    fd_table
        .entries
        .iter()
        .filter_map(|(k, v)| if v == target_val { Some(*k) } else { None })
        .collect()
}

/// `O(|X|)` predicate pushdown helper supporting exact or ASCII case-insensitive matching.
///
/// # Precondition
/// Sufficient alone for whole-stripe pushdown **ONLY** when `has_exceptions == false`; callers
/// **MUST** use [`eval_fd_eq_mask`] whenever `has_exceptions == true`.
pub fn eval_fd_eq_keys_ci(
    fd_table: &FdTable,
    target_val: &str,
    case_insensitive: bool,
) -> Vec<i64> {
    let target_lower = case_insensitive.then(|| target_val.to_lowercase());
    let target_is_ascii = target_val.is_ascii();
    fd_table
        .entries
        .iter()
        .filter_map(|(k, v)| {
            let hit = if case_insensitive {
                if target_is_ascii && v.is_ascii() {
                    v.eq_ignore_ascii_case(target_val)
                } else {
                    v.to_lowercase() == *target_lower.as_deref().unwrap_or("")
                }
            } else {
                v == target_val
            };
            if hit {
                Some(*k)
            } else {
                None
            }
        })
        .collect()
}

/// Encode `values` using functional dependency `keys -> values` (`FDE1` wire format).
///
/// Builds the optimal `<= 256`-entry `FdTable` (picking the mode label per key, top 256 keys by
/// explained row count). Returns:
/// - `Ok(Some(bytes))` iff the table explains `>= 95%` of non-null `values` rows AND the encoded
///   `FDE1` payload is strictly smaller than plain `ZstdStrings` at `zstd_level`.
/// - `Ok(None)` if empty, all-null, `< 95%` explained, or not smaller than `ZstdStrings`.
pub fn encode_fd_column(
    keys: &[Option<i64>],
    values: &[Option<&str>],
    zstd_level: i32,
) -> Result<Option<Vec<u8>>> {
    if keys.len() != values.len() {
        return Err(corrupt_fd(format!(
            "keys/values row count mismatch: {} != {}",
            keys.len(),
            values.len()
        )));
    }
    let n = keys.len();
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_ELISION_ROWS {
        return Err(corrupt_fd(format!(
            "FD row count {n} exceeds MAX_ELISION_ROWS {MAX_ELISION_ROWS}"
        )));
    }

    // Count `(key -> value -> freq)` across rows where both key and value are non-null.
    let mut non_null_values = 0usize;
    let mut per_key: HashMap<i64, HashMap<&str, usize>> = HashMap::new();
    for (&k_opt, &v_opt) in keys.iter().zip(values.iter()) {
        if let Some(v) = v_opt {
            non_null_values += 1;
            if let Some(k) = k_opt {
                if v.len() <= MAX_FD_VALUE_BYTES {
                    *per_key.entry(k).or_default().entry(v).or_insert(0) += 1;
                }
            }
        }
    }
    if non_null_values == 0 || per_key.is_empty() {
        return Ok(None);
    }

    // For each key, pick the mode label (tie-broken lexicographically for determinism).
    let mut candidates: Vec<(i64, &str, usize)> = Vec::with_capacity(per_key.len());
    for (k, val_counts) in per_key {
        let mut best_v = "";
        let mut best_cnt = 0usize;
        for (v, cnt) in val_counts {
            if cnt > best_cnt || (cnt == best_cnt && v < best_v) {
                best_cnt = cnt;
                best_v = v;
            }
        }
        candidates.push((k, best_v, best_cnt));
    }

    // Keep at most `MAX_FD_ENTRIES` keys explaining the most rows.
    if candidates.len() > MAX_FD_ENTRIES {
        candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        candidates.truncate(MAX_FD_ENTRIES);
    }

    let entries: Vec<(i64, String)> = candidates
        .into_iter()
        .map(|(k, v, _)| (k, v.to_owned()))
        .collect();
    let fd_table = FdTable::from_entries(entries)?;

    // Measure exact coverage & build `matches_fd` bitmap + exception stream.
    let mut matches_fd = vec![0u8; n.div_ceil(8)];
    let mut explained_non_null = 0usize;
    let mut exceptions: Vec<Option<&str>> = Vec::new();

    for (i, (&k_opt, &v_opt)) in keys.iter().zip(values.iter()).enumerate() {
        let predicted: Option<&str> = k_opt.and_then(|k| fd_table.lookup(k));
        if predicted == v_opt {
            matches_fd[i / 8] |= 1u8 << (i % 8);
            if v_opt.is_some() {
                explained_non_null += 1;
            }
        } else {
            exceptions.push(v_opt);
        }
    }

    // Require `>= 95%` of non-null rows explained.
    if explained_non_null.saturating_mul(100) < non_null_values.saturating_mul(FD_MIN_EXPLAINED_PCT)
    {
        return Ok(None);
    }

    let wire = encode_fd_wire(n, &fd_table, &matches_fd, &exceptions, zstd_level)?;
    match encode_plain_zstd_strings_baseline_if_fits(values, zstd_level)? {
        Some(baseline) if wire.len() >= baseline.len() => Ok(None),
        Some(_) | None => Ok(Some(wire)),
    }
}

/// Inspect the FD lookup table and whether the encoded `FDE1` chunk carries residual exceptions.
pub fn decode_fd_table(bytes: &[u8], expected_rows: usize) -> Result<(FdTable, bool)> {
    let (hdr, body) = decode_fd_envelope(bytes, expected_rows)?;
    let mut pos = 0usize;
    let table = read_fd_table(&body, &mut pos)?;
    if !hdr.has_exceptions && pos != body.len() {
        return Err(corrupt_fd(
            "trailing bytes in exception-free FDE1 payload",
        ));
    }
    Ok((table, hdr.has_exceptions))
}

/// Reconstruct the exact original string column from an `FDE1` payload and its `keys` column.
pub fn decode_fd_column(bytes: &[u8], keys: &[Option<i64>]) -> Result<Vec<Option<String>>> {
    let n = keys.len();
    let (hdr, body) = decode_fd_envelope(bytes, n)?;
    let mut pos = 0usize;
    let table = read_fd_table(&body, &mut pos)?;

    if !hdr.has_exceptions {
        if pos != body.len() {
            return Err(corrupt_fd(
                "trailing bytes in exception-free FDE1 payload",
            ));
        }
        let mut out = Vec::with_capacity(n);
        for &k_opt in keys {
            out.push(k_opt.and_then(|k| table.lookup(k).map(str::to_owned)));
        }
        return Ok(out);
    }

    let matches_fd = read_bitmap(&body, &mut pos, n, "matches_fd", "FdElision")?;
    let matched = count_bitmap_ones(matches_fd, n);
    let exc_count = n.saturating_sub(matched);
    if exc_count == 0 {
        return Err(corrupt_fd(
            "FDE1 has_exceptions flag set with 0 exception rows",
        ));
    }
    let exceptions =
        read_optional_strings(&body, &mut pos, exc_count, hdr.null_mode, "FdElision")?;
    if pos != body.len() {
        return Err(corrupt_fd(format!(
            "trailing bytes in FDE1 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(n);
    let mut exc_iter = exceptions.into_iter();
    for (i, &k_opt) in keys.iter().enumerate() {
        if get_bit(matches_fd, i) {
            out.push(k_opt.and_then(|k| table.lookup(k).map(str::to_owned)));
        } else {
            let exc = exc_iter
                .next()
                .ok_or_else(|| corrupt_fd("internal FD exception count mismatch"))?;
            out.push(exc);
        }
    }
    Ok(out)
}

/// Sparsely reconstruct ONLY `selected_rows` from an `FDE1` payload without touching unhydrated
/// key rows outside `selected_rows`.
pub fn decode_fd_column_for_rows<F>(
    bytes: &[u8],
    row_count: usize,
    selected_rows: &[u32],
    key_at: F,
) -> Result<Vec<(u32, Option<String>)>>
where
    F: Fn(usize) -> Result<Option<i64>>,
{
    let (hdr, body) = decode_fd_envelope(bytes, row_count)?;
    let n = row_count;
    let mut pos = 0usize;
    let table = read_fd_table(&body, &mut pos)?;

    if !hdr.has_exceptions {
        if pos != body.len() {
            return Err(corrupt_fd(
                "trailing bytes in exception-free FDE1 payload",
            ));
        }
        let mut out = Vec::with_capacity(selected_rows.len());
        for &r in selected_rows {
            let ri = r as usize;
            if ri >= n {
                return Err(corrupt_fd(format!(
                    "selected row {ri} out of bounds for row_count {n}"
                )));
            }
            let val = key_at(ri)?.and_then(|k| table.lookup(k).map(str::to_owned));
            out.push((r, val));
        }
        return Ok(out);
    }

    let matches_fd = read_bitmap(&body, &mut pos, n, "matches_fd", "FdElision")?;
    let matched = count_bitmap_ones(matches_fd, n);
    let exc_count = n.saturating_sub(matched);
    if exc_count == 0 {
        return Err(corrupt_fd(
            "FDE1 has_exceptions flag set with 0 exception rows",
        ));
    }
    let exceptions =
        read_optional_strings(&body, &mut pos, exc_count, hdr.null_mode, "FdElision")?;
    if pos != body.len() {
        return Err(corrupt_fd(format!(
            "trailing bytes in FDE1 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let mut out = Vec::with_capacity(selected_rows.len());
    for &r in selected_rows {
        let ri = r as usize;
        if ri >= n {
            return Err(corrupt_fd(format!(
                "selected row {ri} out of bounds for row_count {n}"
            )));
        }
        if get_bit(matches_fd, ri) {
            let val = key_at(ri)?.and_then(|k| table.lookup(k).map(str::to_owned));
            out.push((r, val));
        } else {
            let exc_idx = count_bitmap_zeros_before(matches_fd, ri);
            let exc = exceptions
                .get(exc_idx)
                .cloned()
                .ok_or_else(|| corrupt_fd("internal FD exception rank out of bounds"))?;
            out.push((r, exc));
        }
    }
    Ok(out)
}

/// Evaluate exact or case-insensitive equality directly over an `FDE1` column using `O(|X|)`
/// [`eval_fd_eq_keys_ci`] pushdown on FD-matched rows plus direct exception checks on residual
/// rows. Matches brute-force string equality 100%.
pub fn eval_fd_eq_mask(
    bytes: &[u8],
    keys: &[Option<i64>],
    target_val: &str,
    case_insensitive: bool,
) -> Result<Vec<bool>> {
    let n = keys.len();
    let (hdr, body) = decode_fd_envelope(bytes, n)?;
    let mut pos = 0usize;
    let table = read_fd_table(&body, &mut pos)?;
    let matching_keys = eval_fd_eq_keys_ci(&table, target_val, case_insensitive);

    let key_hits = |k_opt: Option<i64>| -> bool {
        match k_opt {
            Some(k) => match matching_keys.len() {
                0 => false,
                1 => k == matching_keys[0],
                _ => matching_keys.binary_search(&k).is_ok(),
            },
            None => false,
        }
    };

    if !hdr.has_exceptions {
        if pos != body.len() {
            return Err(corrupt_fd(
                "trailing bytes in exception-free FDE1 payload",
            ));
        }
        return Ok(keys.iter().map(|&k| key_hits(k)).collect());
    }

    let matches_fd = read_bitmap(&body, &mut pos, n, "matches_fd", "FdElision")?;
    let matched = count_bitmap_ones(matches_fd, n);
    let exc_count = n.saturating_sub(matched);
    if exc_count == 0 {
        return Err(corrupt_fd(
            "FDE1 has_exceptions flag set with 0 exception rows",
        ));
    }
    let exceptions =
        read_optional_strings(&body, &mut pos, exc_count, hdr.null_mode, "FdElision")?;
    if pos != body.len() {
        return Err(corrupt_fd(format!(
            "trailing bytes in FDE1 body: consumed {pos} of {}",
            body.len()
        )));
    }

    let target_lower = case_insensitive.then(|| target_val.to_lowercase());
    let target_is_ascii = target_val.is_ascii();
    let mut out = Vec::with_capacity(n);
    let mut exc_iter = exceptions.into_iter();
    for (i, &k_opt) in keys.iter().enumerate() {
        if get_bit(matches_fd, i) {
            out.push(key_hits(k_opt));
        } else {
            let exc = exc_iter
                .next()
                .ok_or_else(|| corrupt_fd("internal FD exception count mismatch"))?;
            let hit = match exc {
                Some(ref s) => {
                    if case_insensitive {
                        if target_is_ascii && s.is_ascii() {
                            s.eq_ignore_ascii_case(target_val)
                        } else {
                            s.to_lowercase() == *target_lower.as_deref().unwrap_or("")
                        }
                    } else {
                        s == target_val
                    }
                }
                None => false,
            };
            out.push(hit);
        }
    }
    Ok(out)
}

// =============================================================================
// Internal Wire Encoders & CF4-Hardened Decoders
// =============================================================================

fn encode_clone_header_only(transform_tag: u8, row_count: usize) -> Result<Vec<u8>> {
    if row_count > MAX_ELISION_ROWS {
        return Err(corrupt_clone(format!(
            "row count {row_count} exceeds MAX_ELISION_ROWS {MAX_ELISION_ROWS}"
        )));
    }
    let row_count_u32 =
        u32::try_from(row_count).map_err(|_| corrupt_clone("row count overflows u32"))?;
    let mut out = Vec::with_capacity(CLONE_CODEC_HEADER_LEN);
    out.extend_from_slice(&CLONE_CODEC_MAGIC);
    out.push(CLONE_CODEC_VERSION);
    out.push(transform_tag);
    out.push(CLONE_FLAG_ALL_MATCH);
    out.push(0); // reserved
    out.extend_from_slice(&row_count_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    Ok(out)
}

fn encode_str_residual_wire(
    transform_tag: u8,
    row_count: usize,
    is_match: &[u8],
    residuals: &[Option<&str>],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    let opt_len = optional_strings_encoded_len(residuals, "CloneElision")?;
    let total_len = is_match
        .len()
        .checked_add(opt_len)
        .ok_or_else(|| corrupt_clone("CLN1 residual body size overflow"))?;
    ensure_elision_body_cap(total_len, "CloneElision")?;
    let mut body = Vec::with_capacity(total_len);
    body.extend_from_slice(is_match);
    let null_mode = write_optional_strings(residuals, &mut body, "CloneElision")?;
    debug_assert_eq!(body.len(), total_len);
    wrap_clone_envelope(transform_tag, row_count, null_mode, &body, zstd_level)
}

fn encode_i64_residual_wire(
    row_count: usize,
    is_match: &[u8],
    residuals: &[Option<i64>],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    let opt_len = optional_i64s_encoded_len(residuals)?;
    let total_len = is_match
        .len()
        .checked_add(opt_len)
        .ok_or_else(|| corrupt_clone("CLN1 i64 residual body size overflow"))?;
    ensure_elision_body_cap(total_len, "CloneElision")?;
    let mut body = Vec::with_capacity(total_len);
    body.extend_from_slice(is_match);
    let null_mode = write_optional_i64s(residuals, &mut body);
    debug_assert_eq!(body.len(), total_len);
    wrap_clone_envelope(
        WIRE_TAG_I64_EXACT_CLONE,
        row_count,
        null_mode,
        &body,
        zstd_level,
    )
}

fn wrap_clone_envelope(
    transform_tag: u8,
    row_count: usize,
    null_mode: u8,
    body: &[u8],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    ensure_elision_body_cap(body.len(), "CloneElision")?;
    let row_count_u32 =
        u32::try_from(row_count).map_err(|_| corrupt_clone("row count overflows u32"))?;
    let body_len_u32 =
        u32::try_from(body.len()).map_err(|_| corrupt_clone("body length overflows u32"))?;

    let compressed = zstd_pool::compress(body, zstd_level)?;
    let (stored, is_compressed) = if compressed.len() < body.len() {
        (compressed, true)
    } else {
        (body.to_vec(), false)
    };

    let mut flags = (null_mode << CLONE_NULL_MODE_SHIFT) & CLONE_NULL_MODE_MASK;
    if is_compressed {
        flags |= CLONE_FLAG_COMPRESSED;
    }

    let mut out = Vec::with_capacity(CLONE_CODEC_HEADER_LEN + stored.len());
    out.extend_from_slice(&CLONE_CODEC_MAGIC);
    out.push(CLONE_CODEC_VERSION);
    out.push(transform_tag);
    out.push(flags);
    out.push(0); // reserved
    out.extend_from_slice(&row_count_u32.to_le_bytes());
    out.extend_from_slice(&body_len_u32.to_le_bytes());
    out.extend_from_slice(&stored);
    Ok(out)
}

struct ParsedCloneHeader {
    transform_tag: u8,
    all_match: bool,
    compressed: bool,
    null_mode: u8,
    row_count: usize,
    uncompressed_body_len: usize,
}

fn parse_clone_header(bytes: &[u8], expected_rows: usize) -> Result<ParsedCloneHeader> {
    if bytes.len() < CLONE_CODEC_HEADER_LEN {
        return Err(corrupt_clone(format!(
            "truncated CLN1 header: {} < {CLONE_CODEC_HEADER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..4] != CLONE_CODEC_MAGIC {
        return Err(corrupt_clone(format!(
            "invalid CLN1 magic: {:?}",
            &bytes[0..4]
        )));
    }
    let version = bytes[4];
    if version != CLONE_CODEC_VERSION {
        return Err(StorageError::UnsupportedVersion(u32::from(version)));
    }
    let transform_tag = bytes[5];
    let flags = bytes[6];
    let reserved = bytes[7];
    if reserved != 0 {
        return Err(corrupt_clone(format!(
            "non-zero reserved byte in CLN1 header: {reserved:#04x}"
        )));
    }
    if (flags & !CLONE_KNOWN_FLAGS_MASK) != 0 {
        return Err(corrupt_clone(format!(
            "unknown reserved flags in CLN1 header: {flags:#04x}"
        )));
    }
    let all_match = (flags & CLONE_FLAG_ALL_MATCH) != 0;
    let compressed = (flags & CLONE_FLAG_COMPRESSED) != 0;
    let null_mode = (flags & CLONE_NULL_MODE_MASK) >> CLONE_NULL_MODE_SHIFT;
    if null_mode > NULL_MODE_MIXED {
        return Err(corrupt_clone(format!(
            "invalid CLN1 null_mode: {null_mode}"
        )));
    }
    if all_match && (compressed || null_mode != 0) {
        return Err(corrupt_clone(
            "CLN1 ALL_MATCH cannot combine with compressed or non-zero null_mode",
        ));
    }
    let row_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if row_count > MAX_ELISION_ROWS {
        return Err(corrupt_clone(format!(
            "CLN1 row count {row_count} exceeds cap {MAX_ELISION_ROWS}"
        )));
    }
    if row_count != expected_rows {
        return Err(corrupt_clone(format!(
            "CLN1 row count mismatch: header has {row_count}, expected {expected_rows}"
        )));
    }
    let uncompressed_body_len =
        u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if uncompressed_body_len > MAX_ELISION_UNCOMPRESSED_BYTES {
        return Err(corrupt_clone(format!(
            "CLN1 body length {uncompressed_body_len} exceeds cap {MAX_ELISION_UNCOMPRESSED_BYTES}"
        )));
    }
    if all_match && uncompressed_body_len != 0 {
        return Err(corrupt_clone(
            "CLN1 ALL_MATCH requires uncompressed_body_len == 0",
        ));
    }
    Ok(ParsedCloneHeader {
        transform_tag,
        all_match,
        compressed,
        null_mode,
        row_count,
        uncompressed_body_len,
    })
}

fn decode_clone_body(bytes: &[u8], hdr: &ParsedCloneHeader) -> Result<Vec<u8>> {
    let payload = &bytes[CLONE_CODEC_HEADER_LEN..];
    if hdr.compressed {
        zstd_decompress_exact_checked(
            "CloneElision",
            payload,
            hdr.uncompressed_body_len,
            MAX_ELISION_UNCOMPRESSED_BYTES,
        )
    } else {
        if payload.len() != hdr.uncompressed_body_len {
            return Err(corrupt_clone(format!(
                "CLN1 raw payload len {} != header {}",
                payload.len(),
                hdr.uncompressed_body_len
            )));
        }
        Ok(payload.to_vec())
    }
}

fn encode_fd_wire(
    row_count: usize,
    fd_table: &FdTable,
    matches_fd: &[u8],
    exceptions: &[Option<&str>],
    zstd_level: i32,
) -> Result<Vec<u8>> {
    let mut total_len = varint_u32_len(fd_table.len() as u32);
    for (k, v) in fd_table.entries() {
        let v_len = u32::try_from(v.len()).map_err(|_| corrupt_fd("FD value exceeds u32"))?;
        total_len = total_len
            .checked_add(zigzag_i64_len(*k))
            .and_then(|s| s.checked_add(varint_u32_len(v_len)))
            .and_then(|s| s.checked_add(v.len()))
            .ok_or_else(|| corrupt_fd("FD table byte length overflow"))?;
        ensure_elision_body_cap(total_len, "FdElision")?;
    }
    let has_exceptions = !exceptions.is_empty();
    if has_exceptions {
        let exc_len = optional_strings_encoded_len(exceptions, "FdElision")?;
        total_len = total_len
            .checked_add(matches_fd.len())
            .and_then(|s| s.checked_add(exc_len))
            .ok_or_else(|| corrupt_fd("FD body length overflow"))?;
        ensure_elision_body_cap(total_len, "FdElision")?;
    }

    let mut body = Vec::with_capacity(total_len);
    write_varint_u32(fd_table.len() as u32, &mut body);
    for (k, v) in fd_table.entries() {
        write_zigzag_i64(*k, &mut body);
        write_varint_u32(v.len() as u32, &mut body);
        body.extend_from_slice(v.as_bytes());
    }

    let null_mode = if has_exceptions {
        body.extend_from_slice(matches_fd);
        write_optional_strings(exceptions, &mut body, "FdElision")?
    } else {
        0
    };
    debug_assert_eq!(body.len(), total_len);
    let row_count_u32 =
        u32::try_from(row_count).map_err(|_| corrupt_fd("FD row count overflows u32"))?;
    let body_len_u32 =
        u32::try_from(body.len()).map_err(|_| corrupt_fd("FD body length overflows u32"))?;

    let compressed = zstd_pool::compress(&body, zstd_level)?;
    let (stored, is_compressed) = if compressed.len() < body.len() {
        (compressed, true)
    } else {
        (body, false)
    };

    let mut flags = 0u8;
    if has_exceptions {
        flags |= FD_FLAG_HAS_EXCEPTIONS;
        flags |= (null_mode << FD_NULL_MODE_SHIFT) & FD_NULL_MODE_MASK;
    }
    if is_compressed {
        flags |= FD_FLAG_COMPRESSED;
    }

    let mut out = Vec::with_capacity(FD_CODEC_HEADER_LEN + stored.len());
    out.extend_from_slice(&FD_CODEC_MAGIC);
    out.push(FD_CODEC_VERSION);
    out.push(flags);
    out.extend_from_slice(&row_count_u32.to_le_bytes());
    out.extend_from_slice(&body_len_u32.to_le_bytes());
    out.extend_from_slice(&stored);
    Ok(out)
}

struct ParsedFdHeader {
    has_exceptions: bool,
    null_mode: u8,
}

fn decode_fd_envelope(bytes: &[u8], expected_rows: usize) -> Result<(ParsedFdHeader, Vec<u8>)> {
    if bytes.len() < FD_CODEC_HEADER_LEN {
        return Err(corrupt_fd(format!(
            "truncated FDE1 header: {} < {FD_CODEC_HEADER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..4] != FD_CODEC_MAGIC {
        return Err(corrupt_fd(format!("invalid FDE1 magic: {:?}", &bytes[0..4])));
    }
    let version = bytes[4];
    if version != FD_CODEC_VERSION {
        return Err(StorageError::UnsupportedVersion(u32::from(version)));
    }
    let flags = bytes[5];
    if (flags & !FD_KNOWN_FLAGS_MASK) != 0 {
        return Err(corrupt_fd(format!(
            "unknown reserved flags in FDE1 header: {flags:#04x}"
        )));
    }
    let has_exceptions = (flags & FD_FLAG_HAS_EXCEPTIONS) != 0;
    let compressed = (flags & FD_FLAG_COMPRESSED) != 0;
    let null_mode = (flags & FD_NULL_MODE_MASK) >> FD_NULL_MODE_SHIFT;
    if null_mode > NULL_MODE_MIXED {
        return Err(corrupt_fd(format!("invalid FDE1 null_mode: {null_mode}")));
    }
    if !has_exceptions && null_mode != 0 {
        return Err(corrupt_fd(
            "FDE1 non-zero null_mode without HAS_EXCEPTIONS flag",
        ));
    }
    let row_count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if row_count > MAX_ELISION_ROWS {
        return Err(corrupt_fd(format!(
            "FDE1 row count {row_count} exceeds cap {MAX_ELISION_ROWS}"
        )));
    }
    if row_count != expected_rows {
        return Err(corrupt_fd(format!(
            "FDE1 row count mismatch: header has {row_count}, expected {expected_rows}"
        )));
    }
    let uncompressed_body_len =
        u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    if uncompressed_body_len > MAX_ELISION_UNCOMPRESSED_BYTES {
        return Err(corrupt_fd(format!(
            "FDE1 body len {uncompressed_body_len} exceeds cap {MAX_ELISION_UNCOMPRESSED_BYTES}"
        )));
    }

    let payload = &bytes[FD_CODEC_HEADER_LEN..];
    let body = if compressed {
        zstd_decompress_exact_checked(
            "FdElision",
            payload,
            uncompressed_body_len,
            MAX_ELISION_UNCOMPRESSED_BYTES,
        )?
    } else {
        if payload.len() != uncompressed_body_len {
            return Err(corrupt_fd(format!(
                "FDE1 raw payload len {} != header {}",
                payload.len(),
                uncompressed_body_len
            )));
        }
        payload.to_vec()
    };

    Ok((
        ParsedFdHeader {
            has_exceptions,
            null_mode,
        },
        body,
    ))
}

fn read_fd_table(body: &[u8], pos: &mut usize) -> Result<FdTable> {
    let entry_count = read_varint_u32_with_kind(body, pos, "FdElision")? as usize;
    if entry_count > MAX_FD_ENTRIES {
        return Err(corrupt_fd(format!(
            "FDE1 entry_count {entry_count} exceeds cap {MAX_FD_ENTRIES}"
        )));
    }
    if entry_count.saturating_mul(2) > body.len().saturating_sub(*pos) {
        return Err(corrupt_fd(format!(
            "FDE1 entry_count {entry_count} exceeds remaining bytes {}",
            body.len().saturating_sub(*pos)
        )));
    }
    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_key: Option<i64> = None;
    for _ in 0..entry_count {
        let key = read_zigzag_i64(body, pos, "FdElision")?;
        if let Some(prev) = prev_key {
            if key <= prev {
                return Err(corrupt_fd(format!(
                    "FDE1 table keys must be strictly ascending: {key} <= {prev}"
                )));
            }
        }
        prev_key = Some(key);
        let v_len = read_varint_u32_with_kind(body, pos, "FdElision")? as usize;
        if v_len > MAX_FD_VALUE_BYTES {
            return Err(corrupt_fd(format!(
                "FDE1 value len {v_len} exceeds cap {MAX_FD_VALUE_BYTES}"
            )));
        }
        let slice = read_slice(body, pos, v_len, "FD lookup value", "FdElision")?;
        let s = std::str::from_utf8(slice)
            .map_err(|e| corrupt_fd(format!("invalid UTF-8 in FD value: {e}")))?;
        entries.push((key, s.to_owned()));
    }
    Ok(FdTable { entries })
}

// =============================================================================
// Shared Residual Stream Helpers (Strings, i64s, Bitmaps, ZigZag Varints)
// =============================================================================

fn optional_strings_encoded_len(items: &[Option<&str>], kind: &'static str) -> Result<usize> {
    let some_count = items.iter().filter(|v| v.is_some()).count();
    if some_count == 0 {
        return Ok(0);
    }
    let mut total = if some_count == items.len() {
        0usize
    } else {
        items.len().div_ceil(8)
    };
    for s in items.iter().filter_map(|v| *v) {
        let len_u32 = u32::try_from(s.len()).map_err(|_| StorageError::Corrupt {
            kind,
            detail: "residual string exceeds u32".into(),
        })?;
        total = total
            .checked_add(varint_u32_len(len_u32))
            .and_then(|v| v.checked_add(s.len()))
            .ok_or_else(|| StorageError::Corrupt {
                kind,
                detail: "residual string stream byte length overflow".into(),
            })?;
        ensure_elision_body_cap(total, kind)?;
    }
    Ok(total)
}

fn write_optional_strings(
    items: &[Option<&str>],
    out: &mut Vec<u8>,
    kind: &'static str,
) -> Result<u8> {
    let needed = optional_strings_encoded_len(items, kind)?;
    let final_len = out
        .len()
        .checked_add(needed)
        .ok_or_else(|| StorageError::Corrupt {
            kind,
            detail: "residual body length overflow".into(),
        })?;
    ensure_elision_body_cap(final_len, kind)?;

    let some_count = items.iter().filter(|v| v.is_some()).count();
    if some_count == 0 {
        return Ok(NULL_MODE_ALL_NONE);
    }
    let mode = if some_count == items.len() {
        NULL_MODE_ALL_SOME
    } else {
        let bm_start = out.len();
        out.resize(bm_start + items.len().div_ceil(8), 0);
        for (i, v) in items.iter().enumerate() {
            if v.is_some() {
                out[bm_start + i / 8] |= 1u8 << (i % 8);
            }
        }
        NULL_MODE_MIXED
    };

    for s in items.iter().filter_map(|v| *v) {
        write_varint_u32(s.len() as u32, out);
    }
    for s in items.iter().filter_map(|v| *v) {
        out.extend_from_slice(s.as_bytes());
    }
    Ok(mode)
}

fn read_optional_strings(
    body: &[u8],
    pos: &mut usize,
    count: usize,
    null_mode: u8,
    kind: &'static str,
) -> Result<Vec<Option<String>>> {
    let err = |detail: String| StorageError::Corrupt { kind, detail };
    if null_mode == NULL_MODE_ALL_NONE {
        return Ok(vec![None; count]);
    }
    let presence = if null_mode == NULL_MODE_MIXED {
        Some(read_bitmap(body, pos, count, "residual presence", kind)?)
    } else {
        None
    };
    let some_count = match presence {
        Some(bm) => count_bitmap_ones(bm, count),
        None => count,
    };
    if some_count > body.len().saturating_sub(*pos) {
        return Err(err("residual string count exceeds remaining bytes".into()));
    }
    let mut lens = Vec::with_capacity(some_count);
    let mut total_bytes = 0usize;
    for _ in 0..some_count {
        let l = read_varint_u32_with_kind(body, pos, kind)? as usize;
        total_bytes = total_bytes
            .checked_add(l)
            .ok_or_else(|| err("residual string total bytes overflow".into()))?;
        lens.push(l);
    }
    if total_bytes > body.len().saturating_sub(*pos) {
        return Err(err("truncated residual string payload".into()));
    }

    let mut out = Vec::with_capacity(count);
    let mut l_iter = lens.into_iter();
    for i in 0..count {
        let is_some = presence.is_none_or(|bm| get_bit(bm, i));
        if !is_some {
            out.push(None);
        } else {
            let l = l_iter
                .next()
                .ok_or_else(|| err("internal residual length count mismatch".into()))?;
            let slice = read_slice(body, pos, l, "residual UTF-8 string", kind)?;
            let s = std::str::from_utf8(slice)
                .map_err(|e| err(format!("invalid UTF-8 in residual: {e}")))?;
            out.push(Some(s.to_owned()));
        }
    }
    Ok(out)
}

fn optional_i64s_encoded_len(items: &[Option<i64>]) -> Result<usize> {
    let some_count = items.iter().filter(|v| v.is_some()).count();
    if some_count == 0 {
        return Ok(0);
    }
    let mut total = if some_count == items.len() {
        0usize
    } else {
        items.len().div_ceil(8)
    };
    for v in items.iter().filter_map(|v| *v) {
        total = total
            .checked_add(zigzag_i64_len(v))
            .ok_or_else(|| corrupt_clone("i64 residual length overflow"))?;
        ensure_elision_body_cap(total, "CloneElision")?;
    }
    Ok(total)
}

fn write_optional_i64s(items: &[Option<i64>], out: &mut Vec<u8>) -> u8 {
    let some_count = items.iter().filter(|v| v.is_some()).count();
    if some_count == 0 {
        return NULL_MODE_ALL_NONE;
    }
    let mode = if some_count == items.len() {
        NULL_MODE_ALL_SOME
    } else {
        let bm_start = out.len();
        out.resize(bm_start + items.len().div_ceil(8), 0);
        for (i, v) in items.iter().enumerate() {
            if v.is_some() {
                out[bm_start + i / 8] |= 1u8 << (i % 8);
            }
        }
        NULL_MODE_MIXED
    };
    for v in items.iter().filter_map(|v| *v) {
        write_zigzag_i64(v, out);
    }
    mode
}

fn read_optional_i64s(
    body: &[u8],
    pos: &mut usize,
    count: usize,
    null_mode: u8,
) -> Result<Vec<Option<i64>>> {
    if null_mode == NULL_MODE_ALL_NONE {
        return Ok(vec![None; count]);
    }
    let presence = if null_mode == NULL_MODE_MIXED {
        Some(read_bitmap(
            body,
            pos,
            count,
            "i64 residual presence",
            "CloneElision",
        )?)
    } else {
        None
    };
    let some_count = match presence {
        Some(bm) => count_bitmap_ones(bm, count),
        None => count,
    };
    if some_count > body.len().saturating_sub(*pos) {
        return Err(corrupt_clone("i64 residual count exceeds remaining bytes"));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        if presence.is_none_or(|bm| get_bit(bm, i)) {
            out.push(Some(read_zigzag_i64(body, pos, "CloneElision")?));
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

#[inline]
const fn zigzag_i64_len(v: i64) -> usize {
    let mut zz = ((v << 1) ^ (v >> 63)) as u64;
    let mut len = 1usize;
    while zz >= 0x80 {
        zz >>= 7;
        len += 1;
    }
    len
}

#[inline]
fn write_zigzag_i64(v: i64, out: &mut Vec<u8>) {
    let mut zz = ((v << 1) ^ (v >> 63)) as u64;
    loop {
        let mut b = (zz & 0x7F) as u8;
        zz >>= 7;
        if zz != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

#[inline]
fn read_zigzag_i64(buf: &[u8], pos: &mut usize, kind: &'static str) -> Result<i64> {
    let mut zz = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or_else(|| StorageError::Corrupt {
            kind,
            detail: "truncated zigzag_i64 varint".into(),
        })?;
        *pos += 1;
        if shift == 63 && b > 0x01 {
            return Err(StorageError::Corrupt {
                kind,
                detail: "zigzag_i64 varint overflows u64".into(),
            });
        }
        zz |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            let decoded = ((zz >> 1) as i64) ^ (-((zz & 1) as i64));
            return Ok(decoded);
        }
        shift += 7;
        if shift > 63 {
            return Err(StorageError::Corrupt {
                kind,
                detail: "overlong zigzag_i64 varint".into(),
            });
        }
    }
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
    kind: &'static str,
) -> Result<&'a [u8]> {
    let byte_len = bit_len.div_ceil(8);
    let slice = read_slice(body, pos, byte_len, label, kind)?;
    let rem = bit_len % 8;
    if rem != 0 {
        let mask = (1u8 << rem) - 1;
        if (slice[byte_len - 1] & !mask) != 0 {
            return Err(StorageError::Corrupt {
                kind,
                detail: format!("non-zero trailing bits in {label} bitmap"),
            });
        }
    }
    Ok(slice)
}

#[inline]
fn read_slice<'a>(
    body: &'a [u8],
    pos: &mut usize,
    len: usize,
    label: &str,
    kind: &'static str,
) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).ok_or_else(|| StorageError::Corrupt {
        kind,
        detail: format!("offset overflow reading {label}"),
    })?;
    if end > body.len() {
        return Err(StorageError::Corrupt {
            kind,
            detail: format!(
                "truncated {label}: need {len} bytes at offset {}, body len {}",
                *pos,
                body.len()
            ),
        });
    }
    let slice = &body[*pos..end];
    *pos = end;
    Ok(slice)
}

#[inline]
fn ensure_elision_body_cap(len: usize, kind: &'static str) -> Result<()> {
    if len > MAX_ELISION_UNCOMPRESSED_BYTES {
        return Err(StorageError::Corrupt {
            kind,
            detail: format!(
                "elision body length {len} exceeds safety cap {MAX_ELISION_UNCOMPRESSED_BYTES}"
            ),
        });
    }
    Ok(())
}

#[inline]
fn corrupt_clone(detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind: "CloneElision",
        detail: detail.into(),
    }
}

#[inline]
fn corrupt_fd(detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind: "FdElision",
        detail: detail.into(),
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::uuid_codec::{
        encode_plain_zstd_strings_baseline, format_uuid, UuidFormat,
    };
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn rand_uuid(rng: &mut StdRng) -> [u8; 16] {
        let mut b = [0u8; 16];
        rng.fill(&mut b);
        b[6] = (b[6] & 0x0F) | 0x40;
        b[8] = (b[8] & 0x3F) | 0x80;
        b
    }

    #[test]
    fn test_exact_str_clone_all_match_zero_bytes_and_partial_residuals() {
        let mut rng = StdRng::seed_from_u64(0xC10E_0001);
        let src_owned: Vec<Option<String>> = (0..8_192)
            .map(|i| {
                if i % 97 == 0 {
                    None
                } else {
                    Some(format_uuid(&rand_uuid(&mut rng), UuidFormat::LowerHyphen))
                }
            })
            .collect();
        let src_refs: Vec<Option<&str>> = src_owned.iter().map(|o| o.as_deref()).collect();

        // 1. 100% match -> 0-byte `AllMatch` marker!
        let all_match = encode_str_clone_column(&src_refs, &src_refs, 6)
            .unwrap()
            .expect("100% clone must encode");
        assert!(all_match.is_all_match());
        assert_eq!(all_match.payload_bytes(), 0);
        assert_eq!(all_match.transform(), DerivedTransform::ExactClone);
        assert_eq!(decode_str_clone_column(&all_match, &src_refs).unwrap(), src_owned);
        // Self-contained wire bytes round-trip too (16B header only).
        let wire_all = all_match.to_wire_bytes().unwrap();
        assert_eq!(wire_all.len(), CLONE_CODEC_HEADER_LEN);
        assert_eq!(decode_str_clone_bytes(&wire_all, &src_refs).unwrap(), src_owned);

        // 2. Partial clone (92% exact match, 8% residuals mixing Some/None/empty/UTF-8).
        let mut dst_owned = src_owned.clone();
        for (i, slot) in dst_owned.iter_mut().enumerate() {
            if i % 13 == 0 {
                *slot = match i % 3 {
                    0 => None,
                    1 => Some(String::new()),
                    _ => Some(format!("override-session-{i}-🔥")),
                };
            }
        }
        let dst_refs: Vec<Option<&str>> = dst_owned.iter().map(|o| o.as_deref()).collect();
        let baseline = encode_plain_zstd_strings_baseline(&dst_refs, 6).unwrap();
        let partial = encode_str_clone_column(&src_refs, &dst_refs, 6)
            .unwrap()
            .expect("92% clone must beat ZstdStrings");
        assert!(!partial.is_all_match());
        assert_eq!(decode_str_clone_column(&partial, &src_refs).unwrap(), dst_owned);

        let savings_pct = 100.0 * (1.0 - (partial.payload_bytes() as f64 / baseline.len() as f64));
        assert!(
            savings_pct >= 80.0,
            "92% clone UUID column savings {savings_pct:.1}% < 80% ({} -> {} B)",
            baseline.len(),
            partial.payload_bytes()
        );
        eprintln!(
            "[NAN-6529 CloneElision 8192-row] ExactClone(92%)={savings_pct:.1}% ({}->{}B)",
            baseline.len(),
            partial.payload_bytes()
        );
    }

    #[test]
    fn test_exact_str_clone_all_none_residuals_sparse_subset() {
        // Common OCSF pattern: `actor.session.uid` matches `metadata.uid` on 80% of rows and is
        // `None` on the remaining 20% -> residual null mode `AllNone` stores 0 residual bytes!
        let mut rng = StdRng::seed_from_u64(0xC10E_0002);
        let src_owned: Vec<Option<String>> = (0..2_048)
            .map(|_| Some(format_uuid(&rand_uuid(&mut rng), UuidFormat::LowerHyphen)))
            .collect();
        let dst_owned: Vec<Option<String>> = src_owned
            .iter()
            .enumerate()
            .map(|(i, s)| if i % 5 == 0 { None } else { s.clone() })
            .collect();
        let src_refs: Vec<Option<&str>> = src_owned.iter().map(|o| o.as_deref()).collect();
        let dst_refs: Vec<Option<&str>> = dst_owned.iter().map(|o| o.as_deref()).collect();

        let encoded = encode_str_clone_column(&src_refs, &dst_refs, 6)
            .unwrap()
            .unwrap();
        assert!(!encoded.is_all_match());
        assert_eq!(decode_str_clone_column(&encoded, &src_refs).unwrap(), dst_owned);
        // Should be tiny (~40 bytes for compressed periodic 256-byte bitmap + 16B header!).
        assert!(
            encoded.payload_bytes() < 256,
            "AllNone residual clone unexpectedly large: {} B",
            encoded.payload_bytes()
        );
    }

    #[test]
    fn test_i64_exact_clone_pid_pair_all_match_and_partial() {
        let mut rng = StdRng::seed_from_u64(0x091D_2027);
        let src: Vec<Option<i64>> = (0..8_192)
            .map(|i| {
                if i % 50 == 0 {
                    None
                } else {
                    Some(rng.gen_range(1..=65_535))
                }
            })
            .collect();

        // 100% match (`actor.process.pid == process.parent_process.pid`) -> 0 payload bytes!
        let all = encode_i64_clone_column(&src, &src, 6).unwrap().unwrap();
        assert!(all.is_all_match());
        assert_eq!(all.payload_bytes(), 0);
        assert_eq!(decode_i64_clone_column(&all, &src).unwrap(), src);
        let wire_all = all.to_wire_bytes().unwrap();
        assert_eq!(decode_i64_clone_bytes(&wire_all, &src).unwrap(), src);

        // Partial match (95% match, 5% mixed positive/negative/MIN/MAX/None residuals).
        let mut dst = src.clone();
        for (i, slot) in dst.iter_mut().enumerate() {
            if i % 20 == 0 {
                *slot = match i % 5 {
                    0 => None,
                    1 => Some(0),
                    2 => Some(-1),
                    3 => Some(i64::MIN),
                    _ => Some(i64::MAX),
                };
            }
        }
        let baseline = encode_plain_zstd_i64_baseline(&dst, 6).unwrap();
        let partial = encode_i64_clone_column(&src, &dst, 6).unwrap().unwrap();
        assert!(!partial.is_all_match());
        assert_eq!(decode_i64_clone_column(&partial, &src).unwrap(), dst);
        let savings_pct = 100.0 * (1.0 - (partial.payload_bytes() as f64 / baseline.len() as f64));
        assert!(
            savings_pct >= 70.0,
            "95% i64 clone savings {savings_pct:.1}% < 70% ({} -> {} B)",
            baseline.len(),
            partial.payload_bytes()
        );
    }

    #[test]
    fn test_entra_derived_base64_of_uuid16_and_base64_of_utf8() {
        let mut rng = StdRng::seed_from_u64(0xE17A_1D00);

        // 1. Entra ID `uniqueTokenIdentifier == base64_url_nopad(Guid.ToByteArray(id))` (96% + 4% outliers).
        let id_owned: Vec<Option<String>> = (0..8_192)
            .map(|i| {
                if i % 101 == 0 {
                    Some("non-uuid-source".to_string())
                } else {
                    Some(format_uuid(&rand_uuid(&mut rng), UuidFormat::LowerHyphen))
                }
            })
            .collect();
        let expected_xf = DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::MicrosoftMixedEndian,
            alphabet: Base64Alphabet::UrlSafe,
            padding: Base64Padding::NoPad,
        };
        let uti_owned: Vec<Option<String>> = id_owned
            .iter()
            .enumerate()
            .map(|(i, id_opt)| {
                if i % 43 == 0 {
                    Some(format!("legacy-token-{i}"))
                } else if let Some(derived) =
                    apply_derived_transform(expected_xf, id_opt.as_deref())
                {
                    derived
                } else {
                    Some("fallback-for-non-uuid".to_string())
                }
            })
            .collect();

        let id_refs: Vec<Option<&str>> = id_owned.iter().map(|o| o.as_deref()).collect();
        let uti_refs: Vec<Option<&str>> = uti_owned.iter().map(|o| o.as_deref()).collect();

        let base = encode_plain_zstd_strings_baseline(&uti_refs, 6).unwrap();
        let encoded = encode_str_clone_column(&id_refs, &uti_refs, 6)
            .unwrap()
            .expect("Entra Base64OfUuid16 must beat ZstdStrings");
        assert_eq!(encoded.transform(), expected_xf);
        assert_eq!(decode_str_clone_column(&encoded, &id_refs).unwrap(), uti_owned);
        let savings_pct = 100.0 * (1.0 - (encoded.payload_bytes() as f64 / base.len() as f64));
        assert!(
            savings_pct >= 85.0,
            "Entra Base64OfUuid16 savings {savings_pct:.1}% < 85% ({} -> {} B)",
            base.len(),
            encoded.payload_bytes()
        );

        // 2. 100% match `Base64OfUuid16` RFC 4122 BigEndian Standard Padded -> 0 payload bytes!
        let pure_ids: Vec<Option<String>> = (0..1_024)
            .map(|_| Some(format_uuid(&rand_uuid(&mut rng), UuidFormat::UpperBraced)))
            .collect();
        let pure_id_refs: Vec<Option<&str>> = pure_ids.iter().map(|o| o.as_deref()).collect();
        let be_xf = DerivedTransform::Base64OfUuid16 {
            byte_order: UuidByteOrder::BigEndian,
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Padded,
        };
        let be_targets: Vec<Option<String>> = pure_id_refs
            .iter()
            .map(|&s| apply_derived_transform(be_xf, s).unwrap())
            .collect();
        let be_target_refs: Vec<Option<&str>> = be_targets.iter().map(|o| o.as_deref()).collect();
        let be_enc = encode_str_clone_column(&pure_id_refs, &be_target_refs, 6)
            .unwrap()
            .unwrap();
        assert!(be_enc.is_all_match());
        assert_eq!(be_enc.payload_bytes(), 0);
        assert_eq!(be_enc.transform(), be_xf);
        assert_eq!(
            decode_str_clone_column(&be_enc, &pure_id_refs).unwrap(),
            be_targets
        );

        // 3. `Base64OfUtf8` Standard Padded (e.g. `base64(utf8_token)` -> 0 payload bytes on 100% match).
        let utf8_srcs: Vec<Option<String>> = (0..512)
            .map(|i| Some(format!("tenant-token-{i}-café")))
            .collect();
        let utf8_src_refs: Vec<Option<&str>> = utf8_srcs.iter().map(|o| o.as_deref()).collect();
        let utf8_xf = DerivedTransform::Base64OfUtf8 {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Padded,
        };
        let utf8_dsts: Vec<Option<String>> = utf8_src_refs
            .iter()
            .map(|&s| apply_derived_transform(utf8_xf, s).unwrap())
            .collect();
        let utf8_dst_refs: Vec<Option<&str>> = utf8_dsts.iter().map(|o| o.as_deref()).collect();
        let utf8_enc = encode_str_clone_column(&utf8_src_refs, &utf8_dst_refs, 6)
            .unwrap()
            .unwrap();
        assert!(utf8_enc.is_all_match());
        assert_eq!(utf8_enc.transform(), utf8_xf);
        assert_eq!(
            decode_str_clone_column(&utf8_enc, &utf8_src_refs).unwrap(),
            utf8_dsts
        );

        eprintln!(
            "[NAN-6529 DerivedTransform 8192-row] EntraBase64Uuid16(96%)={savings_pct:.1}% ({}->{}B)",
            base.len(),
            encoded.payload_bytes()
        );
    }

    #[test]
    fn test_fd_elision_pure_and_with_exceptions_plus_predicate_pushdown() {
        // Build realistic 8,192-row OCSF `type_uid -> activity_name` stripe with 12 event types
        // and ~2% exceptions (custom vendor overrides, missing labels, null keys with orphan labels).
        let mapping: &[(i64, &str)] = &[
            (100101, "Create"),
            (100102, "Read"),
            (100103, "Update"),
            (100104, "Delete"),
            (100701, "Launch"),
            (100702, "Terminate"),
            (300201, "Logon"),
            (300202, "Logoff"),
            (400101, "Open"),
            (400102, "Close"),
            (400201, "Connect"),
            (600301, "Create"), // Deliberately shares "Create" with 100101 to test multi-key pushdown!
        ];

        // Case 1: 100% clean FD (zero exceptions -> `has_exceptions == false`) on realistic
        // non-periodic event ordering across 8,192 rows.
        let mut rng = StdRng::seed_from_u64(0xFD12_8192);
        let mut keys_clean: Vec<Option<i64>> = Vec::with_capacity(8_192);
        let mut vals_clean: Vec<Option<String>> = Vec::with_capacity(8_192);
        for i in 0..8_192 {
            if i % 113 == 0 {
                keys_clean.push(None);
                vals_clean.push(None);
            } else {
                let (k, v) = mapping[rng.gen_range(0..mapping.len())];
                keys_clean.push(Some(k));
                vals_clean.push(Some(v.to_string()));
            }
        }
        let vals_clean_refs: Vec<Option<&str>> = vals_clean.iter().map(|o| o.as_deref()).collect();
        let clean_base = encode_plain_zstd_strings_baseline(&vals_clean_refs, 6).unwrap();
        let clean_fd = encode_fd_column(&keys_clean, &vals_clean_refs, 6)
            .unwrap()
            .expect("100% FD must beat ZstdStrings");
        let (table, has_exc) = decode_fd_table(&clean_fd, 8_192).unwrap();
        assert!(!has_exc);
        assert_eq!(table.len(), mapping.len());
        assert_eq!(decode_fd_column(&clean_fd, &keys_clean).unwrap(), vals_clean);

        // `eval_fd_eq_keys` finds BOTH keys mapping to "Create" in O(|X|)!
        assert_eq!(eval_fd_eq_keys(&table, "Create"), vec![100101, 600301]);
        assert_eq!(eval_fd_eq_keys(&table, "Logon"), vec![300201]);
        assert_eq!(eval_fd_eq_keys(&table, "Missing"), Vec::<i64>::new());
        assert_eq!(
            eval_fd_eq_keys_ci(&table, "create", true),
            vec![100101, 600301]
        );

        let clean_savings_pct =
            100.0 * (1.0 - (clean_fd.len() as f64 / clean_base.len() as f64));
        assert!(
            clean_savings_pct >= 80.0,
            "100% FD savings {clean_savings_pct:.1}% < 80% ({} -> {} B)",
            clean_base.len(),
            clean_fd.len()
        );

        // Case 2: 98% FD with 2% exceptions (label override, None on mapped key, orphan value on None key).
        let mut keys_exc = keys_clean.clone();
        let mut vals_exc = vals_clean.clone();
        for i in 0..8_192 {
            if i % 67 == 0 {
                match i % 3 {
                    0 => vals_exc[i] = Some("CustomVendorOverride".to_string()),
                    1 => vals_exc[i] = None,
                    _ => {
                        keys_exc[i] = None;
                        vals_exc[i] = Some("Logon".to_string()); // matches FD label on a NULL key!
                    }
                }
            }
        }
        let vals_exc_refs: Vec<Option<&str>> = vals_exc.iter().map(|o| o.as_deref()).collect();
        let exc_base = encode_plain_zstd_strings_baseline(&vals_exc_refs, 6).unwrap();
        let exc_fd = encode_fd_column(&keys_exc, &vals_exc_refs, 6)
            .unwrap()
            .expect("98% FD must beat ZstdStrings");
        let (_t2, has_exc2) = decode_fd_table(&exc_fd, 8_192).unwrap();
        assert!(has_exc2);
        assert_eq!(decode_fd_column(&exc_fd, &keys_exc).unwrap(), vals_exc);

        // Verify `eval_fd_eq_mask` matches brute-force 100% across FD hits, multi-key hits,
        // overrides, and orphan-key exceptions (both case-sensitive & case-insensitive)!
        for target in ["Create", "create", "Logon", "CustomVendorOverride", "customvendoroverride", "Nope"] {
            for ci in [false, true] {
                let got = eval_fd_eq_mask(&exc_fd, &keys_exc, target, ci).unwrap();
                let expected: Vec<bool> = vals_exc_refs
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
                    .collect();
                assert_eq!(
                    got, expected,
                    "eval_fd_eq_mask mismatch for target={target:?}, ci={ci}"
                );
            }
        }

        let exc_savings_pct = 100.0 * (1.0 - (exc_fd.len() as f64 / exc_base.len() as f64));
        assert!(
            exc_savings_pct >= 25.0,
            "98% FD savings {exc_savings_pct:.1}% < 25% ({} -> {} B)",
            exc_base.len(),
            exc_fd.len()
        );

        eprintln!(
            "[NAN-6529 FdElision 8192-row] CleanFD={clean_savings_pct:.1}% ({}->{}B) | ExcFD(98%)={exc_savings_pct:.1}% ({}->{}B)",
            clean_base.len(), clean_fd.len(),
            exc_base.len(), exc_fd.len()
        );
    }

    #[test]
    fn test_fd_rejects_under_95_pct_and_caps_at_256_entries() {
        // 90% explained (< 95% threshold) -> must return Ok(None)!
        let keys: Vec<Option<i64>> = (0..1_000).map(|i| Some(i % 4)).collect();
        let vals_owned: Vec<Option<String>> = (0..1_000)
            .map(|i| {
                if i % 10 == 0 {
                    Some(format!("outlier-{i}"))
                } else {
                    Some(format!("label-{}", i % 4))
                }
            })
            .collect();
        let vals_refs: Vec<Option<&str>> = vals_owned.iter().map(|o| o.as_deref()).collect();
        assert!(encode_fd_column(&keys, &vals_refs, 6).unwrap().is_none());

        // Tight-cap boundary: 300 distinct interleaved keys where top 256 explain >= 98% of rows ->
        // succeeds with table capped strictly at `MAX_FD_ENTRIES` (256) and remaining 44 rare keys
        // preserved losslessly in residual exceptions!
        let mut rng = StdRng::seed_from_u64(0xFD25_6300);
        let mut pairs_300: Vec<(Option<i64>, Option<String>)> = Vec::with_capacity(5_164);
        for k in 0..256i64 {
            for _ in 0..20 {
                pairs_300.push((Some(k), Some(format!("activity_kind_{k:03}"))));
            }
        }
        for k in 256..300i64 {
            pairs_300.push((Some(k), Some(format!("rare_activity_{k:03}"))));
        }
        // Deterministic Fisher-Yates shuffle to model realistic interleaved stripe events.
        for i in (1..pairs_300.len()).rev() {
            let j = rng.gen_range(0..=i);
            pairs_300.swap(i, j);
        }
        let keys_300: Vec<Option<i64>> = pairs_300.iter().map(|(k, _)| *k).collect();
        let vals_300_owned: Vec<Option<String>> = pairs_300.into_iter().map(|(_, v)| v).collect();
        let vals_300_refs: Vec<Option<&str>> = vals_300_owned.iter().map(|o| o.as_deref()).collect();
        let encoded = encode_fd_column(&keys_300, &vals_300_refs, 6)
            .unwrap()
            .expect("256-entry FD explaining 99.1% must succeed");
        let (tbl, has_exc) = decode_fd_table(&encoded, keys_300.len()).unwrap();
        assert_eq!(tbl.len(), MAX_FD_ENTRIES);
        assert!(has_exc);
        assert_eq!(decode_fd_column(&encoded, &keys_300).unwrap(), vals_300_owned);
    }

    #[test]
    fn test_all_derived_transform_variants_and_registry_invariants() {
        let mut rng = StdRng::seed_from_u64(0xA11_7F00);
        // UUID sources (with bytes 0xFB/0xFF so Standard `+/` and UrlSafe `-_` differ cleanly).
        let uuid_src_owned: Vec<Option<String>> = (0..64)
            .map(|i| {
                if i % 17 == 0 {
                    None
                } else {
                    let mut u = rand_uuid(&mut rng);
                    u[0] = 0xFB;
                    u[1] = 0xEF;
                    u[2] = 0xFF;
                    Some(format_uuid(&u, UuidFormat::LowerHyphen))
                }
            })
            .collect();
        let uuid_src_refs: Vec<Option<&str>> = uuid_src_owned.iter().map(|o| o.as_deref()).collect();

        // Non-multiple-of-3 UTF-8 sources containing `?>?` bytes (so Padded vs NoPad AND Standard
        // vs UrlSafe produce distinct Base64 outputs).
        let utf8_src_owned: Vec<Option<String>> = (0..64)
            .map(|i| {
                if i % 17 == 0 {
                    None
                } else {
                    Some(format!("tok-{i:02}-?>?\u{00ff}-x"))
                }
            })
            .collect();
        let utf8_src_refs: Vec<Option<&str>> = utf8_src_owned.iter().map(|o| o.as_deref()).collect();

        // Every single one of the 13 `DerivedTransform` variants must auto-detect & round-trip!
        for &xf in DerivedTransform::ALL_STRING_CANDIDATES {
            let src_refs = match xf {
                DerivedTransform::Base64OfUtf8 { .. } => &utf8_src_refs,
                _ => &uuid_src_refs,
            };
            let dst_owned: Vec<Option<String>> = src_refs
                .iter()
                .map(|&s| apply_derived_transform(xf, s).unwrap())
                .collect();
            let dst_refs: Vec<Option<&str>> = dst_owned.iter().map(|o| o.as_deref()).collect();
            let chunk = encode_str_clone_column(src_refs, &dst_refs, 6)
                .unwrap()
                .unwrap();
            assert!(chunk.is_all_match());
            assert_eq!(chunk.transform(), xf);
            assert_eq!(decode_str_clone_column(&chunk, src_refs).unwrap(), dst_owned);
            let wire = chunk.to_wire_bytes().unwrap();
            assert_eq!(decode_str_clone_bytes(&wire, src_refs).unwrap(), dst_owned);
        }

        // Verify full dependency graph acyclicity across OCSF_CLONE_PAIRS ∪ OCSF_DERIVED_PAIRS ∪
        // OCSF_FD_PAIRS, plus unique targets in CLONE ∪ FD and depth-1 ordering for derived pairs.
        let mut clone_and_fd_targets = std::collections::HashSet::new();
        let mut clone_and_fd_sources = std::collections::HashSet::new();
        let mut edges: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
        let mut clone_target_to_source: HashMap<&'static str, &'static str> = HashMap::new();

        for p in OCSF_CLONE_PAIRS {
            assert!(
                clone_and_fd_targets.insert(p.target_col),
                "duplicate clone/FD target {}",
                p.target_col
            );
            clone_and_fd_sources.insert(p.source_col);
            clone_target_to_source.insert(p.target_col, p.source_col);
            edges.entry(p.target_col).or_default().push(p.source_col);
        }
        for &(key_col, val_col) in OCSF_FD_PAIRS {
            assert!(
                clone_and_fd_targets.insert(val_col),
                "duplicate clone/FD target {val_col}"
            );
            clone_and_fd_sources.insert(key_col);
            edges.entry(val_col).or_default().push(key_col);
        }
        for &(target_col, source_col) in OCSF_DERIVED_PAIRS {
            edges.entry(target_col).or_default().push(source_col);
        }
        assert_eq!(OCSF_CLONE_PAIRS.len(), 8);
        assert_eq!(OCSF_FD_PAIRS.len(), 5);
        for t in &clone_and_fd_targets {
            assert!(
                !clone_and_fd_sources.contains(t),
                "clone/FD registry cycle or multi-hop chain on column {t}"
            );
        }

        // Depth-1 planner invariant: if a derived pair references a clone target (e.g.
        // `actor.session.uid`), that clone target's physical root (`metadata.uid`) MUST appear
        // earlier in `OCSF_DERIVED_PAIRS` for the same derived target!
        for (idx, &(target_col, source_col)) in OCSF_DERIVED_PAIRS.iter().enumerate() {
            if let Some(&root_source) = clone_target_to_source.get(source_col) {
                let has_earlier_root = OCSF_DERIVED_PAIRS[..idx]
                    .iter()
                    .any(|&(t, s)| t == target_col && s == root_source);
                assert!(
                    has_earlier_root,
                    "derived target {target_col} references clone target {source_col} without earlier root {root_source}"
                );
            }
        }

        // Full 3-color DFS cycle check over the union graph `CLONE ∪ DERIVED ∪ FD`.
        fn has_cycle(
            node: &'static str,
            edges: &HashMap<&'static str, Vec<&'static str>>,
            state: &mut HashMap<&'static str, u8>,
        ) -> bool {
            state.insert(node, 1); // visiting
            if let Some(neighbors) = edges.get(node) {
                for &next in neighbors {
                    match state.get(next).copied().unwrap_or(0) {
                        1 => return true,
                        0 if has_cycle(next, edges, state) => return true,
                        _ => {}
                    }
                }
            }
            state.insert(node, 2); // visited
            false
        }
        let mut dfs_state = HashMap::new();
        for &node in edges.keys() {
            if dfs_state.get(node).copied().unwrap_or(0) == 0 {
                assert!(
                    !has_cycle(node, &edges, &mut dfs_state),
                    "cycle detected in OCSF_CLONE_PAIRS ∪ OCSF_DERIVED_PAIRS ∪ OCSF_FD_PAIRS"
                );
            }
        }
    }

    #[test]
    fn test_p1_1_large_string_clone_over_64mib_baseline_succeeds_cleanly() {
        // 1,030 rows × 65 KiB (~67 MiB raw > 64 MiB `MAX_DECOMPRESSED_CHUNK_BYTES`) where 1,029
        // rows match `source` identically and 1 row has a short residual exception.
        // Plain `ZstdStrings` baseline exceeds 64 MiB (returns `Err` directly with 0 over-alloc),
        // while `encode_str_clone_column` fits easily (~200 B!) and MUST accept cleanly rather
        // than failing with `Err(Corrupt("UuidZstd"))`!
        let big = "A".repeat(65 * 1024);
        let src_refs: Vec<Option<&str>> = vec![Some(big.as_str()); 1_030];
        let mut dst_refs = src_refs.clone();
        dst_refs[512] = Some("single-short-residual");

        // Direct baseline call rejects > 64 MiB cleanly before allocation.
        assert!(encode_plain_zstd_strings_baseline(&dst_refs, 6).is_err());

        // Clone encoder succeeds cleanly and round-trips byte-exact!
        let chunk = encode_str_clone_column(&src_refs, &dst_refs, 6)
            .unwrap()
            .expect("compact clone residual must succeed even when raw baseline > 64 MiB");
        assert!(!chunk.is_all_match());
        assert!(chunk.payload_bytes() < 512);
        let decoded = decode_str_clone_column(&chunk, &src_refs).unwrap();
        assert_eq!(decoded.len(), 1_030);
        assert_eq!(decoded[512].as_deref(), Some("single-short-residual"));
        assert_eq!(decoded[0].as_deref(), Some(big.as_str()));
        assert_eq!(decoded[1_029].as_deref(), Some(big.as_str()));
    }

    #[test]
    fn test_cf4_corrupt_clone_and_fd_inputs_never_panic() {
        // Corrupt CLN1 payloads:
        let bad_clones: Vec<Vec<u8>> = vec![
            vec![],
            b"CLN".to_vec(),
            b"NOPE\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Unsupported version 9
            b"CLN1\x09\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Invalid transform tag 99
            b"CLN1\x01\x63\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Non-zero reserved byte
            b"CLN1\x01\x00\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // Reserved flag bit set
            b"CLN1\x01\x00\x80\x00\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // ALL_MATCH combined with compressed flag
            b"CLN1\x01\x00\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            // ALL_MATCH with trailing garbage byte
            b"CLN1\x01\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\xFF".to_vec(),
            // row_count > MAX_ELISION_ROWS
            b"CLN1\x01\x00\x01\x00\xFF\xFF\xFF\x7F\x00\x00\x00\x00".to_vec(),
            // uncompressed_body_len > cap
            b"CLN1\x01\x00\x00\x00\x01\x00\x00\x00\xFF\xFF\xFF\x7F".to_vec(),
            // Residual payload with all bits set (0 residuals!)
            b"CLN1\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01".to_vec(),
            // Non-zero trailing bit in is_clone bitmap
            b"CLN1\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x80".to_vec(),
            // Invalid UTF-8 in residual string
            b"CLN1\x01\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x02\xFF\xFE".to_vec(),
            // Base64OfUuid16 AllMatch against non-UUID source -> must fail cleanly!
            b"CLN1\x01\x06\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        ];
        let src_str = [Some("not-a-uuid")];
        let src_i64 = [Some(42i64)];
        for (idx, bad) in bad_clones.iter().enumerate() {
            assert!(
                decode_str_clone_bytes(bad, &src_str).is_err(),
                "corrupt CLN1 str case {idx} unexpectedly succeeded"
            );
            assert!(
                decode_i64_clone_bytes(bad, &src_i64).is_err(),
                "corrupt CLN1 i64 case {idx} unexpectedly succeeded"
            );
        }

        // Corrupt FDE1 payloads:
        let bad_fds: Vec<Vec<u8>> = vec![
            vec![],
            b"FDE".to_vec(),
            b"NOPE\x01\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00".to_vec(),
            // Unsupported version 5
            b"FDE1\x05\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00".to_vec(),
            // Reserved flag bit set
            b"FDE1\x01\x80\x01\x00\x00\x00\x01\x00\x00\x00\x00".to_vec(),
            // Non-zero null_mode without HAS_EXCEPTIONS
            b"FDE1\x01\x04\x01\x00\x00\x00\x01\x00\x00\x00\x00".to_vec(),
            // entry_count = 257 (> MAX_FD_ENTRIES)
            b"FDE1\x01\x00\x01\x00\x00\x00\x02\x00\x00\x00\x81\x02".to_vec(),
            // Unsorted / duplicate keys in FD table (entry_count=2: key 5 "a", key 5 "b")
            b"FDE1\x01\x00\x01\x00\x00\x00\x07\x00\x00\x00\x02\x0A\x01a\x0A\x01b".to_vec(),
            // Invalid UTF-8 in FD table value
            b"FDE1\x01\x00\x01\x00\x00\x00\x05\x00\x00\x00\x01\x02\x02\xFF\xFE".to_vec(),
            // HAS_EXCEPTIONS set with 0 exception rows (matches_fd = 0x01 for 1 row)
            b"FDE1\x01\x01\x01\x00\x00\x00\x02\x00\x00\x00\x00\x01".to_vec(),
            // Trailing garbage byte
            b"FDE1\x01\x00\x01\x00\x00\x00\x02\x00\x00\x00\x00\xFF".to_vec(),
            // Bad compressed Zstd frame
            b"FDE1\x01\x02\x01\x00\x00\x00\x10\x00\x00\x00garbage".to_vec(),
        ];
        for (idx, bad) in bad_fds.iter().enumerate() {
            assert!(
                decode_fd_column(bad, &src_i64).is_err(),
                "corrupt FDE1 case {idx} unexpectedly decoded"
            );
            assert!(
                eval_fd_eq_mask(bad, &src_i64, "Logon", false).is_err(),
                "corrupt FDE1 case {idx} unexpectedly evaluated"
            );
        }

        // Verify mismatched lengths on encode fail cleanly.
        assert!(encode_str_clone_column(&[Some("a")], &[Some("a"), Some("b")], 6).is_err());
        assert!(encode_i64_clone_column(&[Some(1)], &[Some(1), Some(2)], 6).is_err());
        assert!(encode_fd_column(&[Some(1)], &[Some("a"), Some("b")], 6).is_err());
        assert!(FdTable::from_entries(vec![(1, "a".into()), (1, "b".into())]).is_err());

        // P1-2: ~20-byte corrupt compressed CLN1 & FDE1 claiming 64 MiB uncompressed body + 4B
        // garbage (and forged matching 64 MiB Zstd FCS + corrupt block) MUST fail immediately with
        // accurate `StorageError::Corrupt { kind }` and zero 64 MiB upfront allocation!
        let mut cln_amp = Vec::new();
        cln_amp.extend_from_slice(b"CLN1");
        cln_amp.push(1);
        cln_amp.push(0); // ExactClone
        cln_amp.push(CLONE_FLAG_COMPRESSED);
        cln_amp.push(0);
        cln_amp.extend_from_slice(&1u32.to_le_bytes());
        cln_amp.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        cln_amp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(
            decode_str_clone_bytes(&cln_amp, &src_str),
            Err(StorageError::Corrupt {
                kind: "CloneElision",
                ..
            })
        ));

        let mut cln_forged_fcs = Vec::new();
        cln_forged_fcs.extend_from_slice(b"CLN1");
        cln_forged_fcs.push(1);
        cln_forged_fcs.push(0);
        cln_forged_fcs.push(CLONE_FLAG_COMPRESSED);
        cln_forged_fcs.push(0);
        cln_forged_fcs.extend_from_slice(&1u32.to_le_bytes());
        cln_forged_fcs.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        cln_forged_fcs.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        cln_forged_fcs.push(0xA0);
        cln_forged_fcs.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        cln_forged_fcs.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        assert!(matches!(
            decode_str_clone_bytes(&cln_forged_fcs, &src_str),
            Err(StorageError::Corrupt {
                kind: "CloneElision",
                ..
            })
        ));

        let mut fd_amp = Vec::new();
        fd_amp.extend_from_slice(b"FDE1");
        fd_amp.push(1);
        fd_amp.push(FD_FLAG_COMPRESSED);
        fd_amp.extend_from_slice(&1u32.to_le_bytes());
        fd_amp.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        fd_amp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(
            decode_fd_column(&fd_amp, &src_i64),
            Err(StorageError::Corrupt {
                kind: "FdElision",
                ..
            })
        ));
        assert!(matches!(
            eval_fd_eq_mask(&fd_amp, &src_i64, "Logon", false),
            Err(StorageError::Corrupt {
                kind: "FdElision",
                ..
            })
        ));

        let mut fd_forged_fcs = Vec::new();
        fd_forged_fcs.extend_from_slice(b"FDE1");
        fd_forged_fcs.push(1);
        fd_forged_fcs.push(FD_FLAG_COMPRESSED);
        fd_forged_fcs.extend_from_slice(&1u32.to_le_bytes());
        fd_forged_fcs.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        fd_forged_fcs.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        fd_forged_fcs.push(0xA0);
        fd_forged_fcs.extend_from_slice(&(MAX_ELISION_UNCOMPRESSED_BYTES as u32).to_le_bytes());
        fd_forged_fcs.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        assert!(matches!(
            decode_fd_column(&fd_forged_fcs, &src_i64),
            Err(StorageError::Corrupt {
                kind: "FdElision",
                ..
            })
        ));

        // P2-4: Verify truncated FDE1 bitmap/varint reports `kind: "FdElision"` (not CloneElision/UuidZstd).
        let truncated_fd_bitmap = b"FDE1\x01\x01\x01\x00\x00\x00\x01\x00\x00\x00\x00";
        assert!(matches!(
            decode_fd_column(truncated_fd_bitmap, &src_i64),
            Err(StorageError::Corrupt {
                kind: "FdElision",
                ..
            })
        ));
    }
}
