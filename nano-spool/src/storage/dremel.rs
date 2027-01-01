// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dremel-Lite Nested OCSF Columnar Encoder & Decoder + Thresholded `unmapped` Shredding:
//! - Scalar nested paths: `(PresenceBitmap, typed_values)` where missing strings ALWAYS
//!   materialize as `""` (zero `''` vs `NULL` semantic drift across Tier-0, Gear-1, Gear-2).
//! - Arrays-of-structs (`process.file.hashes[]`, `enrichments[]`, `observables[]`,
//!   `attacks[].tactics[]`, `resources[].labels[]`): one `offsets: Vec<u32>` per `[]` nesting
//!   level + child leaf columns of length `total_elements` -> 100% lossless array correlation!
//! - Thresholded `unmapped` shredding: paths appearing in `>= 1%` OR `>= 64` rows promote to
//!   typed column streams; `< 1%` noisy/dynamic keys pack into ONE `unmapped_tail` JSON column.

use crate::arrow::array::{
    ArrayRef, BooleanArray, FixedSizeBinaryBuilder, Float64Array, Int64Array, StringArray,
    StringBuilder, UInt64Array,
};
use crate::arrow::datatypes::{DataType, Field, Schema};
use crate::arrow::record_batch::RecordBatch;
use crate::storage::filter::is_trigram_indexed_path;
use crate::storage::{
    Result, StorageError, MAX_PROMOTED_NON_UNMAPPED_COLS, MAX_SHREDDED_UNMAPPED_COLS,
    UNMAPPED_SHRED_MIN_RATIO, UNMAPPED_SHRED_MIN_ROWS,
};
use crate::types::OcsfRecord;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

/// Fast per-map seeded `xxh3_64` hasher for temporary stripe/segment path-counting and column
/// dictionary maps/sets (eliminates SipHash overhead while staying HashDoS-resistant via a
/// per-map random seed).
#[derive(Clone, Copy)]
pub(crate) struct Xxh3BuildHasher(u64);

impl Xxh3BuildHasher {
    #[inline]
    pub(crate) fn new() -> Self {
        use std::hash::BuildHasher;
        Self(std::collections::hash_map::RandomState::new().hash_one(0u64))
    }
}

pub(crate) struct Xxh3Hasher(u64);

impl std::hash::BuildHasher for Xxh3BuildHasher {
    type Hasher = Xxh3Hasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Xxh3Hasher(self.0)
    }
}

impl std::hash::Hasher for Xxh3Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = xxhash_rust::xxh3::xxh3_64_with_seed(bytes, self.0);
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type FastHashMap<K, V> = HashMap<K, V, Xxh3BuildHasher>;
type FastHashSet<K> = HashSet<K, Xxh3BuildHasher>;

/// Explicit caller decision for the segment-wide `MAX_PROMOTED_NON_UNMAPPED_COLS` (`512`) cap.
///
/// Separating `Compute` from `All` eliminates the double full-tree scan where `BatchPlan::new`
/// returned `None` (`<= 512` distinct paths) and `encode_stripe` treated `None` as "uncomputed"
/// and re-scanned every stripe a second time.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PromotedNonUnmapped<'a> {
    /// Caller has not scanned the records; compute the per-stripe promotion set locally.
    Compute,
    /// Caller already proved `<= MAX_PROMOTED_NON_UNMAPPED_COLS` distinct non-`unmapped` paths
    /// across all records — promote all non-`unmapped` paths without re-scanning.
    All,
    /// Caller computed the exact segment-wide top-`MAX_PROMOTED_NON_UNMAPPED_COLS` subset.
    Subset(&'a HashSet<String>),
}

/// Canonical column name for unshredded `< 1%` dynamic `unmapped.*` key-value pairs.
pub const UNMAPPED_TAIL_COLUMN: &str = "unmapped_tail";

/// Reserved top-level key inside `unmapped_tail` JSON objects holding non-`unmapped` root fields
/// spilled when a stripe/segment exceeds `MAX_PROMOTED_NON_UNMAPPED_COLS` (e.g. dynamic K8s
/// `metadata.labels.*` or `extensions.*` explosions). Unpacked back to the root object on read!
pub const UNMAPPED_TAIL_SPILLED_ROOT_KEY: &str = "__spilled_root__";

/// Canonical child leaf name for arrays of primitive values (e.g. `resources[].labels[]`).
/// Prefixed with `\x00` so user JSON structs containing a literal `"$value"` key NEVER collide!
pub const PRIMITIVE_ELEM_LEAF: &str = "\x00$prim";

/// Compact per-cell JSON type tags stored ONLY on polymorphic columns (`0 B` on homogeneous cols!).
pub const JTYPE_ABSENT: u8 = 0;
pub const JTYPE_STRING: u8 = 1;
pub const JTYPE_I64: u8 = 2;
pub const JTYPE_U64: u8 = 3;
pub const JTYPE_F64: u8 = 4;
pub const JTYPE_BOOL: u8 = 5;
pub const JTYPE_JSON: u8 = 6;

/// Built-in system column names emitted on every stripe.
pub const COL_ID: &str = "_id";
pub const COL_EVENT_TIME_MS: &str = "_event_time_ms";
pub const COL_INGEST_TIME_MS: &str = "_ingest_time_ms";
pub const COL_CLASS_UID: &str = "_class_uid";
pub const COL_SOURCE_TYPE_ID: &str = "_source_type_id";
pub const COL_SOURCE_TYPE: &str = "_source_type";
pub const COL_OCSF_VERSION: &str = "_ocsf_version";
/// Optional sparse metadata column recording explicit `null`, empty `{}`, or empty `[]` markers
/// for 100% lossless columnar-stripe JSON reconstruction (omitted when stripe has none -> 0 B!).
pub const COL_JSON_META: &str = "_json_meta";

/// Every stripe-root column name the encoder owns (Mythos f030). A payload root key matching one
/// of these (ASCII case-insensitively, so `_ID` / `Unmapped_Tail` cannot alias a system column in
/// a case-insensitive SQL engine either) is NEVER shredded into its own column: it is routed
/// losslessly through the `unmapped_tail` `__spilled_root__` object and restored at its original
/// root position on read.
pub const RESERVED_STRIPE_COLUMNS: &[&str] = &[
    COL_ID,
    COL_EVENT_TIME_MS,
    COL_INGEST_TIME_MS,
    COL_CLASS_UID,
    COL_SOURCE_TYPE_ID,
    COL_SOURCE_TYPE,
    COL_OCSF_VERSION,
    COL_JSON_META,
    UNMAPPED_TAIL_COLUMN,
];

/// `true` if a payload root key would collide with an encoder-owned stripe column.
pub fn is_reserved_stripe_column(name: &str) -> bool {
    RESERVED_STRIPE_COLUMNS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
}

/// `true` if a key at the root of an array element object would collide with an encoder-owned
/// array leaf (`_json_meta` element markers or the primitive-element leaf).
fn is_reserved_array_leaf(name: &str) -> bool {
    name.eq_ignore_ascii_case(COL_JSON_META) || name == PRIMITIVE_ELEM_LEAF
}

/// Compact bit-packed presence bitmap (1 bit per row/element, LSB-first per byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceBitmap {
    pub len: usize,
    pub bytes: Vec<u8>,
}

impl PresenceBitmap {
    pub fn new_all_false(len: usize) -> Self {
        Self {
            len,
            bytes: vec![0u8; len.div_ceil(8)],
        }
    }

    pub fn new_all_true(len: usize) -> Self {
        let mut bytes = vec![0xFFu8; len.div_ceil(8)];
        let rem = len % 8;
        if rem != 0 {
            if let Some(last) = bytes.last_mut() {
                *last = (1u8 << rem) - 1;
            }
        }
        Self { len, bytes }
    }

    pub fn push(&mut self, present: bool) {
        let idx = self.len;
        if idx % 8 == 0 {
            self.bytes.push(0);
        }
        if present {
            self.bytes[idx / 8] |= 1u8 << (idx % 8);
        }
        self.len += 1;
    }

    pub fn resize_false(&mut self, new_len: usize) {
        if new_len <= self.len {
            return;
        }
        self.bytes.resize(new_len.div_ceil(8), 0);
        self.len = new_len;
    }

    #[inline]
    pub fn set(&mut self, idx: usize, present: bool) {
        debug_assert!(idx < self.len);
        if present {
            self.bytes[idx / 8] |= 1u8 << (idx % 8);
        } else {
            self.bytes[idx / 8] &= !(1u8 << (idx % 8));
        }
    }

    #[inline]
    pub fn get(&self, idx: usize) -> bool {
        if idx >= self.len {
            return false;
        }
        (self.bytes[idx / 8] & (1u8 << (idx % 8))) != 0
    }

    pub fn any_true(&self) -> bool {
        self.bytes.iter().any(|&b| b != 0)
    }

    pub fn all_true(&self) -> bool {
        let full = self.len / 8;
        if self.bytes[..full].iter().any(|&b| b != 0xFF) {
            return false;
        }
        let rem = self.len % 8;
        if rem > 0 {
            let mask = (1u8 << rem) - 1;
            if (self.bytes[full] & mask) != mask {
                return false;
            }
        }
        true
    }

    /// Extract a sub-range `[range.start..range.end)` as a fresh `PresenceBitmap`.
    pub fn slice(&self, range: Range<usize>) -> Self {
        let end = range.end.min(self.len);
        let start = range.start.min(end);
        let new_len = end - start;
        let mut out = Self::new_all_false(new_len);
        for (dst, src) in (start..end).enumerate() {
            if self.get(src) {
                out.set(dst, true);
            }
        }
        out
    }

    /// Concatenate multiple `PresenceBitmap`s in order.
    pub fn concat(parts: &[&PresenceBitmap]) -> Self {
        let total: usize = parts.iter().map(|p| p.len).sum();
        let mut out = Self {
            len: 0,
            bytes: Vec::with_capacity(total.div_ceil(8)),
        };
        for p in parts {
            for i in 0..p.len {
                out.push(p.get(i));
            }
        }
        out
    }
}

/// Physical column data type tag stored in the segment directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnDtype {
    String,
    Int64,
    UInt64,
    Float64,
    Bool,
    Fixed16,
}

/// Format a packed big-endian IPv4 `u32` into a 15-byte stack buffer with zero heap allocation (`CP-4`).
#[inline]
pub fn format_ipv4_buf(ip: u32, buf: &mut [u8; 15]) -> &str {
    #[inline]
    fn push_octet(oct: u8, buf: &mut [u8; 15], pos: &mut usize) {
        if oct >= 100 {
            buf[*pos] = b'0' + (oct / 100);
            buf[*pos + 1] = b'0' + ((oct / 10) % 10);
            buf[*pos + 2] = b'0' + (oct % 10);
            *pos += 3;
        } else if oct >= 10 {
            buf[*pos] = b'0' + (oct / 10);
            buf[*pos + 1] = b'0' + (oct % 10);
            *pos += 2;
        } else {
            buf[*pos] = b'0' + oct;
            *pos += 1;
        }
    }
    let [a, b, c, d] = ip.to_be_bytes();
    let mut pos = 0usize;
    push_octet(a, buf, &mut pos);
    buf[pos] = b'.';
    pos += 1;
    push_octet(b, buf, &mut pos);
    buf[pos] = b'.';
    pos += 1;
    push_octet(c, buf, &mut pos);
    buf[pos] = b'.';
    pos += 1;
    push_octet(d, buf, &mut pos);
    std::str::from_utf8(&buf[..pos]).unwrap_or("")
}

/// Typed columnar payload with a presence bitmap.
/// Missing string entries are ALWAYS `""` for zero `''` vs `NULL` semantic drift.
#[derive(Debug, Clone, PartialEq)]
pub enum ColumnValues {
    String(Vec<String>),
    /// Dictionary-encoded UTF-8 strings (`codes[i]` indexes into `dict`). Eliminates per-row
    /// heap `String` allocations on `DictZstdStrings` columns and enables O(dict_len) vectorized
    /// predicate evaluation and O(1) dictionary-indexed grouping in Gear-1!
    DictStrings { dict: Vec<String>, codes: Vec<u16> },
    /// Native packed big-endian IPv4 addresses (`u32::from_be_bytes([a, b, c, d])`, `CP-4`).
    /// Decoded directly from `ColumnCodec::Ipv4Zstd` with zero heap `String` allocations!
    /// Absent rows have `presence.get(i) == false` and value `0u32`; every present row is
    /// guaranteed to be a canonical dotted-quad IPv4 string (never `""`).
    Ipv4(Vec<u32>),
    Int64(Vec<i64>),
    UInt64(Vec<u64>),
    Float64(Vec<f64>),
    Bool(Vec<bool>),
    Fixed16(Vec<[u8; 16]>),
}

/// Reconstruct an exact `serde_json::Value` from a stringified polymorphic cell + `JTYPE_*` tag.
pub(crate) fn string_with_jtype_to_json(s: &str, tag: u8) -> Option<Value> {
    match tag {
        JTYPE_ABSENT => None,
        JTYPE_STRING => Some(Value::String(s.to_string())),
        JTYPE_I64 => s
            .parse::<i64>()
            .ok()
            .map(Value::from)
            .or_else(|| Some(Value::String(s.to_string()))),
        JTYPE_U64 => s
            .parse::<u64>()
            .ok()
            .map(Value::from)
            .or_else(|| Some(Value::String(s.to_string()))),
        JTYPE_F64 => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .or_else(|| Some(Value::String(s.to_string()))),
        JTYPE_BOOL => Some(Value::Bool(s == "true")),
        JTYPE_JSON => crate::storage::json_depth::from_stored_str::<Value>(s)
            .ok()
            .or_else(|| Some(Value::String(s.to_string()))),
        _ => Some(Value::String(s.to_string())),
    }
}

/// Decoded single column stream: `(presence_bitmap, typed_values, optional polymorphic tags)`.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnData {
    pub presence: PresenceBitmap,
    pub values: ColumnValues,
    /// Optional per-cell `JTYPE_*` tag vector emitted ONLY when a column mixes incompatible JSON
    /// types in the same stripe (e.g. `443` + `"unknown"`, or `-1` + `u64::MAX`). Always `None`
    /// (`0 B` overhead) on homogeneous columns!
    pub json_types: Option<Vec<u8>>,
}

impl ColumnData {
    pub fn empty_strings(len: usize) -> Self {
        Self {
            presence: PresenceBitmap::new_all_false(len),
            // Represent empty string chunks as 1-entry `DictStrings` so concatenating sparse
            // Zone-2/Zone-3 mini/super-chunks preserves `DictStrings` instead of silently
            // downgrading the entire 8,192-row stripe to `Vec<String>` (`CP-4`)!
            values: ColumnValues::DictStrings {
                dict: vec![String::new()],
                codes: vec![0u16; len],
            },
            json_types: None,
        }
    }

    /// Extract a contiguous row/element slice `[range.start..range.end)`.
    pub fn slice(&self, range: Range<usize>) -> Self {
        let end = range.end.min(self.len());
        let start = range.start.min(end);
        let presence = self.presence.slice(start..end);
        let values = match &self.values {
            ColumnValues::String(v) => ColumnValues::String(v[start..end].to_vec()),
            ColumnValues::DictStrings { dict, codes } => ColumnValues::DictStrings {
                dict: dict.clone(),
                codes: codes[start..end].to_vec(),
            },
            ColumnValues::Ipv4(v) => ColumnValues::Ipv4(v[start..end].to_vec()),
            ColumnValues::Int64(v) => ColumnValues::Int64(v[start..end].to_vec()),
            ColumnValues::UInt64(v) => ColumnValues::UInt64(v[start..end].to_vec()),
            ColumnValues::Float64(v) => ColumnValues::Float64(v[start..end].to_vec()),
            ColumnValues::Bool(v) => ColumnValues::Bool(v[start..end].to_vec()),
            ColumnValues::Fixed16(v) => ColumnValues::Fixed16(v[start..end].to_vec()),
        };
        let json_types = self
            .json_types
            .as_ref()
            .map(|jt| jt[start..end].to_vec());
        Self {
            presence,
            values,
            json_types,
        }
    }

    /// Concatenate multiple `ColumnData` chunks of matching `ColumnDtype`.
    pub fn concat(parts: Vec<ColumnData>, fallback_dtype: ColumnDtype) -> Self {
        if parts.is_empty() {
            return match fallback_dtype {
                ColumnDtype::String => Self::empty_strings(0),
                ColumnDtype::Int64 => Self {
                    presence: PresenceBitmap::new_all_false(0),
                    values: ColumnValues::Int64(Vec::new()),
                    json_types: None,
                },
                ColumnDtype::UInt64 => Self {
                    presence: PresenceBitmap::new_all_false(0),
                    values: ColumnValues::UInt64(Vec::new()),
                    json_types: None,
                },
                ColumnDtype::Float64 => Self {
                    presence: PresenceBitmap::new_all_false(0),
                    values: ColumnValues::Float64(Vec::new()),
                    json_types: None,
                },
                ColumnDtype::Bool => Self {
                    presence: PresenceBitmap::new_all_false(0),
                    values: ColumnValues::Bool(Vec::new()),
                    json_types: None,
                },
                ColumnDtype::Fixed16 => Self {
                    presence: PresenceBitmap::new_all_false(0),
                    values: ColumnValues::Fixed16(Vec::new()),
                    json_types: None,
                },
            };
        }
        if parts.len() == 1 {
            return parts.into_iter().next().unwrap();
        }
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let pres_refs: Vec<&PresenceBitmap> = parts.iter().map(|p| &p.presence).collect();
        let presence = PresenceBitmap::concat(&pres_refs);
        let any_poly = parts.iter().any(|p| p.json_types.is_some());
        let json_types = if any_poly {
            let mut jt = Vec::with_capacity(total);
            for p in &parts {
                if let Some(ref tags) = p.json_types {
                    jt.extend_from_slice(tags);
                } else {
                    let default_tag = match &p.values {
                        ColumnValues::String(_)
                        | ColumnValues::DictStrings { .. }
                        | ColumnValues::Ipv4(_) => JTYPE_STRING,
                        ColumnValues::Int64(_) => JTYPE_I64,
                        ColumnValues::UInt64(_) => JTYPE_U64,
                        ColumnValues::Float64(_) => JTYPE_F64,
                        ColumnValues::Bool(_) => JTYPE_BOOL,
                        ColumnValues::Fixed16(_) => JTYPE_STRING,
                    };
                    for i in 0..p.len() {
                        jt.push(if p.presence.get(i) {
                            default_tag
                        } else {
                            JTYPE_ABSENT
                        });
                    }
                }
            }
            Some(jt)
        } else {
            None
        };

        let values = match parts[0].dtype() {
            ColumnDtype::String => {
                // Preserve native `ColumnValues::Ipv4(Vec<u32>)` across Zone-2/Zone-3 mini/super-chunk
                // concatenation even when sparse chunks were filled with `ColumnData::empty_strings`
                // (`!presence.any_true()`) (`CP-4`).
                let any_ipv4 = parts
                    .iter()
                    .any(|p| matches!(&p.values, ColumnValues::Ipv4(_)));
                let can_merge_ipv4 = any_ipv4
                    && parts.iter().all(|p| {
                        matches!(&p.values, ColumnValues::Ipv4(_)) || !p.presence.any_true()
                    });
                if can_merge_ipv4 {
                    let mut out = Vec::with_capacity(total);
                    for p in parts {
                        match p.values {
                            ColumnValues::Ipv4(v) => out.extend(v),
                            _ => out.resize(out.len() + p.len(), 0u32),
                        }
                    }
                    ColumnValues::Ipv4(out)
                } else {
                // Preserve zero-copy `ColumnValues::DictStrings` across Zone-3 super-chunk
                // concatenation (e.g. `device.hostname`, `api.operation`, `user.name`) by
                // merging chunk dictionaries without cloning strings and remapping `u16` codes!
                let can_merge_dict = parts.iter().all(|p| {
                    matches!(
                        &p.values,
                        ColumnValues::DictStrings { dict, codes }
                            if codes.iter().all(|&c| (c as usize) < dict.len())
                    )
                });
                let merged_dict_opt = if can_merge_dict {
                    let mut dedup: HashMap<&str, u16> = HashMap::new();
                    let mut remaps: Vec<(Vec<u16>, Vec<bool>)> = Vec::with_capacity(parts.len());
                    let mut next_id: usize = 0;
                    let mut overflow = false;
                    for p in &parts {
                        let ColumnValues::DictStrings { dict, .. } = &p.values else {
                            unreachable!();
                        };
                        let mut remap = Vec::with_capacity(dict.len());
                        let mut keep = Vec::with_capacity(dict.len());
                        for s in dict {
                            if let Some(&gid) = dedup.get(s.as_str()) {
                                remap.push(gid);
                                keep.push(false);
                            } else if next_id <= u16::MAX as usize {
                                let gid = next_id as u16;
                                next_id += 1;
                                dedup.insert(s.as_str(), gid);
                                remap.push(gid);
                                keep.push(true);
                            } else {
                                overflow = true;
                                break;
                            }
                        }
                        if overflow {
                            break;
                        }
                        remaps.push((remap, keep));
                    }
                    drop(dedup);
                    if overflow {
                        None
                    } else {
                        Some((next_id, remaps))
                    }
                } else {
                    None
                };

                if let Some((dict_cap, remaps)) = merged_dict_opt {
                    let mut merged_dict = Vec::with_capacity(dict_cap);
                    let mut merged_codes = Vec::with_capacity(total);
                    for (p, (remap, keep)) in parts.into_iter().zip(remaps.into_iter()) {
                        let ColumnValues::DictStrings { dict, codes } = p.values else {
                            unreachable!();
                        };
                        for (s, k) in dict.into_iter().zip(keep.into_iter()) {
                            if k {
                                merged_dict.push(s);
                            }
                        }
                        for c in codes {
                            merged_codes.push(remap[c as usize]);
                        }
                    }
                    ColumnValues::DictStrings {
                        dict: merged_dict,
                        codes: merged_codes,
                    }
                } else {
                    let mut out = Vec::with_capacity(total);
                    let mut ip_buf = [0u8; 15];
                    for p in parts {
                        match p.values {
                            ColumnValues::String(v) => out.extend(v),
                            ColumnValues::DictStrings { dict, codes } => {
                                for c in codes {
                                    out.push(dict.get(c as usize).cloned().unwrap_or_default());
                                }
                            }
                            ColumnValues::Ipv4(v) => {
                                for (i, ip) in v.into_iter().enumerate() {
                                    if p.presence.get(i) {
                                        out.push(format_ipv4_buf(ip, &mut ip_buf).to_owned());
                                    } else {
                                        out.push(String::new());
                                    }
                                }
                            }
                            _ => {
                                for i in 0..p.len() {
                                    out.push(p.value_as_string(i));
                                }
                            }
                        }
                    }
                    ColumnValues::String(out)
                }
                }
            }
            ColumnDtype::Int64 => {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    if let ColumnValues::Int64(v) = p.values {
                        out.extend(v);
                    }
                }
                ColumnValues::Int64(out)
            }
            ColumnDtype::UInt64 => {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    if let ColumnValues::UInt64(v) = p.values {
                        out.extend(v);
                    }
                }
                ColumnValues::UInt64(out)
            }
            ColumnDtype::Float64 => {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    if let ColumnValues::Float64(v) = p.values {
                        out.extend(v);
                    }
                }
                ColumnValues::Float64(out)
            }
            ColumnDtype::Bool => {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    if let ColumnValues::Bool(v) = p.values {
                        out.extend(v);
                    }
                }
                ColumnValues::Bool(out)
            }
            ColumnDtype::Fixed16 => {
                let mut out = Vec::with_capacity(total);
                for p in parts {
                    if let ColumnValues::Fixed16(v) = p.values {
                        out.extend(v);
                    }
                }
                ColumnValues::Fixed16(out)
            }
        };

        Self {
            presence,
            values,
            json_types,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.presence.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn dtype(&self) -> ColumnDtype {
        match &self.values {
            ColumnValues::String(_)
            | ColumnValues::DictStrings { .. }
            | ColumnValues::Ipv4(_) => ColumnDtype::String,
            ColumnValues::Int64(_) => ColumnDtype::Int64,
            ColumnValues::UInt64(_) => ColumnDtype::UInt64,
            ColumnValues::Float64(_) => ColumnDtype::Float64,
            ColumnValues::Bool(_) => ColumnDtype::Bool,
            ColumnValues::Fixed16(_) => ColumnDtype::Fixed16,
        }
    }

    #[inline]
    pub fn is_present(&self, idx: usize) -> bool {
        self.presence.get(idx)
    }

    /// Borrow dictionary & row codes when this column is dictionary-encoded (`DictZstdStrings`).
    #[inline]
    pub fn as_dict_strings(&self) -> Option<(&[String], &[u16])> {
        match &self.values {
            ColumnValues::DictStrings { dict, codes } => Some((dict.as_slice(), codes.as_slice())),
            _ => None,
        }
    }

    /// Borrow native big-endian IPv4 slice when this column is `Ipv4Zstd`-decoded (`CP-4`).
    #[inline]
    pub fn as_ipv4(&self) -> Option<&[u32]> {
        match &self.values {
            ColumnValues::Ipv4(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Ensure string storage is backed by a mutable `Vec<String>`, materializing `DictStrings` /
    /// `Ipv4` in place only when a caller needs per-row mutation (e.g., `message`/`metadata.uid` dedup).
    pub fn materialize_plain_strings_mut(&mut self) -> Option<&mut Vec<String>> {
        match &self.values {
            ColumnValues::DictStrings { dict, codes } => {
                let plain: Vec<String> = codes
                    .iter()
                    .map(|&c| dict.get(c as usize).cloned().unwrap_or_default())
                    .collect();
                self.values = ColumnValues::String(plain);
            }
            ColumnValues::Ipv4(v) => {
                let mut ip_buf = [0u8; 15];
                let plain: Vec<String> = v
                    .iter()
                    .enumerate()
                    .map(|(i, &ip)| {
                        if self.presence.get(i) {
                            format_ipv4_buf(ip, &mut ip_buf).to_owned()
                        } else {
                            String::new()
                        }
                    })
                    .collect();
                self.values = ColumnValues::String(plain);
            }
            _ => {}
        }
        match &mut self.values {
            ColumnValues::String(v) => Some(v),
            _ => None,
        }
    }

    /// Borrow string slice for row/elem `idx` if this is a `String` column (missing => `""`).
    #[inline]
    pub fn as_str(&self, idx: usize) -> Option<&str> {
        match &self.values {
            ColumnValues::String(v) => v.get(idx).map(|s| s.as_str()),
            ColumnValues::DictStrings { dict, codes } => codes
                .get(idx)
                .and_then(|&c| dict.get(c as usize))
                .map(|s| s.as_str()),
            _ => None,
        }
    }

    /// Convert any cell at `idx` into canonical `""`-normalized string representation
    /// (missing => `""`, never `NULL`).
    pub fn value_as_string(&self, idx: usize) -> String {
        if !self.presence.get(idx) {
            return String::new();
        }
        match &self.values {
            ColumnValues::String(v) => v.get(idx).cloned().unwrap_or_default(),
            ColumnValues::DictStrings { dict, codes } => codes
                .get(idx)
                .and_then(|&c| dict.get(c as usize))
                .cloned()
                .unwrap_or_default(),
            ColumnValues::Ipv4(v) => v
                .get(idx)
                .map(|&ip| {
                    let mut buf = [0u8; 15];
                    format_ipv4_buf(ip, &mut buf).to_owned()
                })
                .unwrap_or_default(),
            ColumnValues::Int64(v) => v.get(idx).map(|x| x.to_string()).unwrap_or_default(),
            ColumnValues::UInt64(v) => v.get(idx).map(|x| x.to_string()).unwrap_or_default(),
            ColumnValues::Float64(v) => v.get(idx).map(|x| x.to_string()).unwrap_or_default(),
            ColumnValues::Bool(v) => v.get(idx).map(|x| x.to_string()).unwrap_or_default(),
            ColumnValues::Fixed16(v) => v
                .get(idx)
                .map(|b| uuid::Uuid::from_bytes(*b).to_string())
                .unwrap_or_default(),
        }
    }

    /// Materialize this column as an Arrow `ArrayRef` with non-nullable `""` string semantics.
    pub fn to_arrow_array(&self) -> Result<(DataType, ArrayRef)> {
        match &self.values {
            ColumnValues::String(v) => {
                let arr = StringArray::from_iter_values(v.iter().map(|s| s.as_str()));
                Ok((DataType::Utf8, Arc::new(arr)))
            }
            ColumnValues::DictStrings { dict, codes } => {
                let arr = StringArray::from_iter_values(codes.iter().map(|&c| {
                    dict.get(c as usize).map(|s| s.as_str()).unwrap_or("")
                }));
                Ok((DataType::Utf8, Arc::new(arr)))
            }
            ColumnValues::Ipv4(v) => {
                let mut builder =
                    StringBuilder::with_capacity(v.len(), v.len().saturating_mul(12));
                let mut ip_buf = [0u8; 15];
                for (i, &ip) in v.iter().enumerate() {
                    if self.presence.get(i) {
                        builder.append_value(format_ipv4_buf(ip, &mut ip_buf));
                    } else {
                        builder.append_value("");
                    }
                }
                Ok((DataType::Utf8, Arc::new(builder.finish())))
            }
            ColumnValues::Int64(v) => {
                let arr = Int64Array::from(v.clone());
                Ok((DataType::Int64, Arc::new(arr)))
            }
            ColumnValues::UInt64(v) => {
                let arr = UInt64Array::from(v.clone());
                Ok((DataType::UInt64, Arc::new(arr)))
            }
            ColumnValues::Float64(v) => {
                let arr = Float64Array::from(v.clone());
                Ok((DataType::Float64, Arc::new(arr)))
            }
            ColumnValues::Bool(v) => {
                let arr = BooleanArray::from(v.clone());
                Ok((DataType::Boolean, Arc::new(arr)))
            }
            ColumnValues::Fixed16(v) => {
                let mut builder = FixedSizeBinaryBuilder::with_capacity(v.len(), 16);
                for item in v {
                    builder
                        .append_value(item)
                        .map_err(|e| StorageError::Arrow(e.to_string()))?;
                }
                Ok((DataType::FixedSizeBinary(16), Arc::new(builder.finish())))
            }
        }
    }

    /// Convert cell at `idx` back to a `serde_json::Value` (returns `None` when absent).
    /// Preserves 100% exact JSON types on polymorphic columns (`443` + `"unknown"`, `>2^53` ints)!
    pub fn to_json_value(&self, idx: usize) -> Option<Value> {
        if !self.presence.get(idx) {
            return None;
        }
        if let Some(ref jt) = self.json_types {
            if let Some(s) = self.as_str(idx) {
                let tag = jt.get(idx).copied().unwrap_or(JTYPE_STRING);
                return string_with_jtype_to_json(s, tag);
            }
        }
        match &self.values {
            ColumnValues::String(v) => v.get(idx).map(|s| Value::String(s.clone())),
            ColumnValues::DictStrings { dict, codes } => codes
                .get(idx)
                .and_then(|&c| dict.get(c as usize))
                .map(|s| Value::String(s.clone())),
            ColumnValues::Ipv4(v) => v.get(idx).map(|&ip| {
                let mut buf = [0u8; 15];
                Value::String(format_ipv4_buf(ip, &mut buf).to_owned())
            }),
            ColumnValues::Int64(v) => v.get(idx).map(|&x| Value::from(x)),
            ColumnValues::UInt64(v) => v.get(idx).map(|&x| Value::from(x)),
            ColumnValues::Float64(v) => v
                .get(idx)
                .and_then(|&x| serde_json::Number::from_f64(x).map(Value::Number)),
            ColumnValues::Bool(v) => v.get(idx).map(|&x| Value::Bool(x)),
            ColumnValues::Fixed16(v) => v
                .get(idx)
                .map(|b| Value::String(uuid::Uuid::from_bytes(*b).to_string())),
        }
    }
}

/// Decoded batch of requested scalar columns for one stripe (`<= 8,192` rows).
#[derive(Debug, Clone)]
pub struct StripeBatch {
    pub stripe_idx: u32,
    pub row_start: u32,
    pub row_count: usize,
    pub columns: BTreeMap<String, ColumnData>,
}

impl StripeBatch {
    /// Get a column by path.
    #[inline]
    pub fn column(&self, path: &str) -> Option<&ColumnData> {
        self.columns.get(path)
    }

    /// Get string slice for `(path, row_idx)`. Returns `""` if column or row is missing.
    #[inline]
    pub fn get_str(&self, path: &str, row_idx: usize) -> &str {
        self.columns
            .get(path)
            .and_then(|c| c.as_str(row_idx))
            .unwrap_or("")
    }

    /// Get string-coerced value for `(path, row_idx)` (missing => `""`).
    #[inline]
    pub fn get_value_as_string(&self, path: &str, row_idx: usize) -> String {
        self.columns
            .get(path)
            .map(|c| c.value_as_string(row_idx))
            .unwrap_or_default()
    }

    /// Get `i64` value for `(path, row_idx)` if present.
    #[inline]
    pub fn get_i64(&self, path: &str, row_idx: usize) -> Option<i64> {
        let col = self.columns.get(path)?;
        if !col.is_present(row_idx) {
            return None;
        }
        match &col.values {
            ColumnValues::Int64(v) => v.get(row_idx).copied(),
            ColumnValues::UInt64(v) => v.get(row_idx).and_then(|&x| i64::try_from(x).ok()),
            _ => None,
        }
    }

    /// Get `u64` value for `(path, row_idx)` if present.
    #[inline]
    pub fn get_u64(&self, path: &str, row_idx: usize) -> Option<u64> {
        let col = self.columns.get(path)?;
        if !col.is_present(row_idx) {
            return None;
        }
        match &col.values {
            ColumnValues::UInt64(v) => v.get(row_idx).copied(),
            ColumnValues::Int64(v) => v.get(row_idx).and_then(|&x| u64::try_from(x).ok()),
            _ => None,
        }
    }

    /// Get `f64` value for `(path, row_idx)` if present.
    #[inline]
    pub fn get_f64(&self, path: &str, row_idx: usize) -> Option<f64> {
        let col = self.columns.get(path)?;
        if !col.is_present(row_idx) {
            return None;
        }
        match &col.values {
            ColumnValues::Float64(v) => v.get(row_idx).copied(),
            ColumnValues::Int64(v) => v.get(row_idx).map(|&x| x as f64),
            ColumnValues::UInt64(v) => v.get(row_idx).map(|&x| x as f64),
            _ => None,
        }
    }

    /// Get `bool` value for `(path, row_idx)` if present.
    #[inline]
    pub fn get_bool(&self, path: &str, row_idx: usize) -> Option<bool> {
        let col = self.columns.get(path)?;
        if !col.is_present(row_idx) {
            return None;
        }
        match &col.values {
            ColumnValues::Bool(v) => v.get(row_idx).copied(),
            _ => None,
        }
    }

    /// Get raw 16-byte `UUIDv8` for `row_idx` (when `_id` column was requested).
    #[inline]
    pub fn get_id(&self, row_idx: usize) -> Option<[u8; 16]> {
        let col = self.columns.get(COL_ID)?;
        match &col.values {
            ColumnValues::Fixed16(v) => v.get(row_idx).copied(),
            _ => None,
        }
    }

    /// Materialize the requested columns into a zero-copy-ready Arrow `RecordBatch`
    /// (non-nullable `""` strings for missing fields — zero `''` vs `NULL` drift in DuckDB).
    pub fn to_arrow_record_batch(&self, col_paths: &[&str]) -> Result<RecordBatch> {
        let mut fields = Vec::with_capacity(col_paths.len());
        let mut arrays = Vec::with_capacity(col_paths.len());
        for &path in col_paths {
            let (dtype, arr) = match self.columns.get(path) {
                Some(col) => col.to_arrow_array()?,
                None => {
                    let arr = StringArray::from_iter_values(
                        std::iter::repeat_n("", self.row_count),
                    );
                    (DataType::Utf8, Arc::new(arr) as ArrayRef)
                }
            };
            fields.push(Field::new(path, dtype, false));
            arrays.push(arr);
        }
        let schema = Arc::new(Schema::new(fields));
        RecordBatch::try_new(schema, arrays).map_err(|e| StorageError::Arrow(e.to_string()))
    }
}

/// Maximum supported array-of-structs nesting depth (`[]` segments) in `.seg` Dremel stripes.
/// Caps recursion in `ArrayStructStripe::reconstruct_level` and `reader::attach_nested_array`.
///
/// This is the READ limit. The encoder writes at most [`MAX_ENCODED_ARRAY_DEPTH`] levels, but
/// v2.7.6 wrote as many levels as the JSON had (63 fit in its recursion limit), and those segments
/// must stay readable (f033).
pub const MAX_ARRAY_NESTING_DEPTH: usize = 64;

/// Deepest array nesting that gets its own columns. v2.7.6 rejects a segment with more levels.
const MAX_ENCODED_ARRAY_DEPTH: usize = 16;
/// Longest column path. Longer paths would be repeated in the footer for every stripe.
const MAX_COLUMN_PATH_BYTES: usize = 1024;
/// Nested arrays (`a[].b`) per stripe. Together with the promoted top-level arrays this stays
/// below the 2,048 arrays the v3 footer can hold.
const MAX_NESTED_ARRAYS: usize = 1024;
/// Elements of one array path per stripe, the largest offset v2.7.6 can read.
const MAX_ARRAY_ELEMENTS: usize = 4_000_000;
/// Array directory entries (leaf columns and offset levels) per stripe.
pub(crate) const MAX_ARRAY_DIR_COLS: usize = 4096;
/// Array cells (elements times columns, present or not) per stripe. A full 32 MiB stripe of
/// CloudTrail records inside `Records[]` needs about 10 million.
const MAX_ARRAY_CELLS: usize = 16 << 20;

/// Split a stored array path into its `[]` levels.
///
/// v2.7.6 also stored arrays below a key that itself ends in `[]` (`{"a[]": {"b": [1]}}` became
/// `a[].b` with ONE level), so the text alone is ambiguous and `levels`, the number of stored
/// offset lists, decides (f033). `levels_of` returns that number for another array of the stripe.
pub(crate) fn split_array_path<'a>(
    path: &'a str,
    levels: usize,
    levels_of: &dyn Fn(&str) -> Option<usize>,
) -> Option<Vec<&'a str>> {
    let naive: Vec<&str> = path.split("[].").collect();
    if naive.len() == levels {
        return Some(naive);
    }
    if levels == 0 || naive.len() < levels {
        return None;
    }
    let mut parts = Vec::with_capacity(levels);
    let mut end = path.len();
    for level in (1..levels).rev() {
        let at = path[..end]
            .rmatch_indices("[].")
            .map(|(i, _)| i)
            .find(|&i| levels_of(&path[..i]) == Some(level))?;
        parts.push(&path[at + 3..end]);
        end = at;
    }
    parts.push(&path[..end]);
    parts.reverse();
    Some(parts)
}

/// Decoded nested array-of-structs (or nested array-of-primitives) for one stripe.
///
/// Stores one `offsets: Vec<u32>` per `[]` nesting level (`level_offsets`) plus child leaf
/// columns of length `total_elements`. Guarantees 100% lossless element correlation:
/// optional fields omitted on element 0 stay `""` (`presence = false`) at index 0 and NEVER
/// shift element 1's value onto element 0.
#[derive(Debug, Clone)]
pub struct ArrayStructStripe {
    /// Canonical array path (e.g. `"enrichments"`, `"process.file.hashes"`, `"resources[].labels"`).
    pub array_path: String,
    /// Number of top-level rows in this stripe.
    pub row_count: usize,
    /// One offsets array per `[]` nesting level:
    /// - 1-level (`enrichments`): `[offsets_0]` where `offsets_0.len() == row_count + 1`.
    /// - 2-level (`resources[].labels`, `attacks[].tactics`): `[offsets_0, offsets_1]` where
    ///   `offsets_0.len() == row_count + 1` and `offsets_1.len() == parent_elems + 1`.
    pub level_offsets: Vec<Vec<u32>>,
    /// Child leaf columns keyed by relative path (e.g. `"name"`, `"provider"`, `"value"`, or
    /// `"$value"` for primitive arrays). Every leaf column has length `total_elements()`.
    pub columns: BTreeMap<String, ColumnData>,
}

impl ArrayStructStripe {
    /// Empty array stripe (when an array path does not occur in a given stripe).
    pub fn empty(array_path: impl Into<String>, row_count: usize) -> Self {
        Self {
            array_path: array_path.into(),
            row_count,
            level_offsets: vec![vec![0u32; row_count + 1]],
            columns: BTreeMap::new(),
        }
    }

    /// Number of `[]` nesting levels (1 for `enrichments`, 2 for `resources[].labels`).
    #[inline]
    pub fn nesting_depth(&self) -> usize {
        self.level_offsets.len()
    }

    /// Total flattened leaf elements across all rows in this stripe.
    #[inline]
    pub fn total_elements(&self) -> usize {
        self.level_offsets
            .last()
            .and_then(|v| v.last())
            .copied()
            .unwrap_or(0) as usize
    }

    /// Top-level `offsets` slice (`len == row_count + 1`).
    #[inline]
    pub fn offsets(&self) -> &[u32] {
        self.level_offsets
            .first()
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Checked variant of [`Self::row_leaf_range`]: returns `None` on out-of-bounds indices,
    /// non-monotonic/corrupt `level_offsets`, or excessive nesting depth (`> MAX_ARRAY_NESTING_DEPTH`).
    #[inline]
    pub fn try_row_leaf_range(&self, row_idx: usize) -> Option<Range<usize>> {
        if self.level_offsets.is_empty()
            || self.level_offsets.len() > MAX_ARRAY_NESTING_DEPTH
            || row_idx >= self.row_count
        {
            return None;
        }
        let s0 = *self.level_offsets[0].get(row_idx)? as usize;
        let e0 = *self.level_offsets[0].get(row_idx.checked_add(1)?)? as usize;
        if e0 < s0 || e0 > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
            return None;
        }
        let mut start = s0;
        let mut end = e0;
        for lvl in &self.level_offsets[1..] {
            let ns = *lvl.get(start)? as usize;
            let ne = *lvl.get(end)? as usize;
            if ne < ns || ne > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
                return None;
            }
            start = ns;
            end = ne;
        }
        Some(start..end)
    }

    /// Range of leaf element indices belonging to top-level `row_idx`
    /// (traverses all nesting levels automatically). Returns `0..0` on corrupt offsets.
    #[inline]
    pub fn row_leaf_range(&self, row_idx: usize) -> Range<usize> {
        self.try_row_leaf_range(row_idx).unwrap_or(0..0)
    }

    /// Checked variant of [`Self::level_range`]: returns `None` on corrupt/OOB offsets or
    /// excessive nesting depth.
    #[inline]
    pub fn try_level_range(&self, level: usize, parent_idx: usize) -> Option<Range<usize>> {
        if level >= MAX_ARRAY_NESTING_DEPTH || self.level_offsets.len() > MAX_ARRAY_NESTING_DEPTH {
            return None;
        }
        let offs = self.level_offsets.get(level)?;
        let start = *offs.get(parent_idx)? as usize;
        let end = *offs.get(parent_idx.checked_add(1)?)? as usize;
        if end < start || end > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
            return None;
        }
        Some(start..end)
    }

    /// Range of child elements at `level` belonging to parent index `parent_idx`.
    #[inline]
    pub fn level_range(&self, level: usize, parent_idx: usize) -> Range<usize> {
        self.try_level_range(level, parent_idx).unwrap_or(0..0)
    }

    /// Get string slice for `(child_path, elem_idx)`. Returns `""` if missing.
    #[inline]
    pub fn get_str(&self, child_path: &str, elem_idx: usize) -> &str {
        self.columns
            .get(child_path)
            .and_then(|c| c.as_str(elem_idx))
            .unwrap_or("")
    }

    /// Get canonical string representation for `(child_path, elem_idx)` (missing => `""`).
    #[inline]
    pub fn get_value_as_string(&self, child_path: &str, elem_idx: usize) -> String {
        self.columns
            .get(child_path)
            .map(|c| c.value_as_string(elem_idx))
            .unwrap_or_default()
    }

    /// Check whether `child_path` was explicitly present on `elem_idx`.
    #[inline]
    pub fn is_present(&self, child_path: &str, elem_idx: usize) -> bool {
        self.columns
            .get(child_path)
            .map(|c| c.is_present(elem_idx))
            .unwrap_or(false)
    }

    /// Checked variant of [`Self::reconstruct_row`]: returns `None` on corrupt offsets,
    /// excessive nesting depth (`> MAX_ARRAY_NESTING_DEPTH`), or out-of-bounds leaf ranges
    /// instead of panicking or OOM-allocating.
    pub fn try_reconstruct_row(&self, row_idx: usize) -> Option<Value> {
        if self.level_offsets.is_empty()
            || self.level_offsets.len() > MAX_ARRAY_NESTING_DEPTH
            || row_idx >= self.row_count
        {
            return None;
        }
        self.reconstruct_level(0, row_idx)
    }

    /// Reconstruct the exact nested JSON array for `row_idx` (preserving nesting levels and
    /// omitting fields where `presence == false`). Returns `[]` on corrupt offsets.
    pub fn reconstruct_row(&self, row_idx: usize) -> Value {
        self.try_reconstruct_row(row_idx)
            .unwrap_or_else(|| Value::Array(Vec::new()))
    }

    fn reconstruct_level(&self, level: usize, parent_idx: usize) -> Option<Value> {
        if level >= MAX_ARRAY_NESTING_DEPTH || self.level_offsets.len() > MAX_ARRAY_NESTING_DEPTH {
            return None;
        }
        let range = self.try_level_range(level, parent_idx)?;
        if level + 1 < self.level_offsets.len() {
            let next_len = self.level_offsets.get(level + 1)?.len();
            if range.end >= next_len {
                return None;
            }
            let mut items = Vec::with_capacity(range.len().min(65_536));
            for child_idx in range {
                items.push(self.reconstruct_level(level + 1, child_idx)?);
            }
            return Some(Value::Array(items));
        }
        if !self.columns.is_empty() {
            let max_col_len = self
                .columns
                .values()
                .map(|c| c.len())
                .max()
                .unwrap_or(0);
            if range.end > max_col_len {
                return None;
            }
        }
        let mut items = Vec::with_capacity(range.len().min(65_536));
        let meta_col = self.columns.get(COL_JSON_META);
        let prim_col = self.columns.get(PRIMITIVE_ELEM_LEAF);
        for elem_idx in range {
            if let Some(m) = meta_col.and_then(|mc| mc.as_str(elem_idx)) {
                if m == "__null__" {
                    items.push(Value::Null);
                    continue;
                }
                if let Some(raw_json) = m.strip_prefix("__json__") {
                    if let Ok(v) = crate::storage::json_depth::from_stored_str::<Value>(raw_json) {
                        items.push(v);
                        continue;
                    }
                }
            }
            if let Some(pc) = prim_col {
                if pc.is_present(elem_idx) {
                    if let Some(v) = pc.to_json_value(elem_idx) {
                        items.push(v);
                        continue;
                    }
                }
            }
            let mut obj = meta_col
                .and_then(|mc| mc.as_str(elem_idx))
                .filter(|s| !s.is_empty() && *s != "__null__" && !s.starts_with("__json__"))
                .and_then(|s| crate::storage::json_depth::from_stored_str::<Value>(s).ok())
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default();
            for (child_path, col) in &self.columns {
                if child_path == COL_JSON_META || child_path == PRIMITIVE_ELEM_LEAF {
                    continue;
                }
                if let Some(v) = col.to_json_value(elem_idx) {
                    insert_dotted(&mut obj, child_path, v);
                }
            }
            items.push(Value::Object(obj));
        }
        Some(Value::Array(items))
    }
}

/// Normalize an array path string (strip trailing `[]` so `"enrichments[]"` and `"enrichments"`
/// both map to `"enrichments"`, while keeping interior `[]` in `"resources[].labels"`).
pub fn normalize_array_path(path: &str) -> &str {
    path.strip_suffix("[]").unwrap_or(path)
}

/// The stored key of an array written without the `[]` of its parents: `attacks.tactics` is
/// `attacks[].tactics`. `None` when no key is that array (or `norm` is itself the key).
pub(crate) fn physical_array_key<'a>(
    norm: &str,
    mut keys: impl Iterator<Item = &'a String>,
) -> Option<&'a str> {
    if !norm.contains('.') {
        return None;
    }
    keys.find(|k| k.contains("[]") && k.replace("[]", "") == norm)
        .map(String::as_str)
}

pub(crate) fn insert_dotted_key(
    root: &mut Map<String, Value>,
    parent_dotted: &str,
    exact_key: &str,
    val: Value,
) {
    if parent_dotted.is_empty() {
        root.insert(exact_key.to_string(), val);
        return;
    }
    let mut cur = root;
    for seg in parent_dotted.split('.') {
        let next = cur
            .entry(seg.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !next.is_object() {
            *next = Value::Object(Map::new());
        }
        cur = next.as_object_mut().unwrap();
    }
    cur.insert(exact_key.to_string(), val);
}

pub(crate) fn insert_dotted(root: &mut Map<String, Value>, dotted: &str, val: Value) {
    let mut parts = dotted.split('.');
    let Some(first) = parts.next() else {
        return;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        root.insert(first.to_string(), val);
        return;
    }
    let entry = root
        .entry(first.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    let mut cur = entry.as_object_mut().unwrap();
    for &seg in &rest[..rest.len() - 1] {
        let next = cur
            .entry(seg.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !next.is_object() {
            *next = Value::Object(Map::new());
        }
        cur = next.as_object_mut().unwrap();
    }
    cur.insert(rest[rest.len() - 1].to_string(), val);
}

// ============================================================================
// Internal Builders for Segment-Wide Unmapped Thresholding & Stripe Encoding
// ============================================================================

/// Increment per-path row counts for all dotted leaf paths under `unmapped` in one JSON value.
/// Keys containing a literal `.` are never shredded so they stay verbatim in `unmapped_tail`.
/// Because JSON object keys at every level are unique and `.`-containing keys are skipped, every
/// dotted path emitted within a single row is strictly unique — no per-row `HashSet` or per-leaf
/// `String` allocation is needed once a path has been seen once in the segment.
fn count_unmapped_paths_in_value(
    val: &Value,
    path_buf: &mut String,
    counts: &mut FastHashMap<String, usize>,
) {
    if let Value::Object(map) = val {
        let orig_len = path_buf.len();
        for (k, v) in map {
            if k.contains('.') {
                continue;
            }
            path_buf.push('.');
            path_buf.push_str(k);
            if path_buf.len() > MAX_COLUMN_PATH_BYTES {
                path_buf.truncate(orig_len);
                continue;
            }
            match v {
                Value::Object(sub) if !sub.is_empty() => {
                    count_unmapped_paths_in_value(v, path_buf, counts);
                }
                Value::Null => {}
                _ => {
                    if let Some(cnt) = counts.get_mut(path_buf.as_str()) {
                        *cnt += 1;
                    } else {
                        counts.insert(path_buf.clone(), 1);
                    }
                }
            }
            path_buf.truncate(orig_len);
        }
    }
}

/// Scan all records in a segment and determine which `unmapped.*` dotted paths meet the
/// auto-shredding threshold: `count >= 64 || (count >= 2 && count / total_rows >= 0.01)`
/// (capped at `MAX_SHREDDED_UNMAPPED_COLS`).
pub(crate) fn compute_shredded_unmapped_paths(records: &[&OcsfRecord]) -> HashSet<String> {
    let total_rows = records.len();
    if total_rows == 0 {
        return HashSet::new();
    }

    let mut counts: FastHashMap<String, usize> =
        HashMap::with_capacity_and_hasher(32, Xxh3BuildHasher::new());
    let mut path_buf = String::with_capacity(96);

    for rec in records {
        if let Some(unmapped) = rec.payload.get("unmapped") {
            path_buf.clear();
            path_buf.push_str("unmapped");
            count_unmapped_paths_in_value(unmapped, &mut path_buf, &mut counts);
        }
    }

    let mut promoted: Vec<(String, usize)> = counts
        .into_iter()
        .filter(|(path, count)| {
            // NAN-4907: always shred `unmapped.claimed_source_type` (single fixed forensic path)
            // even on a 1-of-N spoofed event so `SELECT *` and spoofing detections always see it.
            path == "unmapped.claimed_source_type"
                || *count >= UNMAPPED_SHRED_MIN_ROWS
                || (*count >= 2 && (*count as f64 / total_rows as f64) >= UNMAPPED_SHRED_MIN_RATIO)
        })
        .collect();

    if promoted.len() > MAX_SHREDDED_UNMAPPED_COLS {
        promoted.sort_by(|a, b| {
            let a_prio = a.0 == "unmapped.claimed_source_type";
            let b_prio = b.0 == "unmapped.claimed_source_type";
            b_prio
                .cmp(&a_prio)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        promoted.truncate(MAX_SHREDDED_UNMAPPED_COLS);
    }

    promoted.into_iter().map(|(p, _)| p).collect()
}

/// Core OCSF & hunt paths prioritized when enforcing `MAX_PROMOTED_NON_UNMAPPED_COLS` so sparse
/// dynamic subtrees (e.g. `metadata.labels.*` / `extensions.*`) can never evict core schema columns.
fn is_priority_non_unmapped_path(path: &str) -> bool {
    is_trigram_indexed_path(path)
        || matches!(
            path,
            "raw_data"
                | "message"
                | "class_uid"
                | "category_uid"
                | "activity_id"
                | "activity_name"
                | "type_uid"
                | "severity_id"
                | "status_id"
                | "status"
                | "disposition_id"
                | "action_id"
                | "time"
                | "metadata.uid"
                | "metadata.version"
                | "metadata.log_source"
                | "device.hostname"
                | "device.ip"
                | "src_endpoint.ip"
                | "src_endpoint.hostname"
                | "src_endpoint.port"
                | "dst_endpoint.ip"
                | "dst_endpoint.hostname"
                | "dst_endpoint.domain"
                | "dst_endpoint.port"
                | "user.name"
                | "user.uid"
                | "actor.user.name"
                | "actor.user.uid"
                | "process.name"
                | "process.pid"
                | "file.name"
                | "http_request.http_method"
                | "http_response.code"
                | "api.operation"
                | "cloud.account.uid"
        )
}

/// Count non-`unmapped` leaf/array paths directly into `counts` without per-row `HashSet` or
/// per-leaf `String` allocations. Because JSON object keys are unique at every level and keys
/// containing `.` are skipped, each dotted path emitted within one row is strictly unique.
fn count_non_unmapped_paths_in_value(
    val: &Value,
    path_buf: &mut String,
    counts: &mut FastHashMap<String, usize>,
) {
    match val {
        Value::Null => {}
        Value::Object(map) => {
            if map.is_empty() {
                return;
            }
            let orig_len = path_buf.len();
            for (k, v) in map {
                if k.contains('.') {
                    continue;
                }
                path_buf.push('.');
                path_buf.push_str(k);
                if path_buf.len() <= MAX_COLUMN_PATH_BYTES {
                    count_non_unmapped_paths_in_value(v, path_buf, counts);
                }
                path_buf.truncate(orig_len);
            }
        }
        Value::Array(_) => {
            if let Some(cnt) = counts.get_mut(path_buf.as_str()) {
                *cnt += 1;
            } else {
                counts.insert(path_buf.clone(), 1);
            }
        }
        _ => {
            if let Some(cnt) = counts.get_mut(path_buf.as_str()) {
                *cnt += 1;
            } else {
                counts.insert(path_buf.clone(), 1);
            }
        }
    }
}

fn select_promoted_non_unmapped_from_counts(
    counts: FastHashMap<String, usize>,
) -> Option<HashSet<String>> {
    if counts.len() <= MAX_PROMOTED_NON_UNMAPPED_COLS {
        return None;
    }
    let mut ranked: Vec<(String, usize, bool)> = counts
        .into_iter()
        .map(|(p, c)| {
            let prio = is_priority_non_unmapped_path(&p);
            (p, c, prio)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked.truncate(MAX_PROMOTED_NON_UNMAPPED_COLS);
    Some(ranked.into_iter().map(|(p, _, _)| p).collect())
}

fn compute_promoted_non_unmapped_paths_iter<'a>(
    records: impl IntoIterator<Item = &'a OcsfRecord>,
) -> Option<HashSet<String>> {
    let mut counts: FastHashMap<String, usize> =
        HashMap::with_capacity_and_hasher(64, Xxh3BuildHasher::new());
    let mut path_buf = String::with_capacity(96);
    let mut seen_any = false;

    for rec in records {
        seen_any = true;
        if let Value::Object(root) = &rec.payload {
            for (k, v) in root {
                if k == "unmapped" || k.contains('.') {
                    continue;
                }
                path_buf.clear();
                path_buf.push_str(k);
                count_non_unmapped_paths_in_value(v, &mut path_buf, &mut counts);
            }
        }
    }
    if !seen_any {
        return None;
    }
    select_promoted_non_unmapped_from_counts(counts)
}

/// Scan all records in a segment and, if distinct non-`unmapped` scalar/array paths exceed
/// `MAX_PROMOTED_NON_UNMAPPED_COLS` (`512`), select the top `512` priority/frequent paths to
/// promote into typed columns so excess dynamic keys spill losslessly into `unmapped_tail` and
/// `SegmentFooter` can NEVER exceed `MAX_DECOMPRESSED_CHUNK_BYTES`.
///
/// Returns `None` on the common fast path (`<= 512` distinct paths -> promote all).
pub(crate) fn compute_promoted_non_unmapped_paths(records: &[&OcsfRecord]) -> Option<HashSet<String>> {
    compute_promoted_non_unmapped_paths_iter(records.iter().copied())
}

/// Segment-wide non-`unmapped` promotion set for a streaming compaction output, derived from the
/// input segment footers (`(all_scalar_columns, all_array_paths)` per input).
///
/// Returns `None` (promote every path, exactly like the batch writer's fast path) when no input
/// can have spilled root paths into `unmapped_tail` and the union stays within
/// `MAX_PROMOTED_NON_UNMAPPED_COLS`. Otherwise returns the top `512` paths (priority paths first,
/// then the number of inputs promoting them, then name) so EVERY stripe of the output promotes the
/// same bounded set and `footer.all_scalar_columns` cannot grow to `512 x stripes`.
pub(crate) fn union_promoted_non_unmapped_paths<'a>(
    inputs: impl IntoIterator<Item = (&'a [String], &'a [String])>,
) -> Option<HashSet<String>> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut may_have_spilled = false;
    for (scalars, arrays) in inputs {
        let mut input_paths: HashSet<String> = HashSet::new();
        for c in scalars {
            // Only skip encoder-owned reserved system columns (not user-defined `_`-prefixed
            // payload keys such as `_custom` / `_env` / `_ecs.version`, which `encode_stripe`
            // promotes and counts against `MAX_PROMOTED_NON_UNMAPPED_COLS`).
            if is_reserved_stripe_column(c) || c == "unmapped" || c.starts_with("unmapped.") {
                continue;
            }
            input_paths.insert(c.clone());
        }
        let scalar_count = input_paths.len();
        for a in arrays {
            if a == "unmapped" || a.starts_with("unmapped.") {
                continue;
            }
            // Promotion is decided on the top-level array value path (before any `[]` leaf).
            let top = a.split("[]").next().unwrap_or(a).trim_end_matches('.');
            if !top.is_empty() {
                input_paths.insert(top.to_string());
            }
        }
        if scalars.iter().any(|c| c == UNMAPPED_TAIL_COLUMN)
            && scalar_count.saturating_add(arrays.len()) >= MAX_PROMOTED_NON_UNMAPPED_COLS
        {
            may_have_spilled = true;
        }
        for p in input_paths {
            *counts.entry(p).or_insert(0) += 1;
        }
    }
    if !may_have_spilled && counts.len() <= MAX_PROMOTED_NON_UNMAPPED_COLS {
        return None;
    }
    let mut ranked: Vec<(String, usize, bool)> = counts
        .into_iter()
        .map(|(p, c)| {
            let prio = is_priority_non_unmapped_path(&p);
            (p, c, prio)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked.truncate(MAX_PROMOTED_NON_UNMAPPED_COLS);
    Some(ranked.into_iter().map(|(p, _, _)| p).collect())
}

/// Dynamic typed column builder with 100% lossless polymorphic widening (`0 B` tag overhead on
/// homogeneous columns; exact per-cell `JTYPE_*` tags whenever mixed types occur in a stripe!).
#[derive(Debug, Clone)]
pub(crate) struct ColumnBuilder {
    presence: PresenceBitmap,
    values: ColumnValues,
    json_types: Option<Vec<u8>>,
}

impl ColumnBuilder {
    fn json_tag_for(val: &Value) -> u8 {
        match val {
            Value::Null => JTYPE_ABSENT,
            Value::String(_) => JTYPE_STRING,
            Value::Bool(_) => JTYPE_BOOL,
            Value::Number(n) => {
                if n.as_i64().is_some() {
                    JTYPE_I64
                } else if n.as_u64().is_some() {
                    JTYPE_U64
                } else {
                    JTYPE_F64
                }
            }
            _ => JTYPE_JSON,
        }
    }

    fn new_from_json_value(row_idx: usize, val: &Value) -> Self {
        Self::new_from_json_value_with_cap(row_idx, val, row_idx + 1)
    }

    fn new_from_json_value_with_cap(row_idx: usize, val: &Value, cap_hint: usize) -> Self {
        let cap = cap_hint.max(row_idx + 1);
        let mut presence = PresenceBitmap {
            len: row_idx,
            bytes: vec![0u8; row_idx.div_ceil(8)],
        };
        presence.bytes.reserve(cap.div_ceil(8).saturating_sub(presence.bytes.len()));
        let mut json_types = None;
        let values = match val {
            Value::String(s) => {
                let mut v = Vec::with_capacity(cap);
                v.resize(row_idx, String::new());
                v.push(s.clone());
                ColumnValues::String(v)
            }
            Value::Bool(b) => {
                let mut v = Vec::with_capacity(cap);
                v.resize(row_idx, false);
                v.push(*b);
                ColumnValues::Bool(v)
            }
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    let mut v = Vec::with_capacity(cap);
                    v.resize(row_idx, 0i64);
                    v.push(i);
                    ColumnValues::Int64(v)
                } else if let Some(u) = n.as_u64() {
                    let mut v = Vec::with_capacity(cap);
                    v.resize(row_idx, 0u64);
                    v.push(u);
                    ColumnValues::UInt64(v)
                } else {
                    let mut v = Vec::with_capacity(cap);
                    v.resize(row_idx, 0.0f64);
                    v.push(n.as_f64().unwrap_or(0.0));
                    ColumnValues::Float64(v)
                }
            }
            other => {
                let mut v = Vec::with_capacity(cap);
                v.resize(row_idx, String::new());
                v.push(serde_json::to_string(other).unwrap_or_default());
                let mut jt = Vec::with_capacity(cap);
                jt.resize(row_idx, JTYPE_ABSENT);
                jt.push(JTYPE_JSON);
                json_types = Some(jt);
                ColumnValues::String(v)
            }
        };
        presence.push(true);
        Self {
            presence,
            values,
            json_types,
        }
    }

    fn new_strings(capacity: usize) -> Self {
        Self {
            presence: PresenceBitmap {
                len: 0,
                bytes: Vec::with_capacity(capacity.div_ceil(8)),
            },
            values: ColumnValues::String(Vec::with_capacity(capacity)),
            json_types: None,
        }
    }

    fn new_i64(capacity: usize) -> Self {
        Self {
            presence: PresenceBitmap {
                len: 0,
                bytes: Vec::with_capacity(capacity.div_ceil(8)),
            },
            values: ColumnValues::Int64(Vec::with_capacity(capacity)),
            json_types: None,
        }
    }

    fn new_u64(capacity: usize) -> Self {
        Self {
            presence: PresenceBitmap {
                len: 0,
                bytes: Vec::with_capacity(capacity.div_ceil(8)),
            },
            values: ColumnValues::UInt64(Vec::with_capacity(capacity)),
            json_types: None,
        }
    }

    fn new_fixed16(capacity: usize) -> Self {
        Self {
            presence: PresenceBitmap {
                len: 0,
                bytes: Vec::with_capacity(capacity.div_ceil(8)),
            },
            values: ColumnValues::Fixed16(Vec::with_capacity(capacity)),
            json_types: None,
        }
    }

    fn pad_to(&mut self, target_len: usize) {
        let cur = self.presence.len;
        if target_len <= cur {
            return;
        }
        self.presence.resize_false(target_len);
        match &mut self.values {
            ColumnValues::String(v) => v.resize(target_len, String::new()),
            ColumnValues::DictStrings { dict, codes } => {
                let mut plain: Vec<String> = codes
                    .iter()
                    .map(|&c| dict.get(c as usize).cloned().unwrap_or_default())
                    .collect();
                plain.resize(target_len, String::new());
                self.values = ColumnValues::String(plain);
            }
            ColumnValues::Ipv4(v) => v.resize(target_len, 0u32),
            ColumnValues::Int64(v) => v.resize(target_len, 0),
            ColumnValues::UInt64(v) => v.resize(target_len, 0),
            ColumnValues::Float64(v) => v.resize(target_len, 0.0),
            ColumnValues::Bool(v) => v.resize(target_len, false),
            ColumnValues::Fixed16(v) => v.resize(target_len, [0u8; 16]),
        }
        if let Some(ref mut jt) = self.json_types {
            jt.resize(target_len, JTYPE_ABSENT);
        }
    }

    /// Losslessly widen to polymorphic `ColumnValues::String` + exact per-cell `json_types` tags!
    /// Never truncates `> 2^53` integers or loses original JSON number/bool vs string distinction.
    fn widen_to_polymorphic_string(&mut self) {
        let len = self.presence.len;
        if self.json_types.is_none() {
            let base_tag = match &self.values {
                ColumnValues::String(_)
                | ColumnValues::DictStrings { .. }
                | ColumnValues::Ipv4(_) => JTYPE_STRING,
                ColumnValues::Int64(_) => JTYPE_I64,
                ColumnValues::UInt64(_) => JTYPE_U64,
                ColumnValues::Float64(_) => JTYPE_F64,
                ColumnValues::Bool(_) => JTYPE_BOOL,
                ColumnValues::Fixed16(_) => JTYPE_STRING,
            };
            let mut jt = Vec::with_capacity(len);
            for i in 0..len {
                jt.push(if self.presence.get(i) {
                    base_tag
                } else {
                    JTYPE_ABSENT
                });
            }
            self.json_types = Some(jt);
        }
        if matches!(self.values, ColumnValues::String(_)) {
            return;
        }
        let mut out = Vec::with_capacity(len);
        match &self.values {
            ColumnValues::String(_) => return,
            ColumnValues::DictStrings { dict, codes } => {
                for (i, &c) in codes.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        dict.get(c as usize).cloned().unwrap_or_default()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::Ipv4(v) => {
                let mut ip_buf = [0u8; 15];
                for (i, &ip) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        format_ipv4_buf(ip, &mut ip_buf).to_owned()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::Int64(v) => {
                for (i, &x) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        x.to_string()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::UInt64(v) => {
                for (i, &x) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        x.to_string()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::Float64(v) => {
                for (i, &x) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        x.to_string()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::Bool(v) => {
                for (i, &x) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        x.to_string()
                    } else {
                        String::new()
                    });
                }
            }
            ColumnValues::Fixed16(v) => {
                for (i, b) in v.iter().enumerate() {
                    out.push(if self.presence.get(i) {
                        uuid::Uuid::from_bytes(*b).to_string()
                    } else {
                        String::new()
                    });
                }
            }
        }
        self.values = ColumnValues::String(out);
    }

    fn try_promote_i64_to_u64(&mut self) -> bool {
        if let ColumnValues::Int64(v) = &self.values {
            if v.iter()
                .enumerate()
                .all(|(i, &x)| !self.presence.get(i) || x >= 0)
            {
                let out: Vec<u64> = v
                    .iter()
                    .enumerate()
                    .map(|(i, &x)| if self.presence.get(i) { x as u64 } else { 0 })
                    .collect();
                self.values = ColumnValues::UInt64(out);
                return true;
            }
        }
        false
    }

    fn try_promote_u64_to_i64(&mut self) -> bool {
        if let ColumnValues::UInt64(v) = &self.values {
            if v.iter()
                .enumerate()
                .all(|(i, &x)| !self.presence.get(i) || x <= i64::MAX as u64)
            {
                let out: Vec<i64> = v
                    .iter()
                    .enumerate()
                    .map(|(i, &x)| if self.presence.get(i) { x as i64 } else { 0 })
                    .collect();
                self.values = ColumnValues::Int64(out);
                return true;
            }
        }
        false
    }

    fn set_json_value(&mut self, idx: usize, val: &Value) {
        self.pad_to(idx);
        let is_append = idx == self.presence.len;

        // Ensure 100% lossless type compatibility (promote i64<->u64 cleanly when in range;
        // otherwise widen to polymorphic String + per-cell `json_types` tag!).
        match (&self.values, val) {
            (ColumnValues::String(_), Value::String(_)) => {}
            (ColumnValues::String(_), _) => {
                self.widen_to_polymorphic_string();
            }
            (ColumnValues::Bool(_), Value::Bool(_)) => {}
            (ColumnValues::Int64(_), Value::Number(n)) if n.as_i64().is_some() => {}
            (ColumnValues::UInt64(_), Value::Number(n)) if n.as_u64().is_some() => {}
            (ColumnValues::Int64(_), Value::Number(n)) if n.as_u64().is_some() => {
                if !self.try_promote_i64_to_u64() {
                    self.widen_to_polymorphic_string();
                }
            }
            (ColumnValues::UInt64(_), Value::Number(n)) if n.as_i64().is_some() => {
                if !self.try_promote_u64_to_i64() {
                    self.widen_to_polymorphic_string();
                }
            }
            (ColumnValues::Float64(_), Value::Number(n))
                if n.as_i64().is_none() && n.as_u64().is_none() => {}
            _ => {
                self.widen_to_polymorphic_string();
            }
        }

        let tag = Self::json_tag_for(val);

        if is_append {
            self.presence.push(true);
            if let Some(ref mut jt) = self.json_types {
                jt.push(tag);
            }
            match (&mut self.values, val) {
                (ColumnValues::String(v), Value::String(s)) => v.push(s.clone()),
                (ColumnValues::String(v), Value::Bool(b)) => v.push(b.to_string()),
                (ColumnValues::String(v), Value::Number(n)) => v.push(n.to_string()),
                (ColumnValues::String(v), other) => {
                    v.push(serde_json::to_string(other).unwrap_or_default());
                }
                (ColumnValues::Int64(v), Value::Number(n)) => v.push(n.as_i64().unwrap_or(0)),
                (ColumnValues::UInt64(v), Value::Number(n)) => v.push(n.as_u64().unwrap_or(0)),
                (ColumnValues::Float64(v), Value::Number(n)) => v.push(n.as_f64().unwrap_or(0.0)),
                (ColumnValues::Bool(v), Value::Bool(b)) => v.push(*b),
                _ => unreachable!(),
            }
        } else {
            self.presence.set(idx, true);
            if let Some(ref mut jt) = self.json_types {
                jt[idx] = tag;
            }
            match (&mut self.values, val) {
                (ColumnValues::String(v), Value::String(s)) => v[idx] = s.clone(),
                (ColumnValues::String(v), Value::Bool(b)) => v[idx] = b.to_string(),
                (ColumnValues::String(v), Value::Number(n)) => v[idx] = n.to_string(),
                (ColumnValues::String(v), other) => {
                    v[idx] = serde_json::to_string(other).unwrap_or_default();
                }
                (ColumnValues::Int64(v), Value::Number(n)) => v[idx] = n.as_i64().unwrap_or(0),
                (ColumnValues::UInt64(v), Value::Number(n)) => v[idx] = n.as_u64().unwrap_or(0),
                (ColumnValues::Float64(v), Value::Number(n)) => v[idx] = n.as_f64().unwrap_or(0.0),
                (ColumnValues::Bool(v), Value::Bool(b)) => v[idx] = *b,
                _ => unreachable!(),
            }
        }
    }

    fn finish(mut self, target_len: usize) -> ColumnData {
        self.pad_to(target_len);
        ColumnData {
            presence: self.presence,
            values: self.values,
            json_types: self.json_types,
        }
    }
}

/// Builder for an arbitrarily nested array-of-structs or array-of-primitives.
#[derive(Debug, Clone)]
pub(crate) struct ArrayBuilder {
    /// Parent array path if this is a nested array (e.g., `Some("resources")` for
    /// `"resources[].labels"`), else `None` for a 1-level array.
    parent_array: Option<String>,
    /// Own level offsets (`len == parent_count + 1`).
    own_offsets: Vec<u32>,
    /// Total elements emitted into this array level so far.
    elem_count: usize,
    /// Child leaf columns (each of length `elem_count`).
    leaves: BTreeMap<String, ColumnBuilder>,
    /// Number of `[]` levels, 1 for a top-level array.
    depth: usize,
    /// Arrays nested (at any depth) in this one. Each keeps an offset per element of this array.
    dependents: usize,
}

impl ArrayBuilder {
    fn new(parent_array: Option<String>, parent_idx: usize, depth: usize) -> Self {
        Self {
            parent_array,
            own_offsets: vec![0u32; parent_idx + 1],
            elem_count: 0,
            leaves: BTreeMap::new(),
            depth,
            dependents: 0,
        }
    }

    /// Set a value of an encoder-owned leaf (`_json_meta`, primitive elements). There is one of
    /// each per array, so they are always allowed.
    fn set_own_leaf(&mut self, budget: &mut ArrayBudget, leaf: &str, elem_idx: usize, val: &Value) {
        if let Some(col) = self.leaves.get_mut(leaf) {
            col.set_json_value(elem_idx, val);
        } else {
            budget.cells += self.elem_count;
            budget.dir_cols += 1;
            self.leaves
                .insert(leaf.to_string(), ColumnBuilder::new_from_json_value(elem_idx, val));
        }
    }

    fn pad_parent_to(&mut self, parent_count: usize) {
        let cur_end = self.elem_count as u32;
        while self.own_offsets.len() <= parent_count {
            self.own_offsets.push(cur_end);
        }
    }
}

/// What the arrays of one stripe have used so far.
///
/// Array columns are dense: every leaf has a cell for every element of its array, and every nested
/// array has an offset for every parent element. A few MiB of JSON whose elements all use
/// different keys would grow quadratically and give a footer too large to read (f065). Whatever
/// does not fit stays as JSON: a top-level array in `unmapped_tail`, like the columns past the
/// 512-column cap, a nested one in the `_json_meta` of its element.
struct ArrayBudget {
    nested_arrays: usize,
    dir_cols: usize,
    max_dir_cols: usize,
    cells: usize,
    /// Something was kept as JSON, see [`EncodedStripe::arrays_as_json`].
    refused: bool,
}

impl ArrayBudget {
    fn try_add_cells(&mut self, cells: usize) -> bool {
        match self.cells.checked_add(cells) {
            Some(total) if total <= MAX_ARRAY_CELLS => {
                self.cells = total;
                true
            }
            _ => false,
        }
    }

    fn try_add_leaf(&mut self, elem_count: usize) -> bool {
        if self.dir_cols >= self.max_dir_cols || !self.try_add_cells(elem_count) {
            self.refused = true;
            return false;
        }
        self.dir_cols += 1;
        true
    }
}

/// The nested arrays of one stripe while it is encoded.
struct ArrayEncoder {
    arrays: BTreeMap<String, ArrayBuilder>,
    budget: ArrayBudget,
}

/// `_json_meta` content of one array element.
enum ElementMeta<'a> {
    Null,
    Json(&'a Value),
    Fields(Map<String, Value>),
}

/// A nested array found in an element: path below the element, element index, items.
type NestedArray<'a> = (String, usize, &'a [Value]);

impl ArrayEncoder {
    fn new(max_dir_cols: usize) -> Self {
        Self {
            arrays: BTreeMap::new(),
            budget: ArrayBudget {
                nested_arrays: 0,
                dir_cols: 0,
                max_dir_cols,
                cells: 0,
                refused: false,
            },
        }
    }

    /// Reserve room for `n` more elements of `path`, creating its builder if needed.
    fn admit(&mut self, path: &str, parent: Option<&str>, parent_idx: usize, n: usize) -> bool {
        if let Some(b) = self.arrays.get(path) {
            return b.parent_array.as_deref() == parent
                && b.elem_count + n <= MAX_ARRAY_ELEMENTS
                && self
                    .budget
                    .try_add_cells(n.saturating_mul(1 + b.leaves.len() + b.dependents));
        }
        let mut ancestors: Vec<String> = Vec::new();
        let mut ancestor_elems = 0usize;
        let mut cur = parent;
        while let Some(b) = cur.and_then(|name| self.arrays.get(name)) {
            ancestors.push(cur.unwrap_or_default().to_string());
            ancestor_elems += b.elem_count;
            cur = b.parent_array.as_deref();
        }
        let depth = ancestors.len() + 1;
        // Readers find the levels by splitting at `[].`, so a key that contains `[]` itself must
        // not become part of an array path (f033).
        let unambiguous = path.matches("[]").count() == depth - 1
            && path.matches("[].").count() == depth - 1;
        if !unambiguous
            || depth > MAX_ENCODED_ARRAY_DEPTH
            || path.len() > MAX_COLUMN_PATH_BYTES
            || n > MAX_ARRAY_ELEMENTS
            || (depth > 1 && self.budget.nested_arrays >= MAX_NESTED_ARRAYS)
            || self.budget.dir_cols + depth > self.budget.max_dir_cols
            || !self.budget.try_add_cells(n + ancestor_elems)
        {
            return false;
        }
        self.budget.dir_cols += depth;
        self.budget.nested_arrays += usize::from(depth > 1);
        for name in &ancestors {
            if let Some(b) = self.arrays.get_mut(name) {
                b.dependents += 1;
            }
        }
        self.arrays.insert(
            path.to_string(),
            ArrayBuilder::new(parent.map(str::to_string), parent_idx, depth),
        );
        true
    }

    /// Encode `items` as elements of `array_path`. Returns `false`, with nothing written, if the
    /// array cannot have columns in this stripe; the caller then keeps it as JSON.
    #[must_use]
    fn encode_items(
        &mut self,
        array_path: &str,
        parent_array: Option<&str>,
        parent_idx: usize,
        items: &[Value],
    ) -> bool {
        if !self.admit(array_path, parent_array, parent_idx, items.len()) {
            self.budget.refused = true;
            return false;
        }
        let Some(builder) = self.arrays.get_mut(array_path) else {
            return false;
        };
        let budget = &mut self.budget;
        builder.pad_parent_to(parent_idx);
        let start_elem = builder.elem_count;
        builder.elem_count = start_elem + items.len();
        builder.pad_parent_to(parent_idx + 1);

        let mut nested: Vec<NestedArray<'_>> = Vec::new();
        let mut metas: BTreeMap<usize, ElementMeta<'_>> = BTreeMap::new();
        for (offset, item) in items.iter().enumerate() {
            let elem_idx = start_elem + offset;
            match item {
                Value::Null => {
                    metas.insert(elem_idx, ElementMeta::Null);
                }
                Value::Object(map) => {
                    let mut child_path = String::with_capacity(48);
                    let mut elem_meta = Map::new();
                    encode_array_element_object(
                        map,
                        elem_idx,
                        &mut child_path,
                        builder,
                        budget,
                        &mut nested,
                        &mut elem_meta,
                    );
                    if !elem_meta.is_empty() {
                        metas.insert(elem_idx, ElementMeta::Fields(elem_meta));
                    }
                }
                Value::Array(_) => {
                    metas.insert(elem_idx, ElementMeta::Json(item));
                }
                // Primitive array element (e.g., `resources[].labels[]` strings)
                _ => builder.set_own_leaf(budget, PRIMITIVE_ELEM_LEAF, elem_idx, item),
            }
        }

        // Nested arrays (e.g. `resources[].labels`, `attacks[].tactics`). One that does not fit
        // goes into the `_json_meta` of its element, so that leaf is written last.
        for (child_path, elem_idx, sub_items) in nested {
            let nested_path = format!("{array_path}[].{child_path}");
            if !self.encode_items(&nested_path, Some(array_path), elem_idx, sub_items) {
                let meta = metas
                    .entry(elem_idx)
                    .or_insert_with(|| ElementMeta::Fields(Map::new()));
                if let ElementMeta::Fields(fields) = meta {
                    insert_dotted(fields, &child_path, Value::Array(sub_items.to_vec()));
                }
            }
        }

        if let Some(builder) = self.arrays.get_mut(array_path) {
            for (elem_idx, meta) in metas {
                let cell = match meta {
                    ElementMeta::Null => "__null__".to_string(),
                    ElementMeta::Json(item) => format!(
                        "__json__{}",
                        serde_json::to_string(item).unwrap_or_else(|_| "[]".to_string())
                    ),
                    ElementMeta::Fields(fields) => {
                        serde_json::to_string(&Value::Object(fields)).unwrap_or_default()
                    }
                };
                builder.set_own_leaf(
                    &mut self.budget,
                    COL_JSON_META,
                    elem_idx,
                    &Value::String(cell),
                );
            }
        }
        true
    }
}

/// Encoded columnar representation of one stripe ready for independent per-column compression.
pub(crate) struct EncodedStripe {
    pub scalar_columns: BTreeMap<String, ColumnData>,
    pub arrays: BTreeMap<String, ArrayStructStripe>,
    /// An array, or a field of one, did not fit the [`ArrayBudget`] and was kept as JSON.
    pub arrays_as_json: bool,
    /// Top-level arrays that were kept as JSON for at least one row. The segment lists them with
    /// its array paths, so queries on them do not skip it.
    pub json_array_paths: BTreeSet<String>,
}

/// Encode a stripe of `OcsfRecord`s into Dremel-lite scalar columns, nested arrays-of-structs,
/// and thresholded `unmapped` columns + `unmapped_tail`.
///
/// Enforces a hard cap of `MAX_PROMOTED_NON_UNMAPPED_COLS` (`512`) promoted non-`unmapped`
/// scalar/array columns per stripe, spilling excess dynamic keys losslessly into `unmapped_tail`
/// under [`UNMAPPED_TAIL_SPILLED_ROOT_KEY`].
///
/// `max_array_dir_cols` bounds the array columns of this stripe (at most [`MAX_ARRAY_DIR_COLS`]);
/// the segment writer lowers it as the footer fills up.
pub(crate) fn encode_stripe(
    records: &[&OcsfRecord],
    shredded_unmapped: &HashSet<String>,
    promoted_non_unmapped: PromotedNonUnmapped<'_>,
    max_array_dir_cols: usize,
) -> EncodedStripe {
    let row_count = records.len();
    let local_promoted = match promoted_non_unmapped {
        PromotedNonUnmapped::Compute => compute_promoted_non_unmapped_paths(records),
        PromotedNonUnmapped::All | PromotedNonUnmapped::Subset(_) => None,
    };
    let eff_promoted = match promoted_non_unmapped {
        PromotedNonUnmapped::Compute => local_promoted.as_ref(),
        PromotedNonUnmapped::All => None,
        PromotedNonUnmapped::Subset(set) => Some(set),
    };
    let mut promoted_non_unmapped_seen: FastHashSet<String> =
        HashSet::with_capacity_and_hasher(64, Xxh3BuildHasher::new());

    let mut scalars: FastHashMap<String, ColumnBuilder> =
        HashMap::with_capacity_and_hasher(64, Xxh3BuildHasher::new());
    let mut arrays = ArrayEncoder::new(max_array_dir_cols);

    // Built-in system columns.
    let mut id_col = ColumnBuilder::new_fixed16(row_count);
    let mut event_time_col = ColumnBuilder::new_i64(row_count);
    let mut ingest_time_col = ColumnBuilder::new_i64(row_count);
    let mut class_uid_col = ColumnBuilder::new_u64(row_count);
    let mut source_type_id_col = ColumnBuilder::new_u64(row_count);
    let mut source_type_col = ColumnBuilder::new_strings(row_count);
    let mut ocsf_ver_col = ColumnBuilder::new_u64(row_count);
    let mut unmapped_tail_col = ColumnBuilder::new_strings(row_count);
    let mut json_meta_col = ColumnBuilder::new_strings(row_count);
    let mut has_any_json_meta = false;
    let mut json_array_paths: BTreeSet<String> = BTreeSet::new();

    let mut path_buf = String::with_capacity(96);

    for (row_idx, rec) in records.iter().enumerate() {
        // System columns
        id_col.presence.push(true);
        if let ColumnValues::Fixed16(v) = &mut id_col.values {
            v.push(rec.id);
        }
        event_time_col.presence.push(true);
        if let ColumnValues::Int64(v) = &mut event_time_col.values {
            v.push(rec.event_time_ms);
        }
        ingest_time_col.presence.push(true);
        if let ColumnValues::Int64(v) = &mut ingest_time_col.values {
            v.push(rec.ingest_time_ms);
        }
        class_uid_col.presence.push(true);
        if let ColumnValues::UInt64(v) = &mut class_uid_col.values {
            v.push(rec.class_uid as u64);
        }
        source_type_id_col.presence.push(true);
        if let ColumnValues::UInt64(v) = &mut source_type_id_col.values {
            v.push(rec.source_type_id as u64);
        }
        source_type_col.presence.push(!rec.source_type.is_empty());
        if let ColumnValues::String(v) = &mut source_type_col.values {
            v.push(rec.source_type.clone());
        }
        ocsf_ver_col.presence.push(true);
        if let ColumnValues::UInt64(v) = &mut ocsf_ver_col.values {
            v.push(rec.ocsf_version.to_u16() as u64);
        }

        // Payload flattening
        let mut tail_map = Map::new();
        let mut spilled_root = Map::new();
        let mut meta_map = Map::new();
        if let Value::Object(root) = &rec.payload {
            for (k, v) in root {
                if k == "unmapped" {
                    match v {
                        Value::Object(umap) => {
                            if umap.is_empty() {
                                meta_map.insert("unmapped".to_string(), Value::Object(Map::new()));
                            } else {
                                // f030: a payload `unmapped.__spilled_root__` would be read back
                                // as spilled ROOT fields (and clobbered by real spills). Carry it
                                // verbatim in `_json_meta` instead and encode the rest normally.
                                let filtered;
                                let umap = if umap.contains_key(UNMAPPED_TAIL_SPILLED_ROOT_KEY) {
                                    let mut rest = umap.clone();
                                    if let Some(reserved) = rest.remove(UNMAPPED_TAIL_SPILLED_ROOT_KEY) {
                                        insert_dotted_key(
                                            &mut meta_map,
                                            "unmapped",
                                            UNMAPPED_TAIL_SPILLED_ROOT_KEY,
                                            reserved,
                                        );
                                    }
                                    filtered = rest;
                                    &filtered
                                } else {
                                    umap
                                };
                                path_buf.clear();
                                path_buf.push_str("unmapped");
                                encode_unmapped_object(
                                    umap,
                                    &mut path_buf,
                                    row_idx,
                                    row_count,
                                    shredded_unmapped,
                                    &mut scalars,
                                    &mut arrays,
                                    &mut tail_map,
                                );
                            }
                        }
                        Value::Null => {
                            meta_map.insert("unmapped".to_string(), Value::Null);
                        }
                        _ => {
                            meta_map.insert("unmapped".to_string(), v.clone());
                        }
                    }
                    continue;
                }
                if k.contains('.') {
                    meta_map.insert(k.clone(), v.clone());
                    continue;
                }
                if is_reserved_stripe_column(k) {
                    // f030: never let a payload key overwrite (or alias) a system column for the
                    // whole stripe. Spill it losslessly; the reader restores it at the root.
                    spilled_root.insert(k.clone(), v.clone());
                    continue;
                }
                path_buf.clear();
                path_buf.push_str(k);
                encode_top_level_value(
                    v,
                    &mut path_buf,
                    row_idx,
                    row_count,
                    eff_promoted,
                    &mut promoted_non_unmapped_seen,
                    &mut scalars,
                    &mut arrays,
                    &mut spilled_root,
                    &mut meta_map,
                    &mut json_array_paths,
                );
            }
        }

        if !spilled_root.is_empty() {
            tail_map.insert(
                UNMAPPED_TAIL_SPILLED_ROOT_KEY.to_string(),
                Value::Object(spilled_root),
            );
        }

        if tail_map.is_empty() {
            unmapped_tail_col.presence.push(false);
            if let ColumnValues::String(v) = &mut unmapped_tail_col.values {
                v.push(String::new());
            }
        } else {
            unmapped_tail_col.presence.push(true);
            if let ColumnValues::String(v) = &mut unmapped_tail_col.values {
                v.push(serde_json::to_string(&Value::Object(tail_map)).unwrap_or_default());
            }
        }

        if meta_map.is_empty() {
            json_meta_col.presence.push(false);
            if let ColumnValues::String(v) = &mut json_meta_col.values {
                v.push(String::new());
            }
        } else {
            has_any_json_meta = true;
            json_meta_col.presence.push(true);
            if let ColumnValues::String(v) = &mut json_meta_col.values {
                v.push(serde_json::to_string(&Value::Object(meta_map)).unwrap_or_default());
            }
        }

        // Close top-level array offsets for this row.
        for arr in arrays.arrays.values_mut() {
            if arr.parent_array.is_none() {
                arr.pad_parent_to(row_idx + 1);
            }
        }
    }

    // Finalize all scalar columns to `row_count`.
    let mut scalar_columns = BTreeMap::new();
    scalar_columns.insert(COL_ID.to_string(), id_col.finish(row_count));
    scalar_columns.insert(COL_EVENT_TIME_MS.to_string(), event_time_col.finish(row_count));
    scalar_columns.insert(
        COL_INGEST_TIME_MS.to_string(),
        ingest_time_col.finish(row_count),
    );
    scalar_columns.insert(COL_CLASS_UID.to_string(), class_uid_col.finish(row_count));
    scalar_columns.insert(
        COL_SOURCE_TYPE_ID.to_string(),
        source_type_id_col.finish(row_count),
    );
    scalar_columns.insert(
        COL_SOURCE_TYPE.to_string(),
        source_type_col.finish(row_count),
    );
    scalar_columns.insert(
        COL_OCSF_VERSION.to_string(),
        ocsf_ver_col.finish(row_count),
    );
    scalar_columns.insert(
        UNMAPPED_TAIL_COLUMN.to_string(),
        unmapped_tail_col.finish(row_count),
    );
    if has_any_json_meta {
        scalar_columns.insert(COL_JSON_META.to_string(), json_meta_col.finish(row_count));
    }

    for (path, builder) in scalars {
        scalar_columns.insert(path, builder.finish(row_count));
    }

    // Pad nested arrays' `own_offsets` to their parent's final `elem_count`.
    // Process in topological order (by nesting depth).
    let arrays_as_json = arrays.budget.refused;
    let mut arrays = arrays.arrays;
    let mut array_keys: Vec<String> = arrays.keys().cloned().collect();
    array_keys.sort_by_key(|k| arrays[k].depth);

    let mut final_counts: HashMap<String, usize> = HashMap::new();
    for key in &array_keys {
        let parent_len = match arrays[key].parent_array.as_ref() {
            None => row_count,
            Some(parent) => final_counts.get(parent).copied().unwrap_or(0),
        };
        let arr = arrays.get_mut(key).unwrap();
        arr.pad_parent_to(parent_len);
        final_counts.insert(key.clone(), arr.elem_count);
    }

    // Assemble full `level_offsets` chain for every array (top -> leaf).
    let mut finished_arrays: BTreeMap<String, ArrayStructStripe> = BTreeMap::new();
    let own_offsets_snapshot: HashMap<String, Vec<u32>> = arrays
        .iter()
        .map(|(k, a)| (k.clone(), a.own_offsets.clone()))
        .collect();
    let parent_snapshot: HashMap<String, Option<String>> = arrays
        .iter()
        .map(|(k, a)| (k.clone(), a.parent_array.clone()))
        .collect();

    for (array_path, builder) in arrays {
        let mut chain = Vec::new();
        let mut cur = Some(array_path.clone());
        while let Some(name) = cur {
            chain.push(own_offsets_snapshot[&name].clone());
            cur = parent_snapshot.get(&name).and_then(|p| p.clone());
        }
        chain.reverse();

        let total_elems = builder.elem_count;
        let mut columns = BTreeMap::new();
        for (leaf_name, leaf_builder) in builder.leaves {
            columns.insert(leaf_name, leaf_builder.finish(total_elems));
        }
        finished_arrays.insert(
            array_path.clone(),
            ArrayStructStripe {
                array_path,
                row_count,
                level_offsets: chain,
                columns,
            },
        );
    }

    EncodedStripe {
        scalar_columns,
        arrays: finished_arrays,
        arrays_as_json,
        json_array_paths,
    }
}

fn set_scalar(
    scalars: &mut FastHashMap<String, ColumnBuilder>,
    path: &str,
    row_idx: usize,
    row_count: usize,
    val: &Value,
) {
    if let Some(builder) = scalars.get_mut(path) {
        builder.set_json_value(row_idx, val);
    } else {
        scalars.insert(
            path.to_string(),
            ColumnBuilder::new_from_json_value_with_cap(row_idx, val, row_count),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_unmapped_object(
    umap: &Map<String, Value>,
    path_buf: &mut String,
    row_idx: usize,
    row_count: usize,
    shredded_unmapped: &HashSet<String>,
    scalars: &mut FastHashMap<String, ColumnBuilder>,
    arrays: &mut ArrayEncoder,
    tail_out: &mut Map<String, Value>,
) {
    let orig_len = path_buf.len();
    for (k, v) in umap {
        if k.contains('.') {
            tail_out.insert(k.clone(), v.clone());
            continue;
        }
        path_buf.push('.');
        path_buf.push_str(k);
        match v {
            Value::Null => {
                tail_out.insert(k.clone(), Value::Null);
            }
            Value::Object(sub) => {
                if sub.is_empty() {
                    tail_out.insert(k.clone(), Value::Object(Map::new()));
                } else {
                    let mut sub_tail = Map::new();
                    encode_unmapped_object(
                        sub,
                        path_buf,
                        row_idx,
                        row_count,
                        shredded_unmapped,
                        scalars,
                        arrays,
                        &mut sub_tail,
                    );
                    if !sub_tail.is_empty() {
                        tail_out.insert(k.clone(), Value::Object(sub_tail));
                    }
                }
            }
            Value::Array(items) => {
                if shredded_unmapped.contains(path_buf.as_str()) && !items.is_empty() {
                    if !arrays.encode_items(path_buf, None, row_idx, items) {
                        tail_out.insert(k.clone(), v.clone());
                    }
                } else {
                    tail_out.insert(k.clone(), v.clone());
                }
            }
            _ => {
                if shredded_unmapped.contains(path_buf.as_str()) {
                    set_scalar(scalars, path_buf.as_str(), row_idx, row_count, v);
                } else {
                    tail_out.insert(k.clone(), v.clone());
                }
            }
        }
        path_buf.truncate(orig_len);
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_top_level_value(
    val: &Value,
    path_buf: &mut String,
    row_idx: usize,
    row_count: usize,
    promoted_non_unmapped: Option<&HashSet<String>>,
    promoted_non_unmapped_seen: &mut FastHashSet<String>,
    scalars: &mut FastHashMap<String, ColumnBuilder>,
    arrays: &mut ArrayEncoder,
    spilled_root: &mut Map<String, Value>,
    meta_map: &mut Map<String, Value>,
    json_array_paths: &mut BTreeSet<String>,
) {
    if path_buf.len() > MAX_COLUMN_PATH_BYTES {
        insert_dotted(meta_map, path_buf, val.clone());
        return;
    }
    match val {
        Value::Null => {
            insert_dotted(meta_map, path_buf, Value::Null);
        }
        Value::Object(map) => {
            if map.is_empty() {
                insert_dotted(meta_map, path_buf, Value::Object(Map::new()));
                return;
            }
            let orig_len = path_buf.len();
            for (k, v) in map {
                if k.contains('.') {
                    insert_dotted_key(meta_map, path_buf, k, v.clone());
                    continue;
                }
                path_buf.push('.');
                path_buf.push_str(k);
                encode_top_level_value(
                    v,
                    path_buf,
                    row_idx,
                    row_count,
                    promoted_non_unmapped,
                    promoted_non_unmapped_seen,
                    scalars,
                    arrays,
                    spilled_root,
                    meta_map,
                    json_array_paths,
                );
                path_buf.truncate(orig_len);
            }
        }
        Value::Array(items) => {
            let can_promote = if promoted_non_unmapped_seen.contains(path_buf.as_str()) {
                true
            } else if promoted_non_unmapped.is_none_or(|allowed| allowed.contains(path_buf.as_str()))
                && promoted_non_unmapped_seen.len() < MAX_PROMOTED_NON_UNMAPPED_COLS
            {
                promoted_non_unmapped_seen.insert(path_buf.clone());
                true
            } else {
                false
            };
            if !can_promote {
                insert_dotted(spilled_root, path_buf, Value::Array(items.clone()));
                return;
            }
            if items.is_empty() {
                insert_dotted(meta_map, path_buf, Value::Array(Vec::new()));
            }
            if !arrays.encode_items(path_buf, None, row_idx, items) && !items.is_empty() {
                insert_dotted(spilled_root, path_buf, val.clone());
                if !path_buf.contains("[]") {
                    json_array_paths.insert(path_buf.clone());
                }
            }
        }
        _ => {
            // Fast path: a path already in `scalars` was already admitted & promoted, so one
            // O(1) hash lookup handles 99.9%+ of fields without a second set lookup or B-tree walk.
            if let Some(builder) = scalars.get_mut(path_buf.as_str()) {
                builder.set_json_value(row_idx, val);
                return;
            }
            let can_promote = if promoted_non_unmapped_seen.contains(path_buf.as_str()) {
                true
            } else if promoted_non_unmapped.is_none_or(|allowed| allowed.contains(path_buf.as_str()))
                && promoted_non_unmapped_seen.len() < MAX_PROMOTED_NON_UNMAPPED_COLS
            {
                promoted_non_unmapped_seen.insert(path_buf.clone());
                true
            } else {
                false
            };
            if can_promote {
                scalars.insert(
                    path_buf.clone(),
                    ColumnBuilder::new_from_json_value_with_cap(row_idx, val, row_count),
                );
            } else {
                insert_dotted(spilled_root, path_buf, val.clone());
            }
        }
    }
}

fn encode_array_element_object<'a>(
    map: &'a Map<String, Value>,
    elem_idx: usize,
    child_path: &mut String,
    builder: &mut ArrayBuilder,
    budget: &mut ArrayBudget,
    nested: &mut Vec<NestedArray<'a>>,
    elem_meta: &mut Map<String, Value>,
) {
    let orig_len = child_path.len();
    for (k, v) in map {
        if k.contains('.') {
            insert_dotted_key(elem_meta, child_path, k, v.clone());
            continue;
        }
        if orig_len == 0 && is_reserved_array_leaf(k) {
            // f030: an element key named `_json_meta` / the primitive leaf would share the
            // encoder's marker leaf (e.g. `{"_json_meta":"__null__"}` read back as `null`).
            // Keep it verbatim in the element's own `_json_meta` object instead.
            elem_meta.insert(k.clone(), v.clone());
            continue;
        }
        if orig_len > 0 {
            child_path.push('.');
        }
        child_path.push_str(k);
        if child_path.len() > MAX_COLUMN_PATH_BYTES {
            insert_dotted(elem_meta, child_path, v.clone());
            child_path.truncate(orig_len);
            continue;
        }
        match v {
            Value::Null => {
                insert_dotted(elem_meta, child_path, Value::Null);
            }
            Value::Object(sub) => {
                if sub.is_empty() {
                    insert_dotted(elem_meta, child_path, Value::Object(Map::new()));
                } else {
                    encode_array_element_object(
                        sub,
                        elem_idx,
                        child_path,
                        builder,
                        budget,
                        nested,
                        elem_meta,
                    );
                }
            }
            Value::Array(sub_items) => {
                if sub_items.is_empty() {
                    insert_dotted(elem_meta, child_path, Value::Array(Vec::new()));
                }
                nested.push((child_path.clone(), elem_idx, sub_items.as_slice()));
            }
            _ => {
                if let Some(leaf) = builder.leaves.get_mut(child_path.as_str()) {
                    leaf.set_json_value(elem_idx, v);
                } else if builder.leaves.len() < MAX_PROMOTED_NON_UNMAPPED_COLS
                    && budget.try_add_leaf(builder.elem_count)
                {
                    builder.leaves.insert(
                        child_path.clone(),
                        ColumnBuilder::new_from_json_value(elem_idx, v),
                    );
                } else {
                    // Cap per-array dynamic leaf columns at MAX_PROMOTED_NON_UNMAPPED_COLS and
                    // spill excess keys losslessly into the element's `_json_meta` map.
                    insert_dotted(elem_meta, child_path, v.clone());
                }
            }
        }
        child_path.truncate(orig_len);
    }
}

#[cfg(test)]
mod v5_dict_concat_tests {
    use super::*;

    #[test]
    fn test_v5_column_data_concat_preserves_dict_strings_with_overlapping_and_absent_rows() {
        let mut p1 = PresenceBitmap::new_all_true(3);
        p1.set(1, false);
        let c1 = ColumnData {
            presence: p1,
            values: ColumnValues::DictStrings {
                dict: vec!["ws-01".into(), "ws-02".into()],
                codes: vec![0, 0, 1],
            },
            json_types: None,
        };
        let p2 = PresenceBitmap::new_all_true(3);
        let c2 = ColumnData {
            presence: p2,
            values: ColumnValues::DictStrings {
                dict: vec!["ws-02".into(), "ws-03".into(), "".into()],
                codes: vec![0, 1, 2],
            },
            json_types: None,
        };
        let merged = ColumnData::concat(vec![c1, c2], ColumnDtype::String);
        let (dict, codes) = merged
            .as_dict_strings()
            .expect("concat of DictStrings parts must preserve DictStrings");
        assert_eq!(dict, &["ws-01", "ws-02", "ws-03", ""]);
        assert_eq!(codes, &[0, 0, 1, 1, 2, 3]);
        assert_eq!(merged.len(), 6);
        assert!(merged.presence.get(0));
        assert!(!merged.presence.get(1));
        assert!(merged.presence.get(2));
        assert_eq!(merged.value_as_string(0), "ws-01");
        assert_eq!(merged.value_as_string(1), "");
        assert_eq!(merged.value_as_string(2), "ws-02");
        assert_eq!(merged.value_as_string(3), "ws-02");
        assert_eq!(merged.value_as_string(4), "ws-03");
        assert_eq!(merged.value_as_string(5), "");
    }

    #[test]
    fn wave2_cp4_ipv4_format_concat_and_segment_zero_alloc_decode() {
        let mut buf = [0u8; 15];
        assert_eq!(format_ipv4_buf(0x0000_0000, &mut buf), "0.0.0.0");
        assert_eq!(format_ipv4_buf(0x0A00_0001, &mut buf), "10.0.0.1");
        assert_eq!(format_ipv4_buf(0xC0A8_01FE, &mut buf), "192.168.1.254");
        assert_eq!(format_ipv4_buf(0xFFFF_FFFF, &mut buf), "255.255.255.255");

        // Concat of Ipv4 + empty_strings + Ipv4 MUST preserve native `ColumnValues::Ipv4(Vec<u32>)`!
        let mut p1 = PresenceBitmap::new_all_true(2);
        p1.set(1, false);
        let c1 = ColumnData {
            presence: p1,
            values: ColumnValues::Ipv4(vec![u32::from_be_bytes([10, 0, 0, 1]), 0]),
            json_types: None,
        };
        let c_empty = ColumnData::empty_strings(2);
        let c2 = ColumnData {
            presence: PresenceBitmap::new_all_true(2),
            values: ColumnValues::Ipv4(vec![
                u32::from_be_bytes([192, 168, 1, 10]),
                u32::from_be_bytes([203, 0, 113, 5]),
            ]),
            json_types: None,
        };
        let merged = ColumnData::concat(vec![c1, c_empty, c2], ColumnDtype::String);
        let ips = merged
            .as_ipv4()
            .expect("concat of Ipv4 + empty_strings + Ipv4 must preserve native Ipv4");
        assert_eq!(merged.len(), 6);
        assert!(merged.presence.get(0));
        assert!(!merged.presence.get(1));
        assert!(!merged.presence.get(2));
        assert!(!merged.presence.get(3));
        assert!(merged.presence.get(4));
        assert!(merged.presence.get(5));
        assert_eq!(ips[0], u32::from_be_bytes([10, 0, 0, 1]));
        assert_eq!(ips[4], u32::from_be_bytes([192, 168, 1, 10]));
        assert_eq!(ips[5], u32::from_be_bytes([203, 0, 113, 5]));
        assert_eq!(merged.value_as_string(0), "10.0.0.1");
        assert_eq!(merged.value_as_string(1), "");
        assert_eq!(merged.value_as_string(2), "");
        assert_eq!(merged.value_as_string(4), "192.168.1.10");
        assert_eq!(merged.value_as_string(5), "203.0.113.5");

        // Segment write + read decodes `Ipv4Zstd` directly into `ColumnValues::Ipv4(Vec<u32>)`!
        let base_ts = 1_788_000_000_000i64;
        let mut recs = Vec::new();
        for i in 0..80usize {
            let ts = base_ts + (i as i64) * 100;
            let payload = serde_json::json!({
                "class_uid": 4001,
                "time": ts,
                "src_endpoint": { "ip": format!("10.1.0.{}", (i % 40) + 1) },
                "dst_endpoint": { "ip": format!("203.0.113.{}", (i % 20) + 1) }
            });
            let wb = serde_json::to_vec(&payload).unwrap().len();
            recs.push(crate::types::OcsfRecord {
                id: crate::types::mint_uuidv8(ts, 4001, 1, (i + 1) as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 1,
                class_uid: 4001,
                ocsf_version: crate::types::OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "zeek_conn".into(),
                payload,
                wire_bytes: wb,
                matched_rule_ids: Vec::new(),
            });
        }
        let (bytes, _) = crate::storage::writer::SegmentWriter::write_to_vec(
            recs,
            crate::storage::writer::WriterConfig::default(),
        )
        .unwrap();
        let reader = crate::storage::reader::SegmentReader::open_header(std::sync::Arc::new(
            crate::storage::MemoryByteReader::new(bytes),
        ))
        .unwrap();
        let batch = reader
            .read_stripe_columns(0, &["src_endpoint.ip"])
            .unwrap();
        let col = batch
            .columns
            .get("src_endpoint.ip")
            .expect("src_endpoint.ip present");
        let decoded_ips = col
            .as_ipv4()
            .expect("Ipv4Zstd column must decode directly to ColumnValues::Ipv4(Vec<u32>)");
        assert_eq!(decoded_ips.len(), 80);
        assert_eq!(decoded_ips[0], u32::from_be_bytes([10, 1, 0, 1]));
        assert_eq!(decoded_ips[39], u32::from_be_bytes([10, 1, 0, 40]));
    }
}

#[cfg(test)]
mod mythos_f030_reserved_column_tests {
    use super::*;
    use crate::storage::{
        read_all_records_from_segment, MemoryByteReader, SegmentReader, SegmentWriter,
        WriterConfig,
    };
    use crate::types::{mint_uuidv8, OcsfVersion};
    use serde_json::json;

    fn rec(i: u64, payload: Value) -> OcsfRecord {
        let ts = 1_760_000_000_000i64 + i as i64;
        OcsfRecord {
            id: mint_uuidv8(ts, 3002, 1, i + 1),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 7,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    /// Hostile payload: every reserved stripe column as a ROOT key (exact and case variants),
    /// plus array-leaf collisions and a payload `unmapped.__spilled_root__`.
    fn hostile_payload(i: u64) -> Value {
        json!({
            "class_uid": 3002,
            "user": { "name": format!("user{i}") },
            "_id": "attacker-controlled-id",
            "_event_time_ms": "not-a-number",
            "_ingest_time_ms": -1,
            "_class_uid": "x",
            "_source_type_id": [1, 2, 3],
            "_source_type": { "nested": true },
            "_ocsf_version": 999,
            "_json_meta": "{\"user\":{\"name\":\"forged\"}}",
            "unmapped_tail": "{\"__spilled_root__\":{\"class_uid\":1}}",
            "_ID": "case-variant",
            "Unmapped_Tail": "case-variant",
            "observables": [
                { "_json_meta": "__null__", "name": "ip" },
                { "\u{0}$prim": "prim-collision", "name": "host" },
                { "name": "plain" }
            ],
            "unmapped": {
                "__spilled_root__": { "class_uid": 1, "user": { "name": "forged" } },
                "vendor": "keep"
            }
        })
    }

    #[test]
    fn mythos_f030_payload_keys_never_overwrite_system_columns() {
        let records: Vec<OcsfRecord> = (0..4).map(|i| rec(i, hostile_payload(i))).collect();
        let refs: Vec<&OcsfRecord> = records.iter().collect();
        let stripe = encode_stripe(&refs, &HashSet::new(), PromotedNonUnmapped::Compute, MAX_ARRAY_DIR_COLS);

        // System columns keep their encoder-owned types and values for EVERY row.
        let id_col = &stripe.scalar_columns[COL_ID];
        assert_eq!(id_col.dtype(), ColumnDtype::Fixed16);
        let ev_col = &stripe.scalar_columns[COL_EVENT_TIME_MS];
        assert_eq!(ev_col.dtype(), ColumnDtype::Int64);
        for (i, r) in records.iter().enumerate() {
            assert_eq!(id_col.to_json_value(i).is_some(), true);
            assert_eq!(ev_col.to_json_value(i), Some(json!(r.event_time_ms)));
            assert_eq!(
                stripe.scalar_columns[COL_CLASS_UID].to_json_value(i),
                Some(json!(3002u64))
            );
            assert_eq!(
                stripe.scalar_columns[COL_SOURCE_TYPE].to_json_value(i),
                Some(json!("okta"))
            );
        }
        // No payload-derived column aliases a system column, even case-insensitively.
        for name in stripe.scalar_columns.keys() {
            if is_reserved_stripe_column(name) {
                assert!(
                    RESERVED_STRIPE_COLUMNS.contains(&name.as_str()),
                    "payload key {name:?} aliased a system column"
                );
            }
        }
        assert!(stripe.arrays.keys().all(|k| !is_reserved_stripe_column(k)));
        // Array leaves: the element `_json_meta` / prim keys never reach the marker leaves as
        // user values (they ride inside the element's `_json_meta` object instead).
        let obs = &stripe.arrays["observables"];
        let meta_leaf = &obs.columns[COL_JSON_META];
        assert_ne!(meta_leaf.value_as_string(0), "__null__");
        assert!(!obs.columns.contains_key(PRIMITIVE_ELEM_LEAF));
    }

    #[test]
    fn mythos_f030_reserved_keys_round_trip_losslessly_through_segment() {
        let records: Vec<OcsfRecord> = (0..4).map(|i| rec(i, hostile_payload(i))).collect();
        let (bytes, meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "seg-mythos-f030".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.row_count, 4);
        let reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();

        for r in &records {
            let (_stripe, fetched) = reader.fetch_raw_event_by_id(&r.id).unwrap().unwrap();
            assert_eq!(fetched, r.payload, "point lookup must be lossless");
        }
        let all = read_all_records_from_segment(&reader).unwrap();
        assert_eq!(all.len(), records.len());
        for r in &records {
            let got = all.iter().find(|g| g.id == r.id).expect("record by real _id");
            assert_eq!(got.event_time_ms, r.event_time_ms);
            assert_eq!(got.class_uid, r.class_uid);
            assert_eq!(got.source_type, r.source_type);
            assert_eq!(got.payload, r.payload, "full scan must be lossless");
        }
    }

    #[test]
    fn mythos_f030_benign_payload_layout_unchanged() {
        let payload = json!({
            "class_uid": 3002,
            "user": { "name": "alice", "_uid": "u-1" },
            "_custom": "root underscore keys that are not reserved stay columns",
            "observables": [{ "name": "ip", "value": "10.0.0.1" }],
            "unmapped": { "vendor": "x" }
        });
        let r = rec(1, payload);
        let stripe = encode_stripe(&[&r], &HashSet::new(), PromotedNonUnmapped::Compute, MAX_ARRAY_DIR_COLS);
        assert!(stripe.scalar_columns.contains_key("user.name"));
        assert!(stripe.scalar_columns.contains_key("user._uid"));
        assert!(stripe.scalar_columns.contains_key("_custom"));
        assert!(stripe.arrays["observables"].columns.contains_key("name"));
        assert!(!is_reserved_stripe_column("_custom"));
        assert!(is_reserved_stripe_column("_Json_Meta"));
    }

    #[test]
    fn cf4_dremel_corrupt_offsets_and_depth_never_panic_or_oom() {
        let mut cols = BTreeMap::new();
        cols.insert(
            "value".to_string(),
            ColumnData {
                presence: PresenceBitmap::new_all_true(2),
                values: ColumnValues::String(vec!["a".to_string(), "b".to_string()]),
                json_types: None,
            },
        );

        // Case 1: truncated level_offsets `[0]` (missing row_idx + 1) must not panic.
        let short_arr = ArrayStructStripe {
            array_path: "observables".to_string(),
            row_count: 1,
            level_offsets: vec![vec![0]],
            columns: cols.clone(),
        };
        assert_eq!(short_arr.try_row_leaf_range(0), None);
        assert_eq!(short_arr.row_leaf_range(0), 0..0);
        assert_eq!(short_arr.reconstruct_row(0), json!([]));

        // Case 2: huge `[0, u32::MAX]` must NOT OOM-allocate 137 GiB and returns empty/None.
        let huge_arr = ArrayStructStripe {
            array_path: "observables".to_string(),
            row_count: 1,
            level_offsets: vec![vec![0, u32::MAX]],
            columns: cols.clone(),
        };
        assert_eq!(huge_arr.try_row_leaf_range(0), None);
        assert_eq!(huge_arr.try_reconstruct_row(0), None);
        assert_eq!(huge_arr.reconstruct_row(0), json!([]));

        // Case 3: reversed offsets `[2, 1]` must fail closed.
        let rev_arr = ArrayStructStripe {
            array_path: "observables".to_string(),
            row_count: 1,
            level_offsets: vec![vec![2, 1]],
            columns: cols.clone(),
        };
        assert_eq!(rev_arr.try_row_leaf_range(0), None);
        assert_eq!(rev_arr.reconstruct_row(0), json!([]));

        // Case 4: nesting depth > MAX_ARRAY_NESTING_DEPTH must fail closed.
        let deep_levels: Vec<Vec<u32>> = (0..=MAX_ARRAY_NESTING_DEPTH)
            .map(|_| vec![0, 1])
            .collect();
        let deep_arr = ArrayStructStripe {
            array_path: "a.b.c".to_string(),
            row_count: 1,
            level_offsets: deep_levels,
            columns: cols,
        };
        assert_eq!(deep_arr.try_row_leaf_range(0), None);
        assert_eq!(deep_arr.try_reconstruct_row(0), None);
    }

    #[test]
    fn nan6233_promoted_non_unmapped_all_matches_compute_and_subset_is_deterministic() {
        // Common fast path (<= 512 distinct paths): `All` skips re-scanning and produces identical
        // columns to `Compute`.
        let small_recs: Vec<OcsfRecord> = (0..16)
            .map(|i| {
                rec(
                    i,
                    json!({
                        "class_uid": 3002,
                        "user": { "name": format!("u{i}"), "domain": "CORP" },
                        "src_endpoint": { "ip": format!("10.0.0.{i}") },
                        "observables": [{ "name": "ip", "value": format!("10.0.0.{i}") }],
                        "unmapped": { "k1": i, "k2": { "nested": "v" }, "dot.key": "skip" }
                    }),
                )
            })
            .collect();
        let small_refs: Vec<&OcsfRecord> = small_recs.iter().collect();
        assert!(compute_promoted_non_unmapped_paths(&small_refs).is_none());
        let s_compute = encode_stripe(&small_refs, &HashSet::new(), PromotedNonUnmapped::Compute, MAX_ARRAY_DIR_COLS);
        let s_all = encode_stripe(&small_refs, &HashSet::new(), PromotedNonUnmapped::All, MAX_ARRAY_DIR_COLS);
        assert_eq!(
            s_compute.scalar_columns.keys().collect::<Vec<_>>(),
            s_all.scalar_columns.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            s_compute.arrays.keys().collect::<Vec<_>>(),
            s_all.arrays.keys().collect::<Vec<_>>()
        );

        // Overflow path (> 512 distinct non-unmapped paths): priority + frequency + lexicographic
        // tie-breaking must be 100% deterministic across repeated calls.
        let mut wide_recs = Vec::new();
        for i in 0..8u64 {
            let mut labels = Map::new();
            for k in 0..600usize {
                // Make `k000..k099` appear in all 8 rows, rest in 4 rows to exercise frequency +
                // lexicographic tie-breaking.
                if k < 100 || i < 4 {
                    labels.insert(format!("k{k:03}"), json!(k));
                }
            }
            wide_recs.push(rec(
                i,
                json!({
                    "class_uid": 3002,
                    "raw_data": "keep-priority",
                    "user": { "name": "alice" },
                    "metadata": { "labels": Value::Object(labels) },
                }),
            ));
        }
        let wide_refs: Vec<&OcsfRecord> = wide_recs.iter().collect();
        let subset_a = compute_promoted_non_unmapped_paths(&wide_refs)
            .expect("> 512 paths must return Subset");
        let subset_b = compute_promoted_non_unmapped_paths(&wide_refs)
            .expect("> 512 paths must return Subset");
        assert_eq!(subset_a.len(), MAX_PROMOTED_NON_UNMAPPED_COLS);
        assert_eq!(subset_a, subset_b, "subset selection must be 100% deterministic");
        assert!(subset_a.contains("raw_data"), "priority path must survive cap");
        assert!(subset_a.contains("user.name"), "priority path must survive cap");
        assert!(subset_a.contains("metadata.labels.k000"), "high-frequency path must survive cap");
        assert!(!subset_a.contains("metadata.labels.k599"), "lex-tail tie must be evicted");

        let s_sub = encode_stripe(
            &wide_refs,
            &HashSet::new(),
            PromotedNonUnmapped::Subset(&subset_a),
            MAX_ARRAY_DIR_COLS,
        );
        let s_comp_wide = encode_stripe(&wide_refs, &HashSet::new(), PromotedNonUnmapped::Compute, MAX_ARRAY_DIR_COLS);
        assert_eq!(
            s_sub.scalar_columns.keys().collect::<Vec<_>>(),
            s_comp_wide.scalar_columns.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn nan6233_union_promoted_counts_underscore_user_cols_and_detects_spill() {
        // Input segment has 1 `_`-prefixed user column (`_custom`) + 511 other promoted
        // non-`unmapped` columns (= 512 == MAX_PROMOTED_NON_UNMAPPED_COLS) plus `unmapped_tail`
        // (meaning root keys may have spilled) and reserved system columns (`_id`, `_event_time_ms`).
        let mut input_a: Vec<String> = vec![
            COL_ID.to_string(),
            COL_EVENT_TIME_MS.to_string(),
            UNMAPPED_TAIL_COLUMN.to_string(),
            "_custom".to_string(),
            "raw_data".to_string(),
            "user.name".to_string(),
            "src_endpoint.ip".to_string(),
        ];
        for i in 0..508usize {
            input_a.push(format!("metadata.labels.k{i:03}"));
        }
        // Input B adds extra keys so union > 512, AND even with input A alone, `_custom` + 511
        // others == 512 + `unmapped_tail` MUST trigger `may_have_spilled` and return `Some(...)`!
        let only_a = union_promoted_non_unmapped_paths([(input_a.as_slice(), &[][..])])
            .expect("_custom + 511 cols + unmapped_tail must detect potential spill and NOT return None");
        assert_eq!(only_a.len(), MAX_PROMOTED_NON_UNMAPPED_COLS);
        assert!(only_a.contains("_custom"), "user `_custom` column must be counted and preserved");
        assert!(only_a.contains("raw_data"), "priority path `raw_data` must be preserved");
        assert!(only_a.contains("user.name"), "priority path `user.name` must be preserved");
        assert!(
            only_a.contains("src_endpoint.ip"),
            "priority path `src_endpoint.ip` must be preserved"
        );
        assert!(!only_a.contains(COL_ID), "reserved system columns must remain excluded");
        assert!(
            !only_a.contains(UNMAPPED_TAIL_COLUMN),
            "unmapped_tail must remain excluded"
        );

        let input_b: Vec<String> = (0..16usize).map(|i| format!("extra.b{i:02}")).collect();
        let merged = union_promoted_non_unmapped_paths([
            (input_a.as_slice(), &[][..]),
            (input_b.as_slice(), &[][..]),
        ])
        .expect("merged > 512 paths must return ranked Subset");
        assert_eq!(merged.len(), MAX_PROMOTED_NON_UNMAPPED_COLS);
        assert!(merged.contains("raw_data"));
        assert!(merged.contains("user.name"));
        assert!(merged.contains("src_endpoint.ip"));
    }
}
