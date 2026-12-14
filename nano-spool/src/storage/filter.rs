// SPDX-License-Identifier: AGPL-3.0-or-later

//! Version-proof Dual `BinaryFuse8` filters per 8,192-row stripe:
//! 1. **Field-Agnostic Raw-Token `BinaryFuse8`**: extracts ALL `splitByNonAlpha` tokens across
//!    EVERY string field (including nested arrays AND `unmapped`) in ASCII lowercase, NEVER
//!    dropping `>40B` tokens (64B SHA-256s, UUIDs, ARNs hash directly to `u64`), PLUS exact-value
//!    hashes for whitespace-free scalar values (`<= 128B`, e.g., IPs, domains, UUIDs).
//! 2. **Targeted Trigram `BinaryFuse8`**: extracts 3-byte ASCII-lowercased trigrams strictly on
//!    hunt string paths (`process.cmd_line`, `process.command_line`, `file.path`, URLs, DNS).

use crate::storage::{Result, StorageError};
use crate::types::OcsfRecord;
use serde_json::Value;
use xorf::{
    BinaryFuse16, BinaryFuse16Ref, BinaryFuse8, BinaryFuse8Ref, DmaSerializable, Filter, FilterRef,
};
use xxhash_rust::xxh3::xxh3_64_with_seed;

const SEED_RAW_TOKEN: u64 = 0x544F_4B45_4E5F_3031; // "TOKEN_01"
const SEED_EXACT_VALUE: u64 = 0x5641_4C55_455F_3032; // "VALUE_02"
const SEED_TRIGRAM: u64 = 0x5452_4947_5241_4D33; // "TRIGRAM3"

/// Maximum length of a whitespace-free scalar value to also hash verbatim (for exact `Eq` pruning
/// on IPs, domains, UUIDs, ARNs without octet/segment collisions).
const MAX_EXACT_VALUE_LEN: usize = 128;

/// Threshold below which we store an exact sorted `Vec<u64>` instead of a `BinaryFuse8`
/// (guarantees 0% FP, 0% FN, and avoids tiny-set fuse overhead).
const SMALL_SET_THRESHOLD: usize = 16;

/// Current `SegmentFooter::trigram_index_version` written by this build:
/// - `0` (legacy pre-rc.17 segments): only the 13 `LEGACY_TRIGRAM_HUNT_PATHS` were indexed.
/// - `2`: ALL string leaf values (including extended `TRIGRAM_HUNT_PATHS`, `raw_data`, `message`,
///   `unmapped`, nested array strings, `source_type`, and bool literals) are trigram-indexed, with
///   a bounded per-stripe deduped cap (`MAX_STRIPE_TRIGRAM_KEYS`) that safely falls back to
///   `FuseFilter::MatchAll` on overflow (0% false negatives).
pub const TRIGRAM_INDEX_VERSION_V2: u8 = 2;

/// Maximum deduplicated 3-byte trigram hashes per stripe before falling back to
/// `FuseFilter::MatchAll` (caps filter memory/disk size on pathological high-entropy blobs while
/// guaranteeing 0% false negatives).
pub const MAX_STRIPE_TRIGRAM_KEYS: usize = 512_000;

/// Maximum deduplicated raw-token (+ exact scalar value) hashes per stripe before falling back to
/// `FuseFilter::MatchAll` (caps per-stripe filter RAM and deferred filter buffer size on
/// high-cardinality stripes while guaranteeing 0% false negatives).
pub const MAX_STRIPE_RAW_TOKEN_KEYS: usize = 262_144;

/// Original 13 hunt string paths indexed by legacy (`trigram_index_version == 0`) segments.
/// Readers MUST restrict trigram pruning to ONLY these paths on segments with
/// `trigram_index_version < 2` to guarantee 0% false negatives on rolling upgrades!
pub const LEGACY_TRIGRAM_HUNT_PATHS: &[&str] = &[
    "process.cmd_line",
    "process.command_line",
    "actor.process.cmd_line",
    "actor.process.command_line",
    "process.parent_process.cmd_line",
    "process.parent_process.command_line",
    "file.path",
    "process.file.path",
    "http_request.url.url_string",
    "http_request.url.full_url",
    "url.url_string",
    "url.full_url",
    "query.hostname",
];

/// Extended hunt string paths prioritized for trigram indexing and non-unmapped promotion.
pub const TRIGRAM_HUNT_PATHS: &[&str] = &[
    "process.cmd_line",
    "process.command_line",
    "actor.process.cmd_line",
    "actor.process.command_line",
    "process.parent_process.cmd_line",
    "process.parent_process.command_line",
    "file.path",
    "process.file.path",
    "http_request.url.url_string",
    "http_request.url.full_url",
    "http_request.url.path",
    "http_request.url.hostname",
    "http_request.user_agent",
    "url.url_string",
    "url.full_url",
    "query.hostname",
    "dns.query.hostname",
    "dst_endpoint.hostname",
    "src_endpoint.hostname",
    "__unmapped_json",
];

/// Returns `true` if `path` is in the original 13 legacy trigram hunt paths.
#[inline]
pub fn is_legacy_trigram_indexed_path(path: &str) -> bool {
    LEGACY_TRIGRAM_HUNT_PATHS.contains(&path)
}

/// Returns `true` if `path` is in the extended `TRIGRAM_HUNT_PATHS` list.
#[inline]
pub fn is_trigram_indexed_path(path: &str) -> bool {
    TRIGRAM_HUNT_PATHS.contains(&path)
}

/// Hash a single alphanumeric raw token (ASCII-lowercased, NO length cap — 64B SHA-256s/ARNs intact).
#[inline]
pub fn hash_token(token: &str) -> u64 {
    if token.bytes().all(|b| !b.is_ascii_uppercase()) {
        xxh3_64_with_seed(token.as_bytes(), SEED_RAW_TOKEN)
    } else {
        let lower = token.to_ascii_lowercase();
        xxh3_64_with_seed(lower.as_bytes(), SEED_RAW_TOKEN)
    }
}

/// Hash a whole whitespace-free scalar string value (ASCII-lowercased) for exact `Eq` pruning.
#[inline]
pub fn hash_value(val: &str) -> u64 {
    if val.bytes().all(|b| !b.is_ascii_uppercase()) {
        xxh3_64_with_seed(val.as_bytes(), SEED_EXACT_VALUE)
    } else {
        let lower = val.to_ascii_lowercase();
        xxh3_64_with_seed(lower.as_bytes(), SEED_EXACT_VALUE)
    }
}

/// Hash a single 3-byte ASCII-lowercased trigram.
#[inline]
pub fn hash_trigram(tri: [u8; 3]) -> u64 {
    let lower = [
        tri[0].to_ascii_lowercase(),
        tri[1].to_ascii_lowercase(),
        tri[2].to_ascii_lowercase(),
    ];
    xxh3_64_with_seed(&lower, SEED_TRIGRAM)
}

/// Extract all `splitByNonAlpha` ASCII-lowercased tokens from `s` without dropping `>40B` tokens.
pub fn extract_raw_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i > start {
            out.push(s[start..i].to_ascii_lowercase());
        }
    }
    out
}

/// Extract all 3-byte ASCII-lowercased trigrams from `s`.
pub fn extract_trigrams(s: &str) -> Vec<[u8; 3]> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(bytes.len() - 2);
    for w in bytes.windows(3) {
        out.push([
            w[0].to_ascii_lowercase(),
            w[1].to_ascii_lowercase(),
            w[2].to_ascii_lowercase(),
        ]);
    }
    out
}

/// Feed all raw-token & exact-value hashes from a string slice into `keys` (zero per-token alloc).
pub(crate) fn push_string_raw_keys(s: &str, keys: &mut Vec<u64>) {
    if s.is_empty() {
        return;
    }
    push_string_raw_keys_ascii(s, keys);
    // Unicode case-fold partners (`ſ` -> `s`, `K` -> `k`, `İ` -> `i` since `İ.to_lowercase()`
    // produces `"i\u{0307}"`) can match ASCII needles under case-insensitive `contains` / regex;
    // index the folded variant too so stripe pruning is 0% FN.
    if !s.is_ascii()
        && s.chars()
            .any(|c| c == '\u{017f}' || c == '\u{212a}' || c == '\u{0130}')
    {
        let folded: String = s
            .chars()
            .map(|c| match c {
                '\u{017f}' => 's',
                '\u{212a}' => 'k',
                '\u{0130}' => 'i',
                other => other,
            })
            .collect();
        push_string_raw_keys_ascii(&folded, keys);
    }
}

fn push_string_raw_keys_ascii(s: &str, keys: &mut Vec<u64>) {
    let bytes = s.as_bytes();

    // Only emit an extra `SEED_EXACT_VALUE` key when `s` contains at least one non-alphanumeric
    // delimiter (e.g. IP `"198.51.100.77"`, domain, UUID, ARN, path) AND has no whitespace AND
    // `len <= 128`. Pure-alphanumeric strings (e.g. SHA-256, `"p04d2"`, `"jdoe"`) are ALREADY
    // indexed verbatim as a single `SEED_RAW_TOKEN` below — avoiding 2x duplicate keys!
    let has_non_alnum = bytes.iter().any(|b| !b.is_ascii_alphanumeric());
    if has_non_alnum
        && bytes.len() <= MAX_EXACT_VALUE_LEN
        && !bytes.iter().any(|b| b.is_ascii_whitespace())
    {
        let mut stack_buf = [0u8; MAX_EXACT_VALUE_LEN];
        for (dst, &src) in stack_buf[..bytes.len()].iter_mut().zip(bytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        keys.push(xxh3_64_with_seed(&stack_buf[..bytes.len()], SEED_EXACT_VALUE));
    }

    // Split on non-alphanumeric chars (`splitByNonAlpha`), ASCII lowercase, NEVER dropping `>40B`!
    let mut i = 0;
    let mut tok_buf = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i > start {
            let slice = &bytes[start..i];
            if slice.iter().all(|b| !b.is_ascii_uppercase()) {
                keys.push(xxh3_64_with_seed(slice, SEED_RAW_TOKEN));
            } else if slice.len() <= 128 {
                let mut stack_buf = [0u8; 128];
                for (dst, &src) in stack_buf[..slice.len()].iter_mut().zip(slice.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                keys.push(xxh3_64_with_seed(&stack_buf[..slice.len()], SEED_RAW_TOKEN));
            } else {
                tok_buf.clear();
                tok_buf.extend(slice.iter().map(|b| b.to_ascii_lowercase()));
                keys.push(xxh3_64_with_seed(&tok_buf, SEED_RAW_TOKEN));
            }
        }
    }
}

/// Bounded per-stripe raw-token accumulator with amortized periodic compaction.
///
/// If deduplicated unique raw-token hashes exceed `max_keys`, `overflowed` flips to `true`, the
/// buffer is released immediately, and `into_filter_and_keys()` emits `FuseFilter::MatchAll`
/// (0% false negatives!).
struct RawKeyCollector {
    keys: Vec<u64>,
    max_keys: usize,
    next_compact_at: usize,
    overflowed: bool,
}

impl RawKeyCollector {
    fn new(initial_cap: usize, max_keys: usize) -> Self {
        let cap_floor = max_keys.saturating_mul(2).max(16);
        let min_compact = 65_536usize.min(cap_floor);
        Self {
            keys: Vec::with_capacity(initial_cap.min(min_compact)),
            max_keys,
            next_compact_at: min_compact.max(131_072usize.min(cap_floor)),
            overflowed: false,
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        if self.overflowed || s.is_empty() {
            return;
        }
        push_string_raw_keys(s, &mut self.keys);
        if self.keys.len() >= self.next_compact_at {
            self.compact();
        }
    }

    fn compact(&mut self) {
        self.keys.sort_unstable();
        self.keys.dedup();
        if self.keys.len() > self.max_keys {
            self.overflowed = true;
            self.keys.clear();
            self.keys.shrink_to_fit();
            return;
        }
        let max_buf = self.max_keys.saturating_mul(2).max(16);
        let floor = 131_072usize.min(max_buf);
        self.next_compact_at = self.keys.len().saturating_mul(2).max(floor).min(max_buf);
        if self.next_compact_at <= self.keys.len() {
            self.next_compact_at = self.keys.len().saturating_add(1);
        }
    }

    fn into_filter_and_keys(mut self, return_keys: bool) -> (FuseFilter, Vec<u64>) {
        if self.overflowed {
            return (FuseFilter::MatchAll, Vec::new());
        }
        self.keys.sort_unstable();
        self.keys.dedup();
        if self.keys.len() > self.max_keys {
            return (FuseFilter::MatchAll, Vec::new());
        }
        if return_keys {
            let filter = FuseFilter::build_from_sorted_deduped(&self.keys);
            (filter, self.keys)
        } else if self.keys.is_empty() {
            (FuseFilter::Empty, Vec::new())
        } else if self.keys.len() <= SMALL_SET_THRESHOLD {
            (FuseFilter::Small(self.keys), Vec::new())
        } else {
            let filter = FuseFilter::build_from_sorted_deduped(&self.keys);
            (filter, Vec::new())
        }
    }
}

/// Bounded per-stripe trigram accumulator with amortized periodic compaction.
///
/// If deduplicated unique trigrams exceed `max_keys`, `overflowed` flips to `true`, the buffer is
/// released immediately, and `into_filter()` emits `FuseFilter::MatchAll` (0% false negatives!).
struct TrigramCollector {
    keys: Vec<u64>,
    max_keys: usize,
    next_compact_at: usize,
    overflowed: bool,
}

impl TrigramCollector {
    fn new(initial_cap: usize, max_keys: usize) -> Self {
        let min_compact = 65_536usize.min(max_keys.saturating_mul(2).max(16));
        Self {
            keys: Vec::with_capacity(initial_cap.min(min_compact)),
            max_keys,
            next_compact_at: min_compact.max(262_144.min(max_keys.saturating_mul(2).max(16))),
            overflowed: false,
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        if self.overflowed || s.len() < 3 {
            return;
        }
        self.push_str_ascii(s);
        if !self.overflowed
            && !s.is_ascii()
            && s.chars()
                .any(|c| c == '\u{017f}' || c == '\u{212a}' || c == '\u{0130}')
        {
            let folded: String = s
                .chars()
                .map(|c| match c {
                    '\u{017f}' => 's',
                    '\u{212a}' => 'k',
                    '\u{0130}' => 'i',
                    other => other,
                })
                .collect();
            self.push_str_ascii(&folded);
        }
    }

    fn push_str_ascii(&mut self, s: &str) {
        let bytes = s.as_bytes();
        if bytes.len() < 3 || self.overflowed {
            return;
        }
        for w in bytes.windows(3) {
            let lower = [
                w[0].to_ascii_lowercase(),
                w[1].to_ascii_lowercase(),
                w[2].to_ascii_lowercase(),
            ];
            self.keys.push(xxh3_64_with_seed(&lower, SEED_TRIGRAM));
            if self.keys.len() >= self.next_compact_at {
                self.compact();
                if self.overflowed {
                    return;
                }
            }
        }
    }

    fn compact(&mut self) {
        self.keys.sort_unstable();
        self.keys.dedup();
        if self.keys.len() > self.max_keys {
            self.overflowed = true;
            self.keys.clear();
            self.keys.shrink_to_fit();
            return;
        }
        let max_buf = self.max_keys.saturating_mul(2).max(16);
        let floor = 262_144usize.min(max_buf);
        self.next_compact_at = self.keys.len().saturating_mul(2).max(floor).min(max_buf);
        if self.next_compact_at <= self.keys.len() {
            self.next_compact_at = self.keys.len().saturating_add(1);
        }
    }

    fn into_filter(mut self) -> FuseFilter {
        if self.overflowed {
            return FuseFilter::MatchAll;
        }
        self.keys.sort_unstable();
        self.keys.dedup();
        if self.keys.len() > self.max_keys {
            return FuseFilter::MatchAll;
        }
        FuseFilter::build(self.keys)
    }
}

/// Recursively walk an OCSF JSON value to populate raw-token keys (ALL strings, including arrays &
/// `unmapped`) and v2 trigram keys (ALL string leaf values, object keys, numeric leaf string
/// representations, plus JSON bool literals `"true"`/`"false"`, bounded by `TrigramCollector`).
fn index_json_value(
    val: &Value,
    raw_keys: &mut RawKeyCollector,
    trigrams: &mut TrigramCollector,
) {
    match val {
        Value::String(s) => {
            raw_keys.push_str(s);
            trigrams.push_str(s);
        }
        Value::Bool(b) => {
            // Index the 2–3 trigrams of `"true"`/`"false"` so bare `Keyword` & substring searches
            // over bool JSON leaves have 0% false negatives at virtually 0 bytes of overhead.
            trigrams.push_str(if *b { "true" } else { "false" });
        }
        Value::Number(n) => {
            // Fable P2: Index numeric leaf string representations into v2 trigrams so substring /
            // regex searches over numeric leaves retain 0% false negatives.
            let s = n.to_string();
            trigrams.push_str(&s);
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Fable P2: Index object keys into v2 trigrams so searches matching object keys
                // (e.g. `unmapped.*` sub-objects or bare keywords) retain 0% false negatives.
                trigrams.push_str(k);
                index_json_value(v, raw_keys, trigrams);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                index_json_value(item, raw_keys, trigrams);
            }
        }
        Value::Null => {}
    }
}

/// Recursively walk a JSON value extracting ONLY raw-token & exact-value hashes (used by
/// `PackfileBuilder` to synthesize segment-level `BinaryFuse16` summaries without storing
/// duplicate `BinaryFuse16` bytes inside `.ocsf` segment files!).
pub(crate) fn index_json_raw_keys_only(val: &Value, raw_keys: &mut Vec<u64>) {
    match val {
        Value::String(s) => push_string_raw_keys(s, raw_keys),
        Value::Object(map) => {
            for v in map.values() {
                index_json_raw_keys_only(v, raw_keys);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                index_json_raw_keys_only(item, raw_keys);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Compact immutable membership filter backed by `xorf::BinaryFuse8` with safe handling of empty,
/// tiny, or pathological keysets.
#[derive(Debug, Clone)]
pub enum FuseFilter {
    /// Empty filter (`contains` always returns `false`).
    Empty,
    /// Exact sorted set for small keysets (`<= 16` distinct keys — 0% FP, 0% FN).
    Small(Vec<u64>),
    /// Immutable `BinaryFuse8` stored in compact DMA layout (`20B descriptor + fingerprints`,
    /// ~9 bits/key, <0.4% FP, 0% FN).
    Fuse {
        descriptor: [u8; BinaryFuse8::DESCRIPTOR_LEN],
        fingerprints: Box<[u8]>,
    },
    /// Immutable `BinaryFuse16` stored in compact DMA layout (~18 bits/key, <0.002% FP, 0% FN)
    /// for multi-source per-stripe ID routing.
    Fuse16 {
        descriptor: [u8; BinaryFuse16::DESCRIPTOR_LEN],
        fingerprints: Box<[u16]>,
    },
    /// Fallback that conservatively matches everything (used only if `BinaryFuse8` fails all seeds).
    MatchAll,
}

const TAG_EMPTY: u8 = 0;
const TAG_SMALL: u8 = 1;
const TAG_FUSE: u8 = 2;
const TAG_MATCH_ALL: u8 = 3;
const TAG_FUSE16: u8 = 4;


/// Check a binary fuse filter descriptor (`seed u64, segment_length u32, segment_length_mask
/// u32, segment_count_length u32`) against its fingerprint count so a probe can never index
/// past the fingerprints (R2: one corrupt byte panicked inside the xorf probe). For a valid
/// filter every probe index is below `segment_count_length + 2 * segment_length`.
fn validate_bfuse_descriptor(desc: &[u8], fingerprint_count: usize, kind: &'static str) -> Result<()> {
    let bad = |detail: String| StorageError::Corrupt { kind, detail };
    if desc.len() < 20 {
        return Err(bad("short binary fuse descriptor".into()));
    }
    let seg_len = u32::from_le_bytes(desc[8..12].try_into().unwrap());
    let seg_mask = u32::from_le_bytes(desc[12..16].try_into().unwrap());
    let seg_count_len = u32::from_le_bytes(desc[16..20].try_into().unwrap());
    if seg_len == 0 || !seg_len.is_power_of_two() || seg_mask != seg_len - 1 {
        return Err(bad(format!(
            "invalid segment_length {seg_len} / mask {seg_mask}"
        )));
    }
    if seg_count_len == 0 || seg_count_len % seg_len != 0 {
        return Err(bad(format!(
            "invalid segment_count_length {seg_count_len} for segment_length {seg_len}"
        )));
    }
    let needed = seg_count_len as u64 + 2 * seg_len as u64;
    if needed > u32::MAX as u64 || (fingerprint_count as u64) < needed {
        return Err(bad(format!(
            "{fingerprint_count} fingerprints, descriptor needs {needed}"
        )));
    }
    Ok(())
}

impl FuseFilter {
    /// Build a `FuseFilter` from an ALREADY sorted & deduplicated `&Vec<u64>` without cloning
    /// large key slices (only clones `<= SMALL_SET_THRESHOLD` elements for `Small`).
    fn build_from_sorted_deduped(keys: &Vec<u64>) -> Self {
        if keys.is_empty() {
            return Self::Empty;
        }
        if keys.len() <= SMALL_SET_THRESHOLD {
            return Self::Small(keys.clone());
        }
        match BinaryFuse8::try_from(keys) {
            Ok(bf) => {
                let mut descriptor = [0u8; BinaryFuse8::DESCRIPTOR_LEN];
                bf.dma_copy_descriptor_to(&mut descriptor);
                Self::Fuse {
                    descriptor,
                    fingerprints: bf.fingerprints,
                }
            }
            Err(_) => Self::MatchAll,
        }
    }

    /// Build a `FuseFilter` from arbitrary `u64` keys (handles duplicates, empty, and tiny sets).
    pub fn build(mut keys: Vec<u64>) -> Self {
        if keys.is_empty() {
            return Self::Empty;
        }
        keys.sort_unstable();
        keys.dedup();
        if keys.len() <= SMALL_SET_THRESHOLD {
            return Self::Small(keys);
        }
        match BinaryFuse8::try_from(&keys) {
            Ok(bf) => {
                let mut descriptor = [0u8; BinaryFuse8::DESCRIPTOR_LEN];
                bf.dma_copy_descriptor_to(&mut descriptor);
                Self::Fuse {
                    descriptor,
                    fingerprints: bf.fingerprints,
                }
            }
            Err(_) => Self::MatchAll,
        }
    }

    /// Build a 16-bit `BinaryFuse16` filter (<0.002% FP, 0% FN) for per-stripe UUID routing.
    pub fn build_16(mut keys: Vec<u64>) -> Self {
        if keys.is_empty() {
            return Self::Empty;
        }
        keys.sort_unstable();
        keys.dedup();
        if keys.len() <= SMALL_SET_THRESHOLD {
            return Self::Small(keys);
        }
        match BinaryFuse16::try_from(&keys) {
            Ok(bf) => {
                let mut descriptor = [0u8; BinaryFuse16::DESCRIPTOR_LEN];
                bf.dma_copy_descriptor_to(&mut descriptor);
                let fingerprints: Box<[u16]> = bf
                    .dma_fingerprints()
                    .chunks_exact(2)
                    .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                    .collect::<Vec<u16>>()
                    .into_boxed_slice();
                Self::Fuse16 {
                    descriptor,
                    fingerprints,
                }
            }
            Err(_) => Self::build(keys),
        }
    }

    /// Returns `true` if `key` may be in the set (guaranteed 0% false negatives).
    #[inline]
    pub fn contains_hash(&self, key: u64) -> bool {
        match self {
            Self::Empty => false,
            Self::Small(v) => v.binary_search(&key).is_ok(),
            Self::Fuse {
                descriptor,
                fingerprints,
            } => BinaryFuse8Ref::from_dma(descriptor, fingerprints).contains(&key),
            Self::Fuse16 {
                descriptor,
                fingerprints,
            } => {
                let fp_bytes = unsafe {
                    std::slice::from_raw_parts(
                        fingerprints.as_ptr() as *const u8,
                        fingerprints.len() * std::mem::size_of::<u16>(),
                    )
                };
                BinaryFuse16Ref::from_dma(descriptor, fp_bytes).contains(&key)
            }
            Self::MatchAll => true,
        }
    }

    /// Serialize into compact DMA-friendly bytes (zero serde overhead).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Empty => vec![TAG_EMPTY],
            Self::MatchAll => vec![TAG_MATCH_ALL],
            Self::Small(v) => {
                let mut out = Vec::with_capacity(1 + 4 + v.len() * 8);
                out.push(TAG_SMALL);
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                for &k in v {
                    out.extend_from_slice(&k.to_le_bytes());
                }
                out
            }
            Self::Fuse {
                descriptor,
                fingerprints,
            } => {
                let mut out =
                    Vec::with_capacity(1 + BinaryFuse8::DESCRIPTOR_LEN + 4 + fingerprints.len());
                out.push(TAG_FUSE);
                out.extend_from_slice(descriptor);
                out.extend_from_slice(&(fingerprints.len() as u32).to_le_bytes());
                out.extend_from_slice(fingerprints);
                out
            }
            Self::Fuse16 {
                descriptor,
                fingerprints,
            } => {
                let mut out = Vec::with_capacity(
                    1 + BinaryFuse16::DESCRIPTOR_LEN + 4 + fingerprints.len() * 2,
                );
                out.push(TAG_FUSE16);
                out.extend_from_slice(descriptor);
                out.extend_from_slice(&(fingerprints.len() as u32).to_le_bytes());
                for &fp in fingerprints.iter() {
                    out.extend_from_slice(&fp.to_le_bytes());
                }
                out
            }
        }
    }

    /// Exact heap bytes owned by this filter (`Small` keys or `BinaryFuse8`/`BinaryFuse16`
    /// fingerprint buffers).
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Empty | Self::MatchAll => 0,
            Self::Small(keys) => keys.capacity().saturating_mul(std::mem::size_of::<u64>()),
            Self::Fuse { fingerprints, .. } => fingerprints.len(),
            Self::Fuse16 { fingerprints, .. } => {
                fingerprints.len().saturating_mul(std::mem::size_of::<u16>())
            }
        }
    }

    /// Deserialize from compact DMA bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(StorageError::Corrupt {
                kind: "FuseFilter",
                detail: "empty buffer".into(),
            });
        }
        match bytes[0] {
            TAG_EMPTY => Ok(Self::Empty),
            TAG_MATCH_ALL => Ok(Self::MatchAll),
            TAG_SMALL => {
                if bytes.len() < 5 {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated Small header".into(),
                    });
                }
                let n = u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as usize;
                let expected = 5 + n * 8;
                if bytes.len() < expected {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated Small keys".into(),
                    });
                }
                let mut v = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 5 + i * 8;
                    v.push(u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()));
                }
                Ok(Self::Small(v))
            }
            TAG_FUSE => {
                let header_len = 1 + BinaryFuse8::DESCRIPTOR_LEN + 4;
                if bytes.len() < header_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated BinaryFuse8 descriptor".into(),
                    });
                }
                let descriptor: [u8; BinaryFuse8::DESCRIPTOR_LEN] = bytes
                    [1..1 + BinaryFuse8::DESCRIPTOR_LEN]
                    .try_into()
                    .unwrap();
                let fp_len = u32::from_le_bytes(
                    bytes[1 + BinaryFuse8::DESCRIPTOR_LEN..header_len]
                        .try_into()
                        .unwrap(),
                ) as usize;
                if bytes.len() < header_len + fp_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated BinaryFuse8 fingerprints".into(),
                    });
                }
                validate_bfuse_descriptor(&descriptor, fp_len, "FuseFilter")?;
                let fingerprints = bytes[header_len..header_len + fp_len]
                    .to_vec()
                    .into_boxed_slice();
                Ok(Self::Fuse {
                    descriptor,
                    fingerprints,
                })
            }
            TAG_FUSE16 => {
                let header_len = 1 + BinaryFuse16::DESCRIPTOR_LEN + 4;
                if bytes.len() < header_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated BinaryFuse16 descriptor".into(),
                    });
                }
                let descriptor: [u8; BinaryFuse16::DESCRIPTOR_LEN] = bytes
                    [1..1 + BinaryFuse16::DESCRIPTOR_LEN]
                    .try_into()
                    .unwrap();
                let fp_count = u32::from_le_bytes(
                    bytes[1 + BinaryFuse16::DESCRIPTOR_LEN..header_len]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let fp_byte_len = fp_count.saturating_mul(2);
                if bytes.len() < header_len + fp_byte_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilter",
                        detail: "truncated BinaryFuse16 fingerprints".into(),
                    });
                }
                validate_bfuse_descriptor(&descriptor, fp_count, "FuseFilter")?;
                let fingerprints: Box<[u16]> = bytes[header_len..header_len + fp_byte_len]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<u16>>()
                    .into_boxed_slice();
                Ok(Self::Fuse16 {
                    descriptor,
                    fingerprints,
                })
            }
            other => Err(StorageError::Corrupt {
                kind: "FuseFilter",
                detail: format!("unknown tag {other}"),
            }),
        }
    }

    /// Check if raw-token filter may contain a single `splitByNonAlpha` token (0% FN).
    #[inline]
    pub fn may_contain_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return true;
        }
        self.contains_hash(hash_token(token))
    }

    /// Check if raw-token filter may contain an exact scalar string value (0% FN).
    #[inline]
    pub fn may_contain_value(&self, val: &str) -> bool {
        if val.is_empty() {
            return true;
        }
        let bytes = val.as_bytes();
        if bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
            return self.contains_hash(hash_token(val));
        }
        if bytes.len() <= MAX_EXACT_VALUE_LEN && !bytes.iter().any(|b| b.is_ascii_whitespace()) {
            return self.contains_hash(hash_value(val));
        }
        for tok in extract_raw_tokens(val) {
            if !self.contains_hash(hash_token(&tok)) {
                return false;
            }
        }
        true
    }

    /// Serialized byte length.
    pub fn serialized_len(&self) -> usize {
        match self {
            Self::Empty | Self::MatchAll => 1,
            Self::Small(v) => 1 + 4 + v.len() * 8,
            Self::Fuse { fingerprints, .. } => {
                1 + BinaryFuse8::DESCRIPTOR_LEN + 4 + fingerprints.len()
            }
            Self::Fuse16 { fingerprints, .. } => {
                1 + BinaryFuse16::DESCRIPTOR_LEN + 4 + fingerprints.len() * 2
            }
        }
    }
}

/// Zero-copy borrowed view over a serialized `FuseFilter` (used by `PackfileReader` to scan
/// 365 days of stripes at memory bandwidth with 0 allocations).
#[derive(Debug, Clone)]
pub enum FuseFilterRef<'a> {
    Empty,
    Small(&'a [u8]),
    Fuse(BinaryFuse8Ref<'a>),
    MatchAll,
}

impl<'a> FuseFilterRef<'a> {
    /// Parse a zero-copy `FuseFilterRef` directly from serialized DMA bytes.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(StorageError::Corrupt {
                kind: "FuseFilterRef",
                detail: "empty buffer".into(),
            });
        }
        match bytes[0] {
            TAG_EMPTY => Ok(Self::Empty),
            TAG_MATCH_ALL => Ok(Self::MatchAll),
            TAG_SMALL => {
                if bytes.len() < 5 {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilterRef",
                        detail: "truncated Small header".into(),
                    });
                }
                let n = u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as usize;
                let expected = 5 + n * 8;
                if bytes.len() < expected {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilterRef",
                        detail: "truncated Small keys".into(),
                    });
                }
                Ok(Self::Small(&bytes[5..expected]))
            }
            TAG_FUSE => {
                let header_len = 1 + BinaryFuse8::DESCRIPTOR_LEN + 4;
                if bytes.len() < header_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilterRef",
                        detail: "truncated BinaryFuse8 descriptor".into(),
                    });
                }
                let desc_bytes = &bytes[1..1 + BinaryFuse8::DESCRIPTOR_LEN];
                let fp_len = u32::from_le_bytes(
                    bytes[1 + BinaryFuse8::DESCRIPTOR_LEN..header_len]
                        .try_into()
                        .unwrap(),
                ) as usize;
                if bytes.len() < header_len + fp_len {
                    return Err(StorageError::Corrupt {
                        kind: "FuseFilterRef",
                        detail: "truncated BinaryFuse8 fingerprints".into(),
                    });
                }
                validate_bfuse_descriptor(desc_bytes, fp_len, "FuseFilterRef")?;
                let bf_ref = BinaryFuse8Ref::from_dma(
                    desc_bytes,
                    &bytes[header_len..header_len + fp_len],
                );
                Ok(Self::Fuse(bf_ref))
            }
            other => Err(StorageError::Corrupt {
                kind: "FuseFilterRef",
                detail: format!("unknown tag {other}"),
            }),
        }
    }

    #[inline]
    pub fn contains_hash(&self, key: u64) -> bool {
        match self {
            Self::Empty => false,
            Self::MatchAll => true,
            Self::Fuse(bf) => bf.contains(&key),
            Self::Small(buf) => {
                let n = buf.len() / 8;
                let mut lo = 0usize;
                let mut hi = n;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let off = mid * 8;
                    let val = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                    match val.cmp(&key) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => return true,
                    }
                }
                false
            }
        }
    }

    /// Check if raw-token filter may contain a single `splitByNonAlpha` token (0% FN).
    #[inline]
    pub fn may_contain_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return true;
        }
        self.contains_hash(hash_token(token))
    }

    /// Check if raw-token filter may contain an exact scalar string value (0% FN).
    #[inline]
    pub fn may_contain_value(&self, val: &str) -> bool {
        if val.is_empty() {
            return true;
        }
        let bytes = val.as_bytes();
        if bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
            return self.contains_hash(hash_token(val));
        }
        if bytes.len() <= MAX_EXACT_VALUE_LEN && !bytes.iter().any(|b| b.is_ascii_whitespace()) {
            return self.contains_hash(hash_value(val));
        }
        for tok in extract_raw_tokens(val) {
            if !self.contains_hash(hash_token(&tok)) {
                return false;
            }
        }
        true
    }

    /// Check if trigram filter may contain every 3-byte trigram of `literal` (0% FN on hunt paths).
    #[inline]
    pub fn may_contain_trigrams(&self, literal: &str) -> bool {
        let bytes = literal.as_bytes();
        if bytes.len() < 3 {
            return true;
        }
        for w in bytes.windows(3) {
            let h = hash_trigram([w[0], w[1], w[2]]);
            if !self.contains_hash(h) {
                return false;
            }
        }
        true
    }
}

/// Dual per-stripe `BinaryFuse8` filters stored in `OCSF-Seg v1` and Monthly Packfiles.
#[derive(Debug, Clone)]
pub struct StripeFilters {
    /// Field-agnostic raw-token (+ exact short scalar value) filter across ALL string fields
    /// (including nested arrays and `unmapped`), with 0% drop on `>40B` tokens.
    pub raw_token_filter: FuseFilter,
    /// Targeted 3-byte ASCII-lowercased trigram filter strictly on `TRIGRAM_HUNT_PATHS`.
    pub trigram_filter: FuseFilter,
}

impl StripeFilters {
    /// Build dual filters for a stripe of `OcsfRecord`s.
    pub fn build_from_records(records: &[&OcsfRecord]) -> Self {
        Self::build_from_records_with_caps(
            records,
            MAX_STRIPE_RAW_TOKEN_KEYS,
            MAX_STRIPE_TRIGRAM_KEYS,
            false,
        )
        .0
    }

    /// Build dual filters for a stripe AND return the deduplicated raw-token `u64` keys
    /// (used by `SegmentWriter` to build the segment-level `BinaryFuse16` summary without double-scanning!).
    pub fn build_from_records_with_raw_keys(records: &[&OcsfRecord]) -> (Self, Vec<u64>) {
        Self::build_from_records_with_caps(
            records,
            MAX_STRIPE_RAW_TOKEN_KEYS,
            MAX_STRIPE_TRIGRAM_KEYS,
            true,
        )
    }

    /// Build dual filters for a stripe with an explicit per-stripe deduplicated trigram cap.
    /// If unique trigrams exceed `max_trigram_keys`, `trigram_filter` degrades safely to
    /// `FuseFilter::MatchAll` (0% false negatives).
    pub fn build_from_records_with_raw_keys_and_trigram_cap(
        records: &[&OcsfRecord],
        max_trigram_keys: usize,
    ) -> (Self, Vec<u64>) {
        Self::build_from_records_with_caps(
            records,
            MAX_STRIPE_RAW_TOKEN_KEYS,
            max_trigram_keys,
            true,
        )
    }

    /// Build dual filters for a stripe with explicit per-stripe deduplicated caps on BOTH
    /// raw-token keys and trigram keys. If either cap is exceeded, its corresponding filter
    /// degrades safely to `FuseFilter::MatchAll` (0% false negatives). When `return_raw_keys` is
    /// `false` (or when `raw_token_filter` overflows), the returned `Vec<u64>` is empty and raw
    /// key memory is released immediately.
    pub fn build_from_records_with_caps(
        records: &[&OcsfRecord],
        max_raw_token_keys: usize,
        max_trigram_keys: usize,
        return_raw_keys: bool,
    ) -> (Self, Vec<u64>) {
        let mut raw_keys =
            RawKeyCollector::new(records.len().saturating_mul(16), max_raw_token_keys);
        let mut trigrams =
            TrigramCollector::new(records.len().saturating_mul(32), max_trigram_keys);

        for rec in records {
            if !rec.source_type.is_empty() {
                raw_keys.push_str(&rec.source_type);
                trigrams.push_str(&rec.source_type);
            }
            trigrams.push_str(rec.ocsf_version.as_str());
            index_json_value(&rec.payload, &mut raw_keys, &mut trigrams);
        }

        let (raw_token_filter, returned_raw_keys) = raw_keys.into_filter_and_keys(return_raw_keys);
        let trigram_filter = trigrams.into_filter();

        (
            Self {
                raw_token_filter,
                trigram_filter,
            },
            returned_raw_keys,
        )
    }

    /// Returns `true` if the stripe may contain `token` (a `splitByNonAlpha` token, any length).
    #[inline]
    pub fn may_contain_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return true;
        }
        self.raw_token_filter.contains_hash(hash_token(token))
    }

    /// Returns `true` if the stripe may contain every `splitByNonAlpha` token in `text`.
    /// Safe for whole-token keyword queries and multi-token exact phrases.
    #[inline]
    pub fn may_contain_all_tokens(&self, text: &str) -> bool {
        if text.is_empty() {
            return true;
        }
        let bytes = text.as_bytes();
        // If text itself is a whitespace-free token-with-delimiters (e.g. an IP or UUID) and
        // we only know it appears as a scalar value, caller should call `may_contain_value`.
        // Here we check every maximal alphanumeric run so it has 0% FN even inside sentences.
        let mut i = 0;
        while i < bytes.len() {
            while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            if i > start && !self.raw_token_filter.contains_hash(hash_token(&text[start..i])) {
                return false;
            }
        }
        true
    }

    /// Returns `true` if the stripe may contain exact scalar value `val` (0% FN across all fields,
    /// <0.4% FP for whitespace-free values <= 128B such as IPs, domains, SHA-256s, UUIDs, ARNs).
    #[inline]
    pub fn may_contain_value(&self, val: &str) -> bool {
        if val.is_empty() {
            return true;
        }
        let bytes = val.as_bytes();
        if bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
            return self.raw_token_filter.contains_hash(hash_token(val));
        }
        if bytes.len() <= MAX_EXACT_VALUE_LEN && !bytes.iter().any(|b| b.is_ascii_whitespace()) {
            return self.raw_token_filter.contains_hash(hash_value(val));
        }
        self.may_contain_all_tokens(val)
    }

    /// Returns `true` if the stripe's targeted hunt paths may contain substring `literal`
    /// (checks all 3-byte ASCII-lowercased trigrams; returns `true` for `<3` byte literals).
    #[inline]
    pub fn may_contain_trigrams(&self, literal: &str) -> bool {
        let bytes = literal.as_bytes();
        if bytes.len() < 3 {
            return true;
        }
        for w in bytes.windows(3) {
            let h = hash_trigram([w[0], w[1], w[2]]);
            if !self.trigram_filter.contains_hash(h) {
                return false;
            }
        }
        true
    }

    /// Exact heap bytes owned by both `BinaryFuse8` filters plus the `StripeFilters` struct itself.
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.raw_token_filter.estimated_heap_bytes())
            .saturating_add(self.trigram_filter.estimated_heap_bytes())
    }

    /// Serialize both filters into `[u32 raw_len][raw_bytes][u32 tri_len][tri_bytes]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let raw = self.raw_token_filter.to_bytes();
        let tri = self.trigram_filter.to_bytes();
        let mut out = Vec::with_capacity(8 + raw.len() + tri.len());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&raw);
        out.extend_from_slice(&(tri.len() as u32).to_le_bytes());
        out.extend_from_slice(&tri);
        out
    }

    /// Deserialize from bytes written by `to_bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(StorageError::Corrupt {
                kind: "StripeFilters",
                detail: "truncated filter block".into(),
            });
        }
        let raw_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        if bytes.len() < 4 + raw_len + 4 {
            return Err(StorageError::Corrupt {
                kind: "StripeFilters",
                detail: "truncated raw_token_filter".into(),
            });
        }
        let raw_token_filter = FuseFilter::from_bytes(&bytes[4..4 + raw_len])?;
        let tri_off = 4 + raw_len;
        let tri_len = u32::from_le_bytes(bytes[tri_off..tri_off + 4].try_into().unwrap()) as usize;
        if bytes.len() < tri_off + 4 + tri_len {
            return Err(StorageError::Corrupt {
                kind: "StripeFilters",
                detail: "truncated trigram_filter".into(),
            });
        }
        let trigram_filter = FuseFilter::from_bytes(&bytes[tri_off + 4..tri_off + 4 + tri_len])?;
        Ok(Self {
            raw_token_filter,
            trigram_filter,
        })
    }
}

#[cfg(test)]
mod determinism_tests {
    use super::*;

    /// The same keys must always build the same filter bytes. With xorf's default
    /// `uniform-random` feature the unused fingerprint slots were filled from `thread_rng()`, so
    /// which absent keys slipped through a stripe filter changed per build and the cold-S3
    /// needle-hunt pruning test flaked when a random false positive forced an extra stripe scan.
    #[test]
    fn fuse_filters_build_byte_identical_from_the_same_keys() {
        for n in [17usize, 40, 300, 10_000] {
            let keys: Vec<u64> = (0..n as u64)
                .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A)
                .collect();
            let a = FuseFilter::build(keys.clone());
            let b = FuseFilter::build(keys.clone());
            assert!(matches!(a, FuseFilter::Fuse { .. }), "n={n} must build a BinaryFuse8");
            assert_eq!(a.to_bytes(), b.to_bytes(), "BinaryFuse8 bytes differ between builds (n={n})");

            let a16 = FuseFilter::build_16(keys.clone());
            let b16 = FuseFilter::build_16(keys);
            assert!(matches!(a16, FuseFilter::Fuse16 { .. }), "n={n} must build a BinaryFuse16");
            assert_eq!(a16.to_bytes(), b16.to_bytes(), "BinaryFuse16 bytes differ between builds (n={n})");
        }
    }

    #[test]
    fn rc17_t1_4_v2_trigrams_cover_all_string_leaves_bools_and_cap_overflow_fail_open() {
        let rec = OcsfRecord {
            id: [1u8; 16],
            event_time_ms: 1_700_000_000_000,
            ingest_time_ms: 1_700_000_000_000,
            class_uid: 4002,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "apache_access".to_string(),
            wire_bytes: 256,
            payload: serde_json::json!({
                "http_request": {
                    "url": { "path": "/admin/settings", "hostname": "portal.corp.internal" },
                    "user_agent": "CustomScanner/2.1"
                },
                "dst_endpoint": { "hostname": "edge-gw-01.corp" },
                "src_endpoint": { "hostname": "workstation-42.corp" },
                "dns": { "query": { "hostname": "c2-beacon.example.net" } },
                "raw_data": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "message": "suspicious registry persistence",
                "unmapped": { "vendor_tag": "CobaltStrikeProfile", "is_blocked": false },
                "observables": [{ "value": "RareArrayNeedleXYZ" }]
            }),
            matched_rule_ids: Vec::new(),
        };

        let (filters, raw_keys) = StripeFilters::build_from_records_with_raw_keys(&[&rec]);
        assert!(!raw_keys.is_empty());
        // Extended hunt paths, raw_data, message, unmapped, arrays, source_type, and bools are all trigram-indexed.
        for needle in [
            "/admin",
            "portal.corp",
            "customscanner",
            "edge-gw",
            "workstation",
            "c2-beacon",
            "CurrentVersion",
            "persistence",
            "CobaltStrike",
            "RareArrayNeedle",
            "apache_access",
            "fals",
        ] {
            assert!(
                filters.may_contain_trigrams(needle),
                "v2 trigram_filter must contain trigrams for `{needle}`"
            );
        }
        // Unrelated long needle should be rejected by the trigram filter.
        assert!(!filters.may_contain_trigrams("ZzzCompletelyAbsentTrigramNeedle999"));

        // Trigram cap overflow MUST degrade cleanly to FuseFilter::MatchAll (0% FN).
        let (overflow_filters, _) =
            StripeFilters::build_from_records_with_raw_keys_and_trigram_cap(&[&rec], 8);
        assert!(
            matches!(overflow_filters.trigram_filter, FuseFilter::MatchAll),
            "overflowing per-stripe trigram cap must degrade to FuseFilter::MatchAll"
        );
        assert!(overflow_filters.may_contain_trigrams("AnythingMatchesWhenOverflowed"));
        assert!(overflow_filters.may_contain_trigrams("CurrentVersion"));

        // Verify LEGACY_TRIGRAM_HUNT_PATHS stays strictly at the 13 pre-rc.17 paths while
        // TRIGRAM_HUNT_PATHS includes the newly extended paths.
        assert_eq!(LEGACY_TRIGRAM_HUNT_PATHS.len(), 13);
        assert!(!is_legacy_trigram_indexed_path("http_request.url.path"));
        for p in [
            "http_request.url.path",
            "http_request.url.hostname",
            "http_request.user_agent",
            "dst_endpoint.hostname",
            "src_endpoint.hostname",
            "dns.query.hostname",
            "__unmapped_json",
        ] {
            assert!(is_trigram_indexed_path(p), "missing extended hunt path `{p}`");
        }
    }

    #[test]
    fn fable_p2_v2_trigrams_index_object_keys_and_numeric_leaves() {
        let rec = crate::types::OcsfRecord {
            id: [9u8; 16],
            event_time_ms: 1_760_000_000_000,
            ingest_time_ms: 1_760_000_000_000,
            class_uid: 4001,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "unmapped": {
                    "customObjectKeyAlpha": {
                        "nestedMetricBeta": 987654321
                    }
                },
                "dst_endpoint": { "port": 54321 }
            }),
            matched_rule_ids: Vec::new(),
        };
        let filters = StripeFilters::build_from_records(&[&rec]);
        assert!(
            filters.may_contain_trigrams("customobjectkeyalpha"),
            "object key must be trigram-indexed in v2"
        );
        assert!(
            filters.may_contain_trigrams("nestedmetricbeta"),
            "nested object key must be trigram-indexed in v2"
        );
        assert!(
            filters.may_contain_trigrams("987654321"),
            "numeric leaf string representation must be trigram-indexed in v2"
        );
        assert!(
            filters.may_contain_trigrams("54321"),
            "port numeric leaf must be trigram-indexed in v2"
        );
    }

    #[test]
    fn fable_pre_existing_5_trigram_folds_turkish_dotted_capital_i() {
        let rec = crate::types::OcsfRecord {
            id: [10u8; 16],
            event_time_ms: 1_760_000_000_000,
            ingest_time_ms: 1_760_000_000_000,
            class_uid: 3002,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "okta".to_string(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "user": { "name": "AL\u{0130}" },
                "message": "login from \u{0130}BRAH\u{0130}M"
            }),
            matched_rule_ids: Vec::new(),
        };
        let filters = StripeFilters::build_from_records(&[&rec]);
        assert!(
            filters.may_contain_trigrams("ali"),
            "trigram index must fold U+0130 ('İ') to 'i' so `contains \"ali\"` never prunes \"ALİ\""
        );
        assert!(
            filters.may_contain_trigrams("ALI"),
            "trigram lookup for uppercase \"ALI\" must match folded \"ALİ\""
        );
        assert!(
            filters.may_contain_trigrams("brahi"),
            "trigram index must fold U+0130 inside \"İBRAHİM\" so \"brahi\" never false-prunes"
        );
        assert!(
            filters.may_contain_all_tokens("ali"),
            "raw-token index must also fold U+0130 ('İ') to 'i' for \"ALİ\""
        );
        assert!(!filters.may_contain_trigrams("zzz_absent_trigram_999"));
    }
}
