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
    emit_string_raw_keys(s, |h| keys.push(h));
}

/// Emit all raw-token & exact-value hashes from `s` into `emit` (zero per-token alloc).
#[inline]
fn emit_string_raw_keys(s: &str, mut emit: impl FnMut(u64)) {
    if s.is_empty() {
        return;
    }
    emit_string_raw_keys_ascii(s, &mut emit);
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
        emit_string_raw_keys_ascii(&folded, &mut emit);
    }
}

fn emit_string_raw_keys_ascii(s: &str, emit: &mut impl FnMut(u64)) {
    let bytes = s.as_bytes();

    // Only emit an extra `SEED_EXACT_VALUE` key when `s` contains at least one non-alphanumeric
    // delimiter (e.g. IP `"198.51.100.77"`, domain, UUID, ARN, path) AND has no whitespace AND
    // `len <= 128`. Pure-alphanumeric strings (e.g. SHA-256, `"p04d2"`, `"jdoe"`) are ALREADY
    // indexed verbatim as a single `SEED_RAW_TOKEN` below — avoiding 2x duplicate keys!
    if bytes.len() <= MAX_EXACT_VALUE_LEN {
        let mut has_non_alnum = false;
        let mut has_ws = false;
        let mut stack_buf = [0u8; MAX_EXACT_VALUE_LEN];
        for (dst, &src) in stack_buf[..bytes.len()].iter_mut().zip(bytes.iter()) {
            if !src.is_ascii_alphanumeric() {
                has_non_alnum = true;
                if src.is_ascii_whitespace() {
                    has_ws = true;
                    break;
                }
            }
            *dst = src.to_ascii_lowercase();
        }
        if has_non_alnum && !has_ws {
            emit(xxh3_64_with_seed(&stack_buf[..bytes.len()], SEED_EXACT_VALUE));
        }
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
                emit(xxh3_64_with_seed(slice, SEED_RAW_TOKEN));
            } else if slice.len() <= 128 {
                let mut stack_buf = [0u8; 128];
                for (dst, &src) in stack_buf[..slice.len()].iter_mut().zip(slice.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                emit(xxh3_64_with_seed(&stack_buf[..slice.len()], SEED_RAW_TOKEN));
            } else {
                tok_buf.clear();
                tok_buf.extend(slice.iter().map(|b| b.to_ascii_lowercase()));
                emit(xxh3_64_with_seed(&tok_buf, SEED_RAW_TOKEN));
            }
        }
    }
}

/// Table position of a token key, from a secret drawn once per process.
///
/// The keys are `xxh3` hashes with a seed that is part of the file format, so a sender can compute
/// thousands of tokens whose keys share their low bits and turn linear probing quadratic (f117).
/// The secret only moves entries inside the table; the finished keys are sorted, so filter bytes
/// stay the same.
#[inline]
fn secret_slot(key: u64) -> usize {
    static SECRET: std::sync::LazyLock<(u64, u64)> = std::sync::LazyLock::new(|| {
        use std::hash::BuildHasher;
        let state = std::collections::hash_map::RandomState::new();
        (state.hash_one(1u8), state.hash_one(2u8) | 1)
    });
    let (mask, factor) = *SECRET;
    let product = u128::from(key ^ mask) * u128::from(factor);
    (product as u64 ^ (product >> 64) as u64) as usize
}

/// Bounded per-stripe raw-token hash set backed by a compact open-addressed `Vec<u64>` table.
///
/// Every key is already a uniformly distributed 64-bit `xxh3_64` hash, so linear probing on
/// `key as usize & mask` deduplicates in O(1) without repeated `sort_unstable()` + `dedup()`
/// passes. Starts with a modest capacity (never pre-allocating megabytes on small segments or
/// 1–2 GiB containers) and grows smoothly up to `max_keys`. If distinct hashes exceed `max_keys`,
/// `overflowed` flips to `true`, the table is released immediately, and `into_filter_and_keys()`
/// emits `FuseFilter::MatchAll` (0% false negatives!).
///
/// `0` marks an empty slot in `table`; an actual `0u64` hash is tracked in `has_zero` so all
/// `2^64` keys are represented losslessly. At finish, the unique keys are sorted once so both the
/// returned `Vec<u64>` and serialized `BinaryFuse8` bytes are 100% bit-for-bit identical.
struct RawKeyCollector {
    table: Vec<u64>,
    len: usize,
    grow_at: usize,
    has_zero: bool,
    initial_table_cap: usize,
    max_keys: usize,
    overflowed: bool,
}

impl RawKeyCollector {
    fn new(initial_cap: usize, max_keys: usize) -> Self {
        // Keep initial pre-allocation modest (64..=4096 slots = 512 B..=32 KiB) so tiny segments
        // on 1–2 GiB Cloudflare Containers never reserve megabytes up front, while normal
        // 8,192-row stripes start at 32 KiB and grow dynamically as distinct keys arrive.
        let capped_hint = initial_cap.min(max_keys.saturating_mul(2).max(16));
        let initial_table_cap = capped_hint.clamp(64, 4_096).next_power_of_two();
        Self {
            table: Vec::new(),
            len: 0,
            grow_at: 0,
            has_zero: false,
            initial_table_cap,
            max_keys,
            overflowed: false,
        }
    }

    #[cold]
    fn mark_overflow(&mut self) {
        self.overflowed = true;
        self.table = Vec::new();
        self.len = 0;
        self.grow_at = 0;
        self.has_zero = false;
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = if self.table.is_empty() {
            self.initial_table_cap
        } else {
            self.table.len().saturating_mul(2)
        };
        let mut new_table = vec![0u64; new_cap];
        let mask = new_cap - 1;
        for slot in self.table.drain(..) {
            if slot != 0 {
                let mut idx = secret_slot(slot) & mask;
                while new_table[idx] != 0 {
                    idx = (idx + 1) & mask;
                }
                new_table[idx] = slot;
            }
        }
        self.table = new_table;
        // 62.5% load factor (`(new_cap / 8) * 5`) keeps linear probe runs ~1.35 slots on average
        // without intermediate multiply overflow, and caps the table at 524,288 slots (4 MiB) for
        // `MAX_STRIPE_RAW_TOKEN_KEYS = 262,144` (`(524,288 / 8) * 5 = 327,680 > 262,144`).
        self.grow_at = (new_cap / 8) * 5;
        if self.grow_at >= new_cap {
            self.grow_at = new_cap - 1;
        }
    }

    #[inline]
    fn insert(&mut self, key: u64) {
        if self.overflowed {
            return;
        }
        if key == 0 {
            if !self.has_zero {
                if self.len >= self.max_keys {
                    self.mark_overflow();
                    return;
                }
                self.has_zero = true;
                self.len += 1;
            }
            return;
        }
        if self.table.is_empty() {
            if self.len >= self.max_keys {
                self.mark_overflow();
                return;
            }
            self.grow();
        } else if self.len >= self.grow_at && self.len < self.max_keys {
            // `grow_at <= 5/8 * table.len()`, so even when `len == max_keys == grow_at` the
            // table still has >= 37.5% empty slots to terminate probing without a wasted 2x
            // rehash right before a duplicate hit or overflow.
            self.grow();
        }
        let mask = self.table.len() - 1;
        let mut idx = secret_slot(key) & mask;
        loop {
            let slot = self.table[idx];
            if slot == key {
                return;
            }
            if slot == 0 {
                if self.len >= self.max_keys {
                    self.mark_overflow();
                    return;
                }
                self.table[idx] = key;
                self.len += 1;
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        if self.overflowed || s.is_empty() {
            return;
        }
        emit_string_raw_keys(s, |h| self.insert(h));
    }

    fn into_filter_and_keys(self, return_keys: bool) -> (FuseFilter, Vec<u64>) {
        if self.overflowed {
            return (FuseFilter::MatchAll, Vec::new());
        }
        if self.len == 0 {
            return (FuseFilter::Empty, Vec::new());
        }
        let mut keys = Vec::with_capacity(self.len);
        if self.has_zero {
            keys.push(0);
        }
        for slot in self.table {
            if slot != 0 {
                keys.push(slot);
            }
        }
        keys.sort_unstable();
        debug_assert_eq!(keys.len(), self.len);
        if return_keys {
            let filter = FuseFilter::build_from_sorted_deduped(&keys);
            (filter, keys)
        } else if keys.len() <= SMALL_SET_THRESHOLD {
            (FuseFilter::Small(keys), Vec::new())
        } else {
            let filter = FuseFilter::build_from_sorted_deduped(&keys);
            (filter, Vec::new())
        }
    }
}

/// One bit per possible lowercased trigram: `2^24` bits = 2 MiB.
type TrigramBitmap = [u64; 1 << 18];

thread_local! {
    /// An all-zero bitmap kept between stripes so a build does not allocate and zero 2 MiB. It is
    /// taken out during a build and put back only once cleared, so a panic mid-build drops it
    /// instead of leaking one stripe's trigrams into the next.
    static CLEAR_TRIGRAM_BITMAP: std::cell::Cell<Option<Box<TrigramBitmap>>> =
        const { std::cell::Cell::new(None) };
}

/// Exact per-stripe set of ASCII-lowercased trigrams.
///
/// Three bytes are 24 bits, so the set is a bitmap: a repeated trigram costs one `OR`, and only the
/// distinct ones are hashed (a stripe repeats each trigram hundreds of times). The filter bytes are
/// identical to hashing every window and deduplicating the hashes, which
/// `tests/segment_bytes_pin.rs` pins.
///
/// If the stripe has more than `max_keys` distinct trigrams, `into_filter()` returns
/// `FuseFilter::MatchAll` (0% false negatives!).
struct TrigramCollector {
    bits: Box<TrigramBitmap>,
    max_keys: usize,
}

impl TrigramCollector {
    fn new(max_keys: usize) -> Self {
        let bits = CLEAR_TRIGRAM_BITMAP.take().unwrap_or_else(|| {
            vec![0u64; 1 << 18]
                .into_boxed_slice()
                .try_into()
                .expect("bitmap length matches its type")
        });
        Self { bits, max_keys }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        if s.len() < 3 {
            return;
        }
        self.push_bytes(s.as_bytes());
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
            self.push_bytes(folded.as_bytes());
        }
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        let [first, second, rest @ ..] = bytes else {
            return;
        };
        let mut trigram = (u32::from(first.to_ascii_lowercase()) << 8)
            | u32::from(second.to_ascii_lowercase());
        for b in rest {
            trigram = ((trigram << 8) | u32::from(b.to_ascii_lowercase())) & 0x00ff_ffff;
            self.bits[(trigram >> 6) as usize] |= 1 << (trigram & 63);
        }
    }

    fn into_filter(mut self) -> FuseFilter {
        let distinct: usize = self.bits.iter().map(|w| w.count_ones() as usize).sum();
        let filter = if distinct > self.max_keys {
            self.bits.fill(0);
            FuseFilter::MatchAll
        } else {
            let mut keys = Vec::with_capacity(distinct);
            for (i, word) in self.bits.iter_mut().enumerate() {
                let mut left = std::mem::take(word);
                while left != 0 {
                    let [_, a, b, c] = (((i as u32) << 6) | left.trailing_zeros()).to_be_bytes();
                    keys.push(xxh3_64_with_seed(&[a, b, c], SEED_TRIGRAM));
                    left &= left - 1;
                }
            }
            FuseFilter::build(keys)
        };
        CLEAR_TRIGRAM_BITMAP.set(Some(self.bits));
        filter
    }
}

/// Fixed-capacity stack buffer implementing `std::fmt::Write` so formatting `serde_json::Number`
/// leaves produces the exact `Display` output of `n.to_string()` with zero heap allocation.
struct StackFmtBuf {
    buf: [u8; 64],
    len: usize,
}

impl StackFmtBuf {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl std::fmt::Write for StackFmtBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let b = s.as_bytes();
        let next = self.len + b.len();
        if next > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..next].copy_from_slice(b);
        self.len = next;
        Ok(())
    }
}

/// Index a JSON numeric leaf into `trigrams` identically to `trigrams.push_str(&n.to_string())`,
/// with zero heap allocation.
#[inline]
fn push_number_trigrams(n: &serde_json::Number, trigrams: &mut TrigramCollector) {
    if let Some(u) = n.as_u64() {
        // 0..=99 formats to 1 or 2 ASCII digits (< 3 bytes -> zero 3-byte trigrams).
        if u < 100 {
            return;
        }
        let mut buf = [0u8; 20];
        let mut pos = buf.len();
        let mut v = u;
        while v > 0 {
            pos -= 1;
            buf[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        trigrams.push_bytes(&buf[pos..]);
        return;
    }
    if let Some(i) = n.as_i64() {
        // Only negative values reach here (`as_u64()` handled `i >= 0`). `-9..=-1` is 2 bytes (< 3).
        if i > -10 {
            return;
        }
        let mut buf = [0u8; 20];
        let mut pos = buf.len();
        let mut v = i.unsigned_abs();
        while v > 0 {
            pos -= 1;
            buf[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        pos -= 1;
        buf[pos] = b'-';
        trigrams.push_bytes(&buf[pos..]);
        return;
    }
    // Floating-point JSON number: format via `Display` (identical to `n.to_string()`) onto the stack.
    use std::fmt::Write as _;
    let mut stack = StackFmtBuf::new();
    if write!(&mut stack, "{n}").is_ok() {
        let bytes = stack.as_bytes();
        if bytes.len() >= 3 {
            trigrams.push_bytes(bytes);
        }
    } else {
        let s = n.to_string();
        trigrams.push_str(&s);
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
            push_number_trigrams(n, trigrams);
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
        let mut trigrams = TrigramCollector::new(max_trigram_keys);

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

    /// NAN-6233 mandatory bit-for-bit byte-equality test: proves the open-addressed
    /// `RawKeyCollector` + zero-alloc stack number formatter produce 100% identical filter bytes
    /// and returned sorted `raw_keys` as the legacy `Vec<u64>` sort+dedup + `n.to_string()`
    /// implementation across ASCII, Unicode/case-folding, diverse numbers, duplicates, empty
    /// inputs, exact cap boundaries, and `> MAX_STRIPE_RAW_TOKEN_KEYS` overflow.
    #[test]
    fn nan6233_raw_key_collector_and_number_trigrams_are_bit_identical_to_legacy_reference() {
        fn legacy_push_ascii(s: &str, keys: &mut Vec<u64>) {
            let bytes = s.as_bytes();
            let has_non_alnum = bytes.iter().any(|b| !b.is_ascii_alphanumeric());
            if has_non_alnum
                && bytes.len() <= MAX_EXACT_VALUE_LEN
                && !bytes.iter().any(|b| b.is_ascii_whitespace())
            {
                let lower: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
                keys.push(xxh3_64_with_seed(&lower, SEED_EXACT_VALUE));
            }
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
                    let lower: Vec<u8> =
                        bytes[start..i].iter().map(|b| b.to_ascii_lowercase()).collect();
                    keys.push(xxh3_64_with_seed(&lower, SEED_RAW_TOKEN));
                }
            }
        }

        fn legacy_push_str(s: &str, raw_keys: &mut Vec<u64>, tri_keys: &mut Vec<u64>) {
            if !s.is_empty() {
                legacy_push_ascii(s, raw_keys);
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
                    legacy_push_ascii(&folded, raw_keys);
                }
            }
            if s.len() >= 3 {
                for w in s.as_bytes().windows(3) {
                    tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                }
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
                    for w in folded.as_bytes().windows(3) {
                        tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                    }
                }
            }
        }

        fn legacy_walk(v: &Value, raw_keys: &mut Vec<u64>, tri_keys: &mut Vec<u64>) {
            match v {
                Value::String(s) => legacy_push_str(s, raw_keys, tri_keys),
                Value::Bool(b) => {
                    let s = if *b { "true" } else { "false" };
                    for w in s.as_bytes().windows(3) {
                        tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                    }
                }
                Value::Number(n) => {
                    let s = n.to_string();
                    if s.len() >= 3 {
                        for w in s.as_bytes().windows(3) {
                            tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                        }
                    }
                }
                Value::Object(m) => {
                    for (k, val) in m {
                        if k.len() >= 3 {
                            for w in k.as_bytes().windows(3) {
                                tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                            }
                            if !k.is_ascii()
                                && k.chars()
                                    .any(|c| c == '\u{017f}' || c == '\u{212a}' || c == '\u{0130}')
                            {
                                let folded: String = k
                                    .chars()
                                    .map(|c| match c {
                                        '\u{017f}' => 's',
                                        '\u{212a}' => 'k',
                                        '\u{0130}' => 'i',
                                        other => other,
                                    })
                                    .collect();
                                for w in folded.as_bytes().windows(3) {
                                    tri_keys.push(hash_trigram([w[0], w[1], w[2]]));
                                }
                            }
                        }
                        legacy_walk(val, raw_keys, tri_keys);
                    }
                }
                Value::Array(arr) => {
                    for item in arr {
                        legacy_walk(item, raw_keys, tri_keys);
                    }
                }
                Value::Null => {}
            }
        }

        fn legacy_build(
            recs: &[&OcsfRecord],
            max_raw: usize,
            max_tri: usize,
            return_keys: bool,
        ) -> (StripeFilters, Vec<u64>) {
            let mut raw = Vec::new();
            let mut tri = Vec::new();
            for rec in recs {
                if !rec.source_type.is_empty() {
                    legacy_push_str(&rec.source_type, &mut raw, &mut tri);
                }
                for w in rec.ocsf_version.as_str().as_bytes().windows(3) {
                    tri.push(hash_trigram([w[0], w[1], w[2]]));
                }
                legacy_walk(&rec.payload, &mut raw, &mut tri);
            }
            raw.sort_unstable();
            raw.dedup();
            let (raw_filter, ret_keys) = if raw.len() > max_raw {
                (FuseFilter::MatchAll, Vec::new())
            } else if return_keys {
                let f = FuseFilter::build_from_sorted_deduped(&raw);
                (f, raw)
            } else {
                (FuseFilter::build_from_sorted_deduped(&raw), Vec::new())
            };
            tri.sort_unstable();
            tri.dedup();
            let tri_filter = if tri.len() > max_tri {
                FuseFilter::MatchAll
            } else {
                FuseFilter::build_from_sorted_deduped(&tri)
            };
            (
                StripeFilters {
                    raw_token_filter: raw_filter,
                    trigram_filter: tri_filter,
                },
                ret_keys,
            )
        }

        let mk_rec = |i: usize, source_type: &str, payload: Value| OcsfRecord {
            id: [i as u8; 16],
            event_time_ms: 1_760_000_000_000 + i as i64,
            ingest_time_ms: 1_760_000_000_000 + i as i64,
            class_uid: 1007,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: source_type.to_string(),
            wire_bytes: 256,
            payload,
            matched_rule_ids: Vec::new(),
        };

        let long_upper_token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789".repeat(5); // 180B > 128B token
        let exact_128 = format!("198.51.100.77/{}", "x".repeat(114)); // len == 128
        let exact_129 = format!("198.51.100.77/{}", "x".repeat(115)); // len == 129
        let diverse: Vec<OcsfRecord> = vec![
            mk_rec(0, "", serde_json::json!({})),
            mk_rec(
                1,
                "Sysmon_Win",
                serde_json::json!({
                    "empty": "",
                    "space_only": "   \t\n ",
                    "pure_alnum": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                    "exact_128": exact_128,
                    "exact_129": exact_129,
                    "long_upper": long_upper_token,
                    "ip": "198.51.100.77",
                    "url": "https://Portal.Corp.Internal/Admin/Settings?id=42&mode=FAST",
                    "unicode": "AL\u{0130} ta\u{017f}\u{212a} 日本語🔥 café \0\u{7f}",
                    "nums": [
                        0, 1, 9, 10, 99, 100, 999,
                        -1, -9, -10, -99, -100,
                        i64::MIN, i64::MAX, u64::MAX,
                        0.0, serde_json::Number::from_f64(-0.0).unwrap(),
                        1.0, -0.5, 3.141592653589793, 1.5e300, 1e-20
                    ],
                    "bools": [true, false],
                    "nil": null,
                    "unmapped": {
                        "k\u{0130}\u{017f}\u{212a}": "ValueWithDupes ValueWithDupes valuewithdupes",
                        "nested": [{ "a": "dup" }, { "a": "DUP" }, { "a": "dup" }]
                    }
                }),
            ),
            // Heavy duplicate record to exercise hash-set dedup hits.
            mk_rec(
                2,
                "Sysmon_Win",
                serde_json::json!({
                    "ip": "198.51.100.77",
                    "dup": "ValueWithDupes valuewithdupes",
                    "nums": [0, 99, 100, -9, -10, 1.0]
                }),
            ),
        ];

        let refs_all: Vec<&OcsfRecord> = diverse.iter().collect();
        let distinct_raw_len = legacy_build(&refs_all, usize::MAX, usize::MAX, true).1.len();
        assert!(distinct_raw_len > SMALL_SET_THRESHOLD);

        // 1. Empty slice, single empty record, diverse records, exact cap boundaries (including 0,
        //    Small threshold, n-1, n, n+1), and both `return_raw_keys = true/false`.
        for (label, slice) in [
            ("empty_slice", &refs_all[0..0]),
            ("empty_payload", &refs_all[0..1]),
            ("diverse_all", &refs_all[..]),
        ] {
            for cap in [
                0,
                1,
                8,
                SMALL_SET_THRESHOLD,
                SMALL_SET_THRESHOLD + 1,
                distinct_raw_len.saturating_sub(1),
                distinct_raw_len,
                distinct_raw_len + 1,
                MAX_STRIPE_RAW_TOKEN_KEYS,
            ] {
                for return_keys in [false, true] {
                    let (want_f, want_k) =
                        legacy_build(slice, cap, MAX_STRIPE_TRIGRAM_KEYS, return_keys);
                    let (got_f, got_k) = StripeFilters::build_from_records_with_caps(
                        slice,
                        cap,
                        MAX_STRIPE_TRIGRAM_KEYS,
                        return_keys,
                    );
                    assert_eq!(
                        got_f.to_bytes(),
                        want_f.to_bytes(),
                        "{label} cap={cap} return_keys={return_keys}: filter bytes differ"
                    );
                    assert_eq!(
                        got_k, want_k,
                        "{label} cap={cap} return_keys={return_keys}: returned raw keys differ"
                    );
                }
            }
        }

        // 2. Direct `RawKeyCollector` test for sentinel `0u64` key handling + exact cap boundary
        //    when inserting duplicates at `len == max_keys` (must NOT falsely overflow!).
        {
            let mut c = RawKeyCollector::new(16, 4);
            c.insert(0);
            c.insert(0);
            c.insert(10);
            c.insert(20);
            c.insert(30);
            // Duplicate inserts at exact cap (`len == 4 == max_keys`) must NOT overflow.
            c.insert(0);
            c.insert(20);
            let (f, keys) = c.into_filter_and_keys(true);
            assert_eq!(keys, vec![0, 10, 20, 30]);
            assert_eq!(f.to_bytes(), FuseFilter::Small(vec![0, 10, 20, 30]).to_bytes());

            // 5th distinct key (`len == 5 > 4`) MUST overflow to MatchAll.
            let mut c_over = RawKeyCollector::new(16, 4);
            for k in [0, 10, 20, 30, 40] {
                c_over.insert(k);
            }
            let (f_over, k_over) = c_over.into_filter_and_keys(true);
            assert!(matches!(f_over, FuseFilter::MatchAll));
            assert!(k_over.is_empty());

            // Exact `max_keys == grow_at` (`40 == 64 * 5 / 8`) boundary: duplicate at cap must
            // NOT trigger a rehash or overflow, while the 41st distinct key MUST overflow cleanly.
            let mut c_exact_grow = RawKeyCollector::new(16, 40);
            for k in 1..=40u64 {
                c_exact_grow.insert(k.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            }
            let cap_before = c_exact_grow.table.len();
            c_exact_grow.insert(1u64.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            assert_eq!(c_exact_grow.table.len(), cap_before);
            assert!(!c_exact_grow.overflowed);
            c_exact_grow.insert(41u64.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            assert!(c_exact_grow.overflowed);
            assert!(c_exact_grow.table.is_empty());
        }

        // 3. Production `> MAX_STRIPE_RAW_TOKEN_KEYS` overflow test (262,145 distinct tokens).
        {
            let mut c = RawKeyCollector::new(4_096, MAX_STRIPE_RAW_TOKEN_KEYS);
            for i in 0..=MAX_STRIPE_RAW_TOKEN_KEYS as u64 {
                // Non-zero spread hashes simulating xxh3 output
                c.insert(i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
            }
            let (f, keys) = c.into_filter_and_keys(true);
            assert!(
                matches!(f, FuseFilter::MatchAll),
                "exceeding MAX_STRIPE_RAW_TOKEN_KEYS must degrade to FuseFilter::MatchAll"
            );
            assert!(keys.is_empty());
        }
    }

    /// f117: thousands of keys with equal low bits (cheap to find offline, the hash seed is part
    /// of the file format) must not make the build quadratic, and the key set must not change.
    #[test]
    fn f117_colliding_token_keys_build_in_linear_time() {
        let n = 200_000u64;
        let mut keys: Vec<u64> = (1..=n).map(|i| i << 24).collect();
        let mut collector = RawKeyCollector::new(4_096, 262_144);
        let t = std::time::Instant::now();
        for &k in &keys {
            collector.insert(k);
        }
        // Quadratic probing over 200,000 keys takes minutes; linear takes milliseconds.
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
        let mut got: Vec<u64> = collector.table.iter().copied().filter(|&k| k != 0).collect();
        got.sort_unstable();
        keys.sort_unstable();
        assert_eq!(got, keys);
    }
}
