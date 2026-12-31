// SPDX-License-Identifier: AGPL-3.0-or-later

//! Modular `nano-spool` behavioral ledger support for `NAN-6168` (`v2.7.4`):
//! 1. **Probe -> Privileged Success (`sequence.access_denied_then_priv_success`)**:
//!    Source-partitioned, bounded per-`(tenant, source, subject)` 15-minute true-UTC
//!    rolling denied-op window (max 32 distinct ops/entity, bounded active entities)
//!    firing when `>= 2` distinct authorization-denied ops are followed within 15m
//!    by an explicitly successful privileged operation from the SAME source.
//! 2. **Markov Op-Transition Rarity (`sequence.rare_op_transition`)**:
//!    Source-partitioned, bounded per-`(tenant, source, subject)` last-op +
//!    entity/source-tenant `(prev_op, cur_op)` bigram transition counters with hard
//!    entry AND aggregate heap byte caps, amortized batch eviction, strict burn-in
//!    and measured predecessor support gating (`>= 5` outgoing transitions), and
//!    score-before-learn Laplace-smoothed surprise alongside unary novelty.
//!
//! Security & operational invariants:
//! - Strictly partitioned by `(tenant_hash, source_name)` so denied or quarantined
//!   sources NEVER launder evidence into another source's deviations or priors.
//! - Uses the ledger's canonical `entity_hash` (`nano:bhl:entity:v1:`) for GDPR
//!   Art. 17 erasure (zero duplicate/mismatched hash implementations).
//! - Hard 8,192-event segment cap with reserved priority capacity and bounded
//!   replacement (no bypass via priority flags).
//! - Bounded streaming serde deserialization visitors reject oversized `BHD1EXT1`
//!   and checkpoint arrays/strings BEFORE full object-graph allocation.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::storage::behavior_ledger::{
    entity_hash, within_skew_bound, DEFAULT_MAX_EVENT_INGEST_SKEW_MS,
};

/// Single canonical OCSF outcome classifier + strict source-name/UTF-8 helpers
/// shared 1:1 with `nanosiem-behavior` (`Fable P0-2`, `P1-12`, `P1-26`).
#[path = "../../../nanosiem-behavior/src/ocsf_outcome.rs"]
pub mod ocsf_outcome;

pub use ocsf_outcome::{
    canonicalize_strict_source_name, classify_ocsf_op_outcome, normalize_op_token_bounded,
    truncate_utf8_bytes, OcsfOpOutcome, MAX_OP_NAME_BYTES, MAX_SOURCE_NAME_BYTES,
};

/// 15-minute causal window for probe -> privileged success and direct op bigrams.
pub const OP_SEQ_WINDOW_MS: i64 = 15 * 60 * 1_000;
/// Minimum distinct prior denied operations before probe -> privileged success emits.
pub const OP_PROBE_MIN_DISTINCT_DENIED: usize = 2;
/// Maximum distinct denied ops tracked per entity in the 15-minute window.
pub const OP_PROBE_MAX_OPS_PER_ENTITY: usize = 32;
/// Maximum active entities tracked per `(tenant, source)` partition in each table.
pub const OP_SEQ_MAX_ENTITIES_PER_PARTITION: usize = 2_048;
/// Maximum distinct `(tenant, source)` partitions tracked concurrently.
pub const OP_SEQ_MAX_PARTITIONS: usize = 512;
/// Maximum `(prev_op, cur_op)` bigrams stored per entity.
pub const OP_MARKOV_MAX_BIGRAMS_PER_ENTITY: usize = 128;
/// Maximum `(prev_op, cur_op)` bigrams stored per `(tenant, source)` partition.
pub const OP_MARKOV_MAX_BIGRAMS_PER_PARTITION: usize = 4_096;
/// Default aggregate RAM ceiling across ALL partitions in [`OpSequenceReducerState`] (16 MiB).
pub const OP_SEQ_DEFAULT_MAX_RAM_BYTES: usize = 16 * 1024 * 1024;
/// Default checkpoint byte ceiling for serialized [`OpSequenceCheckpointState`] (4 MiB).
pub const OP_SEQ_MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;
/// Minimum entity transitions before scoring ordinary bigrams.
pub const OP_MARKOV_MIN_ENTITY_BURN_IN: u64 = 20;
/// Minimum partition transitions before source-tenant prior activates.
pub const OP_MARKOV_MIN_TENANT_BURN_IN: u64 = 50;
/// Minimum actual measured outgoing transitions from `prev_op` before scoring `cur_op | prev_op`.
pub const OP_MARKOV_MIN_PREV_OBSERVATIONS: u64 = 5;
/// Laplace smoothing alpha for Markov conditional and unary probabilities.
pub const OP_MARKOV_LAPLACE_ALPHA: f64 = 0.5;
/// Minimum effective vocabulary size in probability denominators.
pub const OP_MARKOV_VOCAB_FLOOR: f64 = 32.0;
/// Surprise threshold (bits) for non-privileged rare op transitions.
pub const OP_MARKOV_SURPRISE_THRESHOLD_BITS: f64 = 7.5;
/// Surprise threshold (bits) for transitions into a privileged operation.
pub const OP_MARKOV_PRIV_SURPRISE_THRESHOLD_BITS: f64 = 6.0;
/// Per-segment accumulator bounds for `OpSequenceDelta` in `BHD1EXT1`.
pub const MAX_OP_SEQ_ACTORS_PER_SEGMENT: usize = 4_096;
pub const MAX_OP_SEQ_EVENTS_PER_ACTOR: usize = 64;
/// Unbreakable global ceiling on events buffered per segment.
pub const MAX_OP_SEQ_EVENTS_PER_SEGMENT: usize = 8_192;
/// Reserved slots within [`MAX_OP_SEQ_EVENTS_PER_SEGMENT`] exclusively for denied/privileged events.
pub const RESERVED_PRIORITY_OP_SEQ_SLOTS: usize = 2_048;
const NORMAL_OP_SEQ_EVENTS_CAP: usize =
    MAX_OP_SEQ_EVENTS_PER_SEGMENT - RESERVED_PRIORITY_OP_SEQ_SLOTS;
const MAX_EXEMPLARS_PER_HIT: usize = 16;
const MAX_COOLDOWNS_PER_PROBE_ENTITY: usize = 16;
const MAX_COOLDOWNS_PER_MARKOV_ENTITY: usize = 32;

// =============================================================================
// Bounded Serde Deserialization Visitors (reject oversized inputs BEFORE alloc)
// =============================================================================

fn deserialize_bounded_string<'de, D, const MAX_BYTES: usize>(
    deserializer: D,
) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedStrVisitor<const M: usize>;
    impl<'de, const M: usize> Visitor<'de> for BoundedStrVisitor<M> {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a string of at most {M} bytes")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            if v.len() > M {
                return Err(E::custom(format!(
                    "string length {} exceeds max bound {M}",
                    v.len()
                )));
            }
            Ok(v.to_string())
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
            if v.len() > M {
                return Err(E::custom(format!(
                    "string length {} exceeds max bound {M}",
                    v.len()
                )));
            }
            Ok(v)
        }
    }
    deserializer.deserialize_str(BoundedStrVisitor::<MAX_BYTES>)
}

fn deserialize_bounded_opt_string<'de, D, const MAX_BYTES: usize>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedOptStr<const M: usize>(String);
    impl<'de, const M: usize> Deserialize<'de> for BoundedOptStr<M> {
        fn deserialize<D2: Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            deserialize_bounded_string::<D2, M>(d).map(Self)
        }
    }
    Option::<BoundedOptStr<MAX_BYTES>>::deserialize(deserializer)
        .map(|opt| opt.map(|wrapper| wrapper.0))
}

fn deserialize_bounded_vec<'de, D, T, const MAX_ITEMS: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVecVisitor<T, const M: usize>(PhantomData<T>);
    impl<'de, T, const M: usize> Visitor<'de> for BoundedVecVisitor<T, M>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a sequence of at most {M} elements")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            if let Some(hint) = seq.size_hint() {
                if hint > M {
                    return Err(de::Error::custom(format!(
                        "sequence hint {hint} exceeds max bound {M}"
                    )));
                }
            }
            let init_cap = seq.size_hint().unwrap_or(0).min(M).min(256);
            let mut out = Vec::with_capacity(init_cap);
            while let Some(elem) = seq.next_element::<T>()? {
                if out.len() >= M {
                    return Err(de::Error::custom(format!(
                        "sequence length exceeds max bound {M}"
                    )));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX_ITEMS>(PhantomData))
}

/// Bounded deserializer for `BehaviorDeltaExtJson::op_events` (rejects > 8,192 items during parse).
pub fn deserialize_bounded_op_events<'de, D>(
    deserializer: D,
) -> Result<Vec<OpSequenceDelta>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_vec::<D, OpSequenceDelta, MAX_OP_SEQ_EVENTS_PER_SEGMENT>(deserializer)
}

fn de_str_64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    deserialize_bounded_opt_string::<D, 64>(d)
}
fn de_str_128<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    deserialize_bounded_string::<D, 128>(d)
}
fn de_strict_source_128<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    struct StrictSrcVisitor;
    impl<'de> Visitor<'de> for StrictSrcVisitor {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "a valid non-empty source name of at most {MAX_SOURCE_NAME_BYTES} bytes without control characters"
            )
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            canonicalize_strict_source_name(v)
                .ok_or_else(|| E::custom("invalid source_name (empty, overlong, or contains control characters)"))
        }
    }
    d.deserialize_str(StrictSrcVisitor)
}
fn de_opt_str_128<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    deserialize_bounded_opt_string::<D, 128>(d)
}
fn de_str_256<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    deserialize_bounded_string::<D, 256>(d)
}
fn de_opt_str_256<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    deserialize_bounded_opt_string::<D, 256>(d)
}

// =============================================================================
// Streaming Cumulative-Budget Deserialization for `OpSequenceCheckpointState`
// (`Fable P1-9`: enforces bounded tuple strings + hard 4 MiB cumulative budget
// DURING streaming JSON parse, BEFORE full object-graph allocation!)
// =============================================================================

/// Zero-allocation byte counter for measuring exact JSON-encoded size (including
/// string escaping of quotes/backslashes) without allocating temporary buffers (`Fable P1-8`, `P1-28`).
struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encoded_json_len<T: Serialize>(value: &T) -> Option<usize> {
    let mut w = CountingWriter(0);
    serde_json::to_writer(&mut w, value).ok()?;
    Some(w.0)
}

/// Maximum raw JSON bytes of a quoted field key (`"` + 64 * `\uXXXX` + `"` = 386 bytes).
const MAX_RAW_JSON_FIELD_KEY_BYTES: usize = 2 + 6 * MAX_FIELD_KEY_BYTES;

/// Zero-allocation top-level JSON scanner that verifies the raw encoded byte span
/// of `"op_sequence_state"` inside `BehaviorCheckpointExtJson` does NOT exceed
/// `max_bytes` BEFORE `serde_json` begins deserializing the extension (`Fable P1-9`).
///
/// Grammar parity with Serde:
/// - Rejects non-object JSON roots (preventing positional `[...]` sequence bypasses).
/// - Unescapes JSON string keys (e.g. `"\u006fp_sequence_state"`) via bounded
///   `serde_json::from_slice::<String>` after enforcing the raw 386-byte key cap.
/// - Scans the ENTIRE root object (never short-circuiting on a small first occurrence
///   when a duplicate `"op_sequence_state"` key appears later).
/// - Enforces that `"op_sequence_state"` itself is a JSON object whose nested object
///   keys ALL satisfy `raw_len <= MAX_RAW_JSON_FIELD_KEY_BYTES` BEFORE Serde runs,
///   preventing unbounded Serde scratch allocation on escaped keys!
pub fn verify_op_sequence_section_encoded_bytes(
    ext_json: &[u8],
    max_bytes: usize,
) -> Result<(), String> {
    fn skip_ws(b: &[u8], mut i: usize) -> usize {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        i
    }
    fn scan_string(b: &[u8], start: usize) -> Result<usize, String> {
        if b.get(start) != Some(&b'"') {
            return Err("expected JSON string".to_string());
        }
        let mut i = start + 1;
        while i < b.len() {
            match b[i] {
                b'\\' => {
                    if i + 1 >= b.len() {
                        return Err("unterminated escape in JSON string".to_string());
                    }
                    i += 2;
                }
                b'"' => return Ok(i + 1),
                _ => i += 1,
            }
        }
        Err("unterminated JSON string in checkpoint extension".to_string())
    }
    fn decode_bounded_key(b: &[u8], key_start: usize, key_end: usize) -> Result<String, String> {
        let raw_slice = &b[key_start..key_end];
        if raw_slice.len() > MAX_RAW_JSON_FIELD_KEY_BYTES {
            return Err(format!(
                "raw JSON field key ({} bytes) exceeds pre-parse cap ({MAX_RAW_JSON_FIELD_KEY_BYTES} bytes)",
                raw_slice.len()
            ));
        }
        let decoded: String = serde_json::from_slice(raw_slice)
            .map_err(|e| format!("invalid JSON field key escape: {e}"))?;
        if decoded.len() > MAX_FIELD_KEY_BYTES {
            return Err(format!(
                "decoded JSON field key ({} bytes) exceeds max bound ({MAX_FIELD_KEY_BYTES} bytes)",
                decoded.len()
            ));
        }
        Ok(decoded)
    }
    /// Zero-alloc pass over an `"op_sequence_state"` value slice verifying it is a
    /// JSON object (or `null`), does not exceed [`MAX_SKIP_DEPTH`] nesting depth
    /// (`Fable P2-37`, fixed-size stack with zero heap allocation), and that EVERY
    /// nested JSON object key satisfies the raw 386-byte pre-parse cap.
    fn verify_section_nested_keys(section: &[u8]) -> Result<(), String> {
        let mut i = skip_ws(section, 0);
        if section.get(i..i + 4) == Some(b"null") {
            return Ok(());
        }
        if section.get(i) != Some(&b'{') {
            return Err("op_sequence_state must be a JSON object".to_string());
        }
        // Fixed-size stack tracking `(is_object, expect_key)` per container (ZERO heap allocation!).
        let mut stack: [(bool, bool); MAX_SKIP_DEPTH] = [(false, false); MAX_SKIP_DEPTH];
        let mut depth: usize = 0;
        while i < section.len() {
            i = skip_ws(section, i);
            if i >= section.len() {
                break;
            }
            match section[i] {
                b'{' => {
                    if depth > 0 {
                        stack[depth - 1].1 = false;
                    }
                    if depth >= MAX_SKIP_DEPTH {
                        return Err(format!(
                            "op_sequence_state JSON nesting depth exceeds max ({MAX_SKIP_DEPTH})"
                        ));
                    }
                    stack[depth] = (true, true);
                    depth += 1;
                    i += 1;
                }
                b'[' => {
                    if depth > 0 {
                        stack[depth - 1].1 = false;
                    }
                    if depth >= MAX_SKIP_DEPTH {
                        return Err(format!(
                            "op_sequence_state JSON nesting depth exceeds max ({MAX_SKIP_DEPTH})"
                        ));
                    }
                    stack[depth] = (false, false);
                    depth += 1;
                    i += 1;
                }
                b'}' => {
                    if depth == 0 || !stack[depth - 1].0 {
                        return Err("mismatched '}' in op_sequence_state".to_string());
                    }
                    depth -= 1;
                    i += 1;
                }
                b']' => {
                    if depth == 0 || stack[depth - 1].0 {
                        return Err("mismatched ']' in op_sequence_state".to_string());
                    }
                    depth -= 1;
                    i += 1;
                }
                b',' => {
                    if depth > 0 && stack[depth - 1].0 {
                        stack[depth - 1].1 = true;
                    }
                    i += 1;
                }
                b':' => {
                    if depth > 0 {
                        stack[depth - 1].1 = false;
                    }
                    i += 1;
                }
                b'"' => {
                    let end = scan_string(section, i)?;
                    if depth > 0 && stack[depth - 1].0 && stack[depth - 1].1 {
                        let raw_len = end - i;
                        if raw_len > MAX_RAW_JSON_FIELD_KEY_BYTES {
                            return Err(format!(
                                "nested op_sequence_state raw JSON key ({raw_len} bytes) exceeds pre-parse cap ({MAX_RAW_JSON_FIELD_KEY_BYTES} bytes)"
                            ));
                        }
                    }
                    i = end;
                }
                _ => {
                    i += 1;
                }
            }
        }
        if depth != 0 {
            return Err("unterminated JSON container in op_sequence_state".to_string());
        }
        Ok(())
    }
    fn scan_value(b: &[u8], start: usize) -> Result<usize, String> {
        let i = skip_ws(b, start);
        let Some(&ch) = b.get(i) else {
            return Err("unexpected EOF in JSON value".to_string());
        };
        match ch {
            b'"' => scan_string(b, i),
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut j = i;
                while j < b.len() {
                    match b[j] {
                        b'"' => j = scan_string(b, j)?,
                        b'{' | b'[' => {
                            depth += 1;
                            j += 1;
                        }
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            j += 1;
                            if depth == 0 {
                                return Ok(j);
                            }
                        }
                        _ => j += 1,
                    }
                }
                Err("unterminated JSON container in checkpoint extension".to_string())
            }
            _ => {
                let mut j = i;
                while j < b.len()
                    && !matches!(b[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    j += 1;
                }
                Ok(j)
            }
        }
    }

    let mut i = skip_ws(ext_json, 0);
    if ext_json.get(i) != Some(&b'{') {
        return Err("checkpoint extension root must be a JSON object".to_string());
    }
    i = skip_ws(ext_json, i + 1);
    let mut total_op_seq_bytes = 0usize;
    while i < ext_json.len() {
        if ext_json[i] == b'}' {
            return Ok(());
        }
        let key_start = i;
        let key_end = scan_string(ext_json, key_start)?;
        let decoded_key = decode_bounded_key(ext_json, key_start, key_end)?;
        i = skip_ws(ext_json, key_end);
        if ext_json.get(i) != Some(&b':') {
            return Err("expected ':' after JSON object key".to_string());
        }
        let val_start = skip_ws(ext_json, i + 1);
        let val_end = scan_value(ext_json, val_start)?;
        if decoded_key == "op_sequence_state" {
            let encoded_len = val_end.saturating_sub(val_start);
            total_op_seq_bytes = total_op_seq_bytes.saturating_add(encoded_len);
            if encoded_len > max_bytes || total_op_seq_bytes > max_bytes {
                return Err(format!(
                    "encoded op_sequence_state section ({encoded_len} bytes) exceeds hard limit ({max_bytes} bytes)"
                ));
            }
            verify_section_nested_keys(&ext_json[val_start..val_end])?;
        }
        i = skip_ws(ext_json, val_end);
        if ext_json.get(i) == Some(&b',') {
            i = skip_ws(ext_json, i + 1);
        } else if ext_json.get(i) == Some(&b'}') {
            return Ok(());
        } else {
            return Err("expected ',' or '}' in checkpoint extension JSON object".to_string());
        }
    }
    Err("unterminated checkpoint extension JSON object".to_string())
}

// =============================================================================
// Shared Exact Writer/Reader Decode-Charge Constants (`Fable P1-29`)
// =============================================================================

const MAX_FIELD_KEY_BYTES: usize = 64;
const MAX_SKIP_DEPTH: usize = 16;

const CHARGE_ROOT_MAP: usize = 64;
const CHARGE_SCALAR_FIELD: usize = 16;
const CHARGE_BOOL_FIELD: usize = 8;
const CHARGE_STR_OVERHEAD: usize = 4;
const CHARGE_PART_TUPLE: usize = 24;
const CHARGE_PART_MAP: usize = 32;
const CHARGE_PROBE_MAP: usize = 32;
const CHARGE_DENIED_MAP: usize = 24;
const CHARGE_PROBE_CD_TUPLE: usize = 16;
const CHARGE_MARKOV_MAP: usize = 32;
const CHARGE_LAST_OP_MAP: usize = 24;
const CHARGE_BIGRAM_TUPLE: usize = 24;
const CHARGE_UNARY_TUPLE: usize = 16;
const CHARGE_MARKOV_CD_TUPLE: usize = 20;

#[inline]
fn charge_str_bytes(s: &str) -> usize {
    s.len().saturating_add(CHARGE_STR_OVERHEAD)
}

#[inline]
fn charge_opt_str_bytes(opt: &Option<String>) -> usize {
    match opt {
        Some(s) => charge_str_bytes(s),
        None => CHARGE_STR_OVERHEAD,
    }
}

fn charge_probe_entry(subj: &str, st: &EntityProbeState) -> usize {
    let denied_c: usize = st
        .denied_ops
        .iter()
        .map(|d| {
            CHARGE_DENIED_MAP
                + charge_str_bytes(&d.op)
                + CHARGE_SCALAR_FIELD
                + charge_opt_str_bytes(&d.event_uid)
        })
        .sum();
    let cd_c: usize = st
        .cooldowns
        .iter()
        .map(|(op, _)| CHARGE_PROBE_CD_TUPLE + charge_str_bytes(op))
        .sum();
    charge_str_bytes(subj) + CHARGE_PROBE_MAP + (2 * CHARGE_SCALAR_FIELD) + denied_c + cd_c
}

fn charge_last_op(opt: &Option<LastOpMark>) -> usize {
    match opt {
        None => CHARGE_STR_OVERHEAD,
        Some(m) => {
            CHARGE_LAST_OP_MAP
                + charge_str_bytes(&m.op)
                + CHARGE_BOOL_FIELD
                + CHARGE_SCALAR_FIELD
                + charge_opt_str_bytes(&m.event_uid)
        }
    }
}

fn charge_markov_ckpt_entry(subj: &str, st: &EntityMarkovCheckpoint) -> usize {
    let bg_c: usize = st
        .bigrams
        .iter()
        .map(|(p, c, _, _)| CHARGE_BIGRAM_TUPLE + charge_str_bytes(p) + charge_str_bytes(c))
        .sum();
    let un_c: usize = st
        .unary
        .iter()
        .map(|(o, _)| CHARGE_UNARY_TUPLE + charge_str_bytes(o))
        .sum();
    let cd_c: usize = st
        .cooldowns
        .iter()
        .map(|(p, c, _)| CHARGE_MARKOV_CD_TUPLE + charge_str_bytes(p) + charge_str_bytes(c))
        .sum();
    charge_str_bytes(subj)
        + CHARGE_MARKOV_MAP
        + (3 * CHARGE_SCALAR_FIELD)
        + charge_last_op(&st.last_op)
        + bg_c
        + un_c
        + cd_c
}

fn charge_markov_live_entry(subj: &str, st: &EntityMarkovState) -> usize {
    let bg_c: usize = st
        .bigrams
        .keys()
        .map(|(p, c)| CHARGE_BIGRAM_TUPLE + charge_str_bytes(p) + charge_str_bytes(c))
        .sum();
    let un_c: usize = st
        .unary
        .keys()
        .map(|o| CHARGE_UNARY_TUPLE + charge_str_bytes(o))
        .sum();
    let cd_c: usize = st
        .cooldowns
        .iter()
        .map(|(p, c, _)| CHARGE_MARKOV_CD_TUPLE + charge_str_bytes(p) + charge_str_bytes(c))
        .sum();
    charge_str_bytes(subj)
        + CHARGE_MARKOV_MAP
        + (3 * CHARGE_SCALAR_FIELD)
        + charge_last_op(&st.last_op)
        + bg_c
        + un_c
        + cd_c
}

fn charge_partition_checkpoint(src: &str, ckpt: &PartitionOpSeqCheckpoint) -> usize {
    let probe_c: usize = ckpt
        .probe_entities
        .iter()
        .map(|(s, st)| charge_probe_entry(s, st))
        .sum();
    let markov_c: usize = ckpt
        .markov_entities
        .iter()
        .map(|(s, st)| charge_markov_ckpt_entry(s, st))
        .sum();
    let bg_c: usize = ckpt
        .part_bigrams
        .iter()
        .map(|(p, c, _, _)| CHARGE_BIGRAM_TUPLE + charge_str_bytes(p) + charge_str_bytes(c))
        .sum();
    let un_c: usize = ckpt
        .part_unary
        .iter()
        .map(|(o, _)| CHARGE_UNARY_TUPLE + charge_str_bytes(o))
        .sum();
    CHARGE_PART_TUPLE
        + charge_str_bytes(src)
        + CHARGE_PART_MAP
        + (3 * CHARGE_SCALAR_FIELD)
        + probe_c
        + markov_c
        + bg_c
        + un_c
}

fn charge_root_checkpoint(state: &OpSequenceCheckpointState) -> usize {
    let parts_c: usize = state
        .partitions
        .iter()
        .map(|(_, src, ckpt)| charge_partition_checkpoint(src, ckpt))
        .sum();
    CHARGE_ROOT_MAP + CHARGE_SCALAR_FIELD + parts_c
}

struct DecodeBudget {
    remaining: usize,
}

impl DecodeBudget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    #[inline]
    fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        if bytes > self.remaining {
            return Err(E::custom(format!(
                "op_sequence_state exceeded checkpoint byte budget ({OP_SEQ_MAX_CHECKPOINT_BYTES} bytes)"
            )));
        }
        self.remaining -= bytes;
        Ok(())
    }
}

/// Zero-allocation bounded JSON map-key classifier (`Fable P1-9`): inspects `&str`
/// directly without allocating a `String` and rejects any field key `> 64` bytes.
struct BoundedFieldKeySeed<T>(fn(&str) -> T);

impl<'de, T> DeserializeSeed<'de> for BoundedFieldKeySeed<T> {
    type Value = T;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<T, D::Error> {
        struct KeyV<T>(fn(&str) -> T);
        impl<'de, T> Visitor<'de> for KeyV<T> {
            type Value = T;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a field name of at most {MAX_FIELD_KEY_BYTES} bytes")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
                if v.len() > MAX_FIELD_KEY_BYTES {
                    return Err(E::custom(format!(
                        "checkpoint field key length {} exceeds max bound {MAX_FIELD_KEY_BYTES}",
                        v.len()
                    )));
                }
                Ok((self.0)(v))
            }
        }
        deserializer.deserialize_identifier(KeyV(self.0))
    }
}

/// Depth-bounded and byte-budgeted skipper for unknown JSON fields (`Fable P1-9`):
/// charges EVERY nested key, string, primitive, and container element against
/// `DecodeBudget` instead of a flat fixed charge!
struct BoundedSkipSeed<'a> {
    budget: &'a mut DecodeBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedSkipSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > MAX_SKIP_DEPTH {
            return Err(de::Error::custom(
                "unknown checkpoint JSON value exceeds max nesting depth",
            ));
        }
        struct SkipV<'a> {
            budget: &'a mut DecodeBudget,
            depth: usize,
        }
        impl<'de> Visitor<'de> for SkipV<'_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "any bounded JSON value")
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                self.budget.charge(8)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                self.budget.charge(16)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                self.budget.charge(16)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                self.budget.charge(16)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
                self.budget.charge(charge_str_bytes(v))
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<(), E> {
                self.budget.charge(v.len().saturating_add(4))
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                self.budget.charge(4)
            }
            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                self.budget.charge(4)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                self.budget.charge(8)?;
                while seq
                    .next_element_seed(BoundedSkipSeed {
                        budget: self.budget,
                        depth: self.depth + 1,
                    })?
                    .is_some()
                {}
                Ok(())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                self.budget.charge(8)?;
                while map
                    .next_key_seed(BoundedSkipSeed {
                        budget: self.budget,
                        depth: self.depth + 1,
                    })?
                    .is_some()
                {
                    map.next_value_seed(BoundedSkipSeed {
                        budget: self.budget,
                        depth: self.depth + 1,
                    })?;
                }
                Ok(())
            }
        }
        deserializer.deserialize_any(SkipV {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct BudgetStrSeed<'a, const MAX_BYTES: usize>(&'a mut DecodeBudget);

impl<'de, const MAX_BYTES: usize> DeserializeSeed<'de> for BudgetStrSeed<'_, MAX_BYTES> {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        struct V<'a, const M: usize>(&'a mut DecodeBudget);
        impl<'de, const M: usize> Visitor<'de> for V<'_, M> {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a string of at most {M} bytes within checkpoint budget")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
                if v.len() > M {
                    return Err(E::custom(format!(
                        "string length {} exceeds max bound {M}",
                        v.len()
                    )));
                }
                self.0.charge(v.len().saturating_add(4))?;
                Ok(v.to_string())
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
                if v.len() > M {
                    return Err(E::custom(format!(
                        "string length {} exceeds max bound {M}",
                        v.len()
                    )));
                }
                self.0.charge(v.len().saturating_add(4))?;
                Ok(v)
            }
        }
        deserializer.deserialize_str(V::<MAX_BYTES>(self.0))
    }
}

struct BudgetOptStrSeed<'a, const MAX_BYTES: usize>(&'a mut DecodeBudget);

impl<'de, const MAX_BYTES: usize> DeserializeSeed<'de> for BudgetOptStrSeed<'_, MAX_BYTES> {
    type Value = Option<String>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<String>, D::Error> {
        struct V<'a, const M: usize>(&'a mut DecodeBudget);
        impl<'de, const M: usize> Visitor<'de> for V<'_, M> {
            type Value = Option<String>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an optional string of at most {M} bytes within checkpoint budget")
            }
            fn visit_none<E: de::Error>(self) -> Result<Option<String>, E> {
                self.0.charge(4)?;
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Option<String>, E> {
                self.0.charge(4)?;
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Option<String>, D2::Error> {
                BudgetStrSeed::<M>(self.0).deserialize(d).map(Some)
            }
        }
        deserializer.deserialize_option(V::<MAX_BYTES>(self.0))
    }
}

struct BudgetStrictSourceSeed<'a>(&'a mut DecodeBudget);

impl<'de> DeserializeSeed<'de> for BudgetStrictSourceSeed<'_> {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a valid non-empty source name of at most {MAX_SOURCE_NAME_BYTES} bytes without control chars"
                )
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
                let norm = canonicalize_strict_source_name(v).ok_or_else(|| {
                    E::custom("invalid partition source_name (empty, overlong, or control char)")
                })?;
                self.0.charge(norm.len().saturating_add(4))?;
                Ok(norm)
            }
        }
        deserializer.deserialize_str(V(self.0))
    }
}

/// Compact per-operation delta event persisted inside `BHD1EXT1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpSequenceDelta {
    #[serde(deserialize_with = "de_str_256")]
    pub subject: String,
    #[serde(deserialize_with = "de_strict_source_128")]
    pub source_name: String,
    #[serde(deserialize_with = "de_str_128")]
    pub operation: String,
    pub is_denied: bool,
    pub is_success: bool,
    pub is_privileged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "de_str_64")]
    pub status_code: Option<String>,
    pub event_time_ms: i64,
    pub ingest_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "de_opt_str_128")]
    pub event_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "de_str_64")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "de_opt_str_256")]
    pub device_hostname: Option<String>,
}

/// Zero-allocation borrowed view of an [`OpSequenceDelta`] used by [`OpSequenceReducerState::fold_op_events_ref`]
/// so compact arena-interned deltas fold without materializing owned per-event `String`s (`NAN-6267`).
#[derive(Debug, Clone, Copy)]
pub struct OpSequenceEventRef<'a> {
    pub subject: &'a str,
    pub source_name: &'a str,
    pub operation: &'a str,
    pub is_denied: bool,
    pub is_success: bool,
    pub is_privileged: bool,
    pub status_code: Option<&'a str>,
    pub event_time_ms: i64,
    pub ingest_time_ms: i64,
    pub event_uid: Option<&'a str>,
    pub src_ip: Option<&'a str>,
    pub device_hostname: Option<&'a str>,
}

impl OpSequenceDelta {
    #[inline]
    pub fn as_ref(&self) -> OpSequenceEventRef<'_> {
        OpSequenceEventRef {
            subject: &self.subject,
            source_name: &self.source_name,
            operation: &self.operation,
            is_denied: self.is_denied,
            is_success: self.is_success,
            is_privileged: self.is_privileged,
            status_code: self.status_code.as_deref(),
            event_time_ms: self.event_time_ms,
            ingest_time_ms: self.ingest_time_ms,
            event_uid: self.event_uid.as_deref(),
            src_ip: self.src_ip.as_deref(),
            device_hostname: self.device_hostname.as_deref(),
        }
    }
}

/// Bounded per-segment accumulator for [`OpSequenceDelta`].
///
/// Strictly enforces `total_buffered <= MAX_OP_SEQ_EVENTS_PER_SEGMENT` (`8,192`)
/// across ALL events (priority or normal), reserving [`RESERVED_PRIORITY_OP_SEQ_SLOTS`]
/// (`2,048`) slots for denied/privileged events and evicting normal events in `O(1)`
/// amortized when priority events arrive at the global ceiling.
#[derive(Debug, Default)]
pub struct OpSequenceAccumulator {
    by_actor: HashMap<(String, String), Vec<OpSequenceDelta>>,
    /// FIFO queue of actor keys that currently hold at least one normal event
    /// so priority replacement at the 8,192 global ceiling is `O(1)` amortized.
    normal_evict_queue: VecDeque<(String, String)>,
    total_buffered: usize,
    total_normal: usize,
    /// Denied or privileged events dropped because no less useful event could make room.
    dropped_priority: u64,
    /// Newest ingest time seen, the reducer's fallback for events without one.
    max_ingest_ms: i64,
    /// Actors that can spare a denial, from the last scan (largest last).
    denial_donors: Vec<(String, String)>,
    /// The last scan found no actor that can spare a denial, and none gained one since.
    denial_donors_exhausted: bool,
}

/// Whether the reducer would score this event, by the rule in `derive_op_event_policy_ref`: a
/// missing ingest time falls back to the segment's newest one, and event and ingest time must be
/// within the skew bound. With no ingest time at all yet, the answer is not known: keep the event.
fn has_valid_clock(event_time_ms: i64, ingest_time_ms: i64, segment_max_ingest_ms: i64) -> bool {
    let trusted = if ingest_time_ms > 0 {
        ingest_time_ms
    } else {
        segment_max_ingest_ms
    };
    trusted <= 0 || within_skew_bound(trusted, event_time_ms, DEFAULT_MAX_EVENT_INGEST_SKEW_MS)
}

impl OpSequenceDelta {
    fn is_priv_success(&self) -> bool {
        self.is_privileged && self.is_success && !self.is_denied
    }

    fn clock_ok(&self, segment_max_ingest_ms: i64) -> bool {
        has_valid_clock(self.event_time_ms, self.ingest_time_ms, segment_max_ingest_ms)
    }
}

/// Fold a repeated denial into the buffered one for the same operation. Lossless for
/// probe-then-privileged-success: the later denial counts for every success the earlier one would
/// have, as long as no privileged success lies between them.
fn merge_repeated_denial(
    events: &mut [OpSequenceDelta],
    op: &str,
    status_code: Option<&str>,
    event_time_ms: i64,
    ingest_time_ms: i64,
    event_uid: Option<&str>,
    segment_max_ingest_ms: i64,
) -> bool {
    let Some(idx) = events.iter().position(|e| {
        if !e.is_denied || e.operation != op {
            return false;
        }
        let lo = e.event_time_ms.min(event_time_ms);
        let hi = e.event_time_ms.max(event_time_ms);
        !events
            .iter()
            .any(|p| p.is_priv_success() && (lo..=hi).contains(&p.event_time_ms))
    }) else {
        return false;
    };
    let kept = &mut events[idx];
    let incoming_ok = has_valid_clock(event_time_ms, ingest_time_ms, segment_max_ingest_ms);
    if incoming_ok && (!kept.clock_ok(segment_max_ingest_ms) || event_time_ms >= kept.event_time_ms) {
        kept.event_time_ms = event_time_ms;
        kept.ingest_time_ms = ingest_time_ms;
        kept.event_uid = event_uid.map(|u| truncate_utf8_bytes(u, 128));
        kept.status_code = status_code
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|c| truncate_utf8_bytes(c, 64));
    }
    true
}

/// Make room in one actor's buffer when it holds only denied/privileged events. Removes the events
/// that matter least to probe-then-privileged-success and returns how many were removed.
fn shed_least_useful_priority(
    events: &mut Vec<OpSequenceDelta>,
    for_priv_success: bool,
    segment_max_ingest_ms: i64,
) -> usize {
    let before = events.len();
    // 1. One denial the reducer will not score because of its clock. Only one: a source can have a
    //    wider skew bound than the default used here.
    if let Some(i) = events
        .iter()
        .position(|e| e.is_denied && !e.clock_ok(segment_max_ingest_ms))
    {
        events.remove(i);
        return 1;
    }
    // 2. Denials repeated later with no privileged success in between.
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by(|&a, &b| {
        let (a, b) = (&events[a], &events[b]);
        a.event_time_ms
            .cmp(&b.event_time_ms)
            .then_with(|| a.event_uid.cmp(&b.event_uid))
            .then_with(|| a.operation.cmp(&b.operation))
    });
    let mut drop = vec![false; events.len()];
    let mut seen: HashSet<&str> = HashSet::new();
    for &i in order.iter().rev() {
        let e = &events[i];
        if e.is_priv_success() {
            seen.clear();
        } else if e.is_denied && !seen.insert(e.operation.as_str()) {
            drop[i] = true;
        }
    }
    // 3. The oldest denial of the longest run, always leaving enough for the signal to fire.
    if !drop.contains(&true) {
        let (mut best_len, mut best_first) = (0usize, None);
        let (mut len, mut first) = (0usize, None);
        for &i in &order {
            if events[i].is_priv_success() {
                (len, first) = (0, None);
            } else if events[i].is_denied {
                first = first.or(Some(i));
                len += 1;
                if len > best_len {
                    (best_len, best_first) = (len, first);
                }
            }
        }
        if best_len > OP_PROBE_MIN_DISTINCT_DENIED {
            if let Some(i) = best_first {
                drop[i] = true;
            }
        }
    }
    // 4. For a new privileged success only: a privileged call with no clear outcome, or a repeat
    //    of a privileged success already buffered.
    if for_priv_success && !drop.contains(&true) {
        let mut seen: HashSet<&str> = HashSet::new();
        let victim = order
            .iter()
            .copied()
            .find(|&i| !events[i].is_denied && !events[i].is_success)
            .or_else(|| {
                order.iter().copied().find(|&i| {
                    events[i].is_priv_success() && !seen.insert(events[i].operation.as_str())
                })
            });
        if let Some(i) = victim {
            drop[i] = true;
        }
    }
    let mut keep = drop.iter().map(|d| !d);
    events.retain(|_| keep.next().unwrap_or(true));
    before - events.len()
}

impl OpSequenceAccumulator {
    /// Make room for a privileged success at the segment ceiling by taking a denial from another
    /// actor that has more than the signal needs. Returns how many events were removed.
    fn shed_from_largest_denier(&mut self) -> usize {
        loop {
            if self.denial_donors.is_empty() {
                if self.denial_donors_exhausted {
                    return 0;
                }
                let mut donors: Vec<(usize, &(String, String))> = self
                    .by_actor
                    .iter()
                    .map(|(k, v)| (v.iter().filter(|e| e.is_denied).count(), k))
                    .filter(|(n, _)| *n > OP_PROBE_MIN_DISTINCT_DENIED)
                    .collect();
                donors.sort_unstable();
                self.denial_donors = donors.into_iter().map(|(_, k)| k.clone()).collect();
                // Cleared below once one of them gives something up.
                self.denial_donors_exhausted = true;
            }
            while let Some(k) = self.denial_donors.pop() {
                let Some(vec) = self.by_actor.get_mut(&k) else {
                    continue;
                };
                if vec.iter().filter(|e| e.is_denied).count() <= OP_PROBE_MIN_DISTINCT_DENIED {
                    continue;
                }
                let freed = shed_least_useful_priority(vec, false, self.max_ingest_ms);
                if freed > 0 {
                    self.denial_donors_exhausted = false;
                    return freed;
                }
            }
        }
    }

    fn evict_one_normal_globally(&mut self) -> bool {
        while let Some(actor_key) = self.normal_evict_queue.pop_front() {
            if let Some(vec) = self.by_actor.get_mut(&actor_key) {
                if let Some(pos) = vec.iter().position(|e| !e.is_denied && !e.is_privileged) {
                    vec.swap_remove(pos);
                    self.total_buffered = self.total_buffered.saturating_sub(1);
                    self.total_normal = self.total_normal.saturating_sub(1);
                    if vec.iter().any(|e| !e.is_denied && !e.is_privileged) {
                        self.normal_evict_queue.push_back(actor_key);
                    } else if vec.is_empty() {
                        self.by_actor.remove(&actor_key);
                    }
                    return true;
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        subject: &str,
        source_name: &str,
        raw_op: &str,
        is_denied: bool,
        is_success: bool,
        is_privileged: bool,
        status_code: Option<&str>,
        event_time_ms: i64,
        ingest_time_ms: i64,
        event_uid: Option<&str>,
        src_ip: Option<&str>,
        device_hostname: Option<&str>,
    ) {
        let op = normalize_op_token_bounded(raw_op);
        let subj = truncate_utf8_bytes(subject.trim(), 256);
        let Some(src) = canonicalize_strict_source_name(source_name) else {
            return;
        };
        if op.is_empty() || subj.is_empty() {
            return;
        }
        let is_priority = is_denied || is_privileged;
        let is_priv_success = is_privileged && is_success && !is_denied;
        let key = (subj.clone(), src.clone());
        self.max_ingest_ms = self.max_ingest_ms.max(ingest_time_ms);
        let max_ingest_ms = self.max_ingest_ms;

        // Enforce unbreakable global ceiling (`8,192`) with `2,048` reserved priority slots.
        if !is_priority {
            if self.total_normal >= NORMAL_OP_SEQ_EVENTS_CAP
                || self.total_buffered >= MAX_OP_SEQ_EVENTS_PER_SEGMENT
            {
                return;
            }
        } else if self.total_buffered >= MAX_OP_SEQ_EVENTS_PER_SEGMENT {
            if !self.evict_one_normal_globally() {
                // This actor's own buffer gives way first. Only a privileged success may take a
                // spare denial from another actor, and only if this actor can then take the event.
                let mut freed = 0;
                if let Some(vec) = self.by_actor.get_mut(&key) {
                    if is_denied
                        && merge_repeated_denial(
                            vec,
                            &op,
                            status_code,
                            event_time_ms,
                            ingest_time_ms,
                            event_uid,
                            max_ingest_ms,
                        )
                    {
                        return;
                    }
                    freed = shed_least_useful_priority(vec, is_priv_success, max_ingest_ms);
                }
                if freed == 0
                    && is_priv_success
                    && self.by_actor.get(&key).map_or(
                        self.by_actor.len() < MAX_OP_SEQ_ACTORS_PER_SEGMENT,
                        |v| v.len() < MAX_OP_SEQ_EVENTS_PER_ACTOR,
                    )
                {
                    freed = self.shed_from_largest_denier();
                }
                if freed == 0 {
                    self.dropped_priority = self.dropped_priority.saturating_add(1);
                    return;
                }
                self.total_buffered = self.total_buffered.saturating_sub(freed);
            }
        }

        if !self.by_actor.contains_key(&key)
            && self.by_actor.len() >= MAX_OP_SEQ_ACTORS_PER_SEGMENT
        {
            return;
        }
        let vec = self.by_actor.entry(key.clone()).or_default();
        // NAN-6267: Collapse excess consecutive identical normal non-denied non-privileged ops
        // within a single segment only when the last TWO buffered events are already this same
        // normal success op, within `OP_SEQ_WINDOW_MS`, with matching clock validity, AND the actor
        // already has >= 3 occurrences of that op (keeps `ent_unary_cnt >= 3` habitual checks,
        // `last_op.event_uid`, and cross-segment `dt` / skew gating 100% intact!).
        if !is_priority && is_success && vec.len() >= 2 {
            let prev2 = &vec[vec.len() - 2];
            let last = &vec[vec.len() - 1];
            let prev2_normal_same = !prev2.is_denied
                && !prev2.is_privileged
                && prev2.is_success
                && prev2.operation == op;
            let last_normal_same = !last.is_denied
                && !last.is_privileged
                && last.is_success
                && last.operation == op;
            let dt = event_time_ms.saturating_sub(last.event_time_ms);
            let last_clock_valid = last.ingest_time_ms == 0
                || last.event_time_ms <= last.ingest_time_ms.saturating_add(300_000);
            let cur_clock_valid = ingest_time_ms == 0
                || event_time_ms <= ingest_time_ms.saturating_add(300_000);
            let same_clock_validity = (ingest_time_ms > 0) == (last.ingest_time_ms > 0)
                && last_clock_valid
                && cur_clock_valid;
            if prev2_normal_same
                && last_normal_same
                && event_time_ms >= last.event_time_ms
                && dt <= OP_SEQ_WINDOW_MS
                && same_clock_validity
            {
                let same_op_cnt = vec
                    .iter()
                    .filter(|e| !e.is_denied && e.is_success && e.operation == op)
                    .count();
                if same_op_cnt >= 3 {
                    if let Some(last_mut) = vec.last_mut() {
                        last_mut.event_time_ms = event_time_ms;
                        if ingest_time_ms > 0 {
                            last_mut.ingest_time_ms = last_mut.ingest_time_ms.max(ingest_time_ms);
                        }
                        if let Some(u) = event_uid {
                            last_mut.event_uid = Some(truncate_utf8_bytes(u, 128));
                        }
                    }
                    return;
                }
            }
        }
        if vec.len() >= MAX_OP_SEQ_EVENTS_PER_ACTOR {
            if is_priority {
                if let Some(pos) = vec.iter().position(|e| !e.is_denied && !e.is_privileged) {
                    vec.swap_remove(pos);
                    self.total_buffered = self.total_buffered.saturating_sub(1);
                    self.total_normal = self.total_normal.saturating_sub(1);
                } else if is_denied
                    && merge_repeated_denial(
                        vec,
                        &op,
                        status_code,
                        event_time_ms,
                        ingest_time_ms,
                        event_uid,
                        max_ingest_ms,
                    )
                {
                    return;
                } else {
                    let freed = shed_least_useful_priority(vec, is_priv_success, max_ingest_ms);
                    if freed == 0 {
                        self.dropped_priority = self.dropped_priority.saturating_add(1);
                        return;
                    }
                    self.total_buffered = self.total_buffered.saturating_sub(freed);
                }
            } else {
                return;
            }
        }
        let had_normal = vec.iter().any(|e| !e.is_denied && !e.is_privileged);
        let subj_is_ip = subj.parse::<std::net::IpAddr>().is_ok();
        let norm_src_ip = src_ip
            .map(str::trim)
            .filter(|s| !s.is_empty() && !(subj_is_ip && s.eq_ignore_ascii_case(&subj)))
            .map(|s| truncate_utf8_bytes(&s.to_ascii_lowercase(), 64));
        let norm_dev_host = device_hostname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_utf8_bytes(&s.to_ascii_lowercase(), 256));
        vec.push(OpSequenceDelta {
            subject: subj,
            source_name: src,
            operation: op,
            is_denied,
            is_success,
            is_privileged,
            // NAN-6267: `status_code` is never read on non-denied events; omitting `"OK"` cuts
            // ~20 bytes per JSON record across up to 8,192 `op_events`!
            status_code: if is_denied {
                status_code
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| truncate_utf8_bytes(s, 64))
            } else {
                None
            },
            event_time_ms,
            ingest_time_ms,
            event_uid: event_uid.map(|s| truncate_utf8_bytes(s, 128)),
            src_ip: norm_src_ip,
            device_hostname: norm_dev_host,
        });
        if is_denied && vec.len() > OP_PROBE_MIN_DISTINCT_DENIED {
            self.denial_donors_exhausted = false;
        }
        self.total_buffered = self.total_buffered.saturating_add(1);
        if !is_priority {
            self.total_normal = self.total_normal.saturating_add(1);
            if !had_normal {
                self.normal_evict_queue.push_back(key);
            }
        }
        debug_assert!(self.total_buffered <= MAX_OP_SEQ_EVENTS_PER_SEGMENT);
    }

    pub fn finish(self) -> Vec<OpSequenceDelta> {
        if self.dropped_priority > 0 {
            tracing::warn!(
                dropped = self.dropped_priority,
                "operation sequence buffer full; denied or privileged events were dropped from this segment"
            );
        }
        let mut out = Vec::with_capacity(self.total_buffered.min(MAX_OP_SEQ_EVENTS_PER_SEGMENT));
        let mut entries: Vec<((String, String), Vec<OpSequenceDelta>)> =
            self.by_actor.into_iter().collect();
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (_, mut evs) in entries {
            evs.sort_by(|a, b| {
                a.event_time_ms
                    .cmp(&b.event_time_ms)
                    .then_with(|| a.event_uid.cmp(&b.event_uid))
                    .then_with(|| a.operation.cmp(&b.operation))
            });
            for ev in evs {
                if out.len() >= MAX_OP_SEQ_EVENTS_PER_SEGMENT {
                    return out;
                }
                out.push(ev);
            }
        }
        out
    }
}

/// Per-event eligibility policy computed by `BehaviorLedgerReducer` before mutating
/// any sequence state (separates backfill learning, live scoring, emission,
/// parser quarantine, and future-dated frontier protection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpEventPolicy {
    pub allow_learn: bool,
    pub allow_score: bool,
    pub allow_emit: bool,
    pub allow_advance_frontier: bool,
    pub parser_quarantined: bool,
}

impl OpEventPolicy {
    pub const fn live_normal() -> Self {
        Self {
            allow_learn: true,
            allow_score: true,
            allow_emit: true,
            allow_advance_frontier: true,
            parser_quarantined: false,
        }
    }

    pub const fn learn_only_backfill() -> Self {
        Self {
            allow_learn: true,
            allow_score: false,
            allow_emit: false,
            allow_advance_frontier: true,
            parser_quarantined: false,
        }
    }

    pub const fn reject_future_skew() -> Self {
        Self {
            allow_learn: false,
            allow_score: false,
            allow_emit: false,
            allow_advance_frontier: false,
            parser_quarantined: false,
        }
    }
}

/// Discriminant for signals emitted by [`OpSequenceReducerState::fold_op_events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpSequenceSignalKind {
    AccessDeniedThenPrivSuccess,
    RareOpTransition,
}

/// Signal hit returned to `BehaviorLedgerReducer` for conversion into `DeviationRecord`.
#[derive(Debug, Clone, PartialEq)]
pub struct OpSequenceSignalHit {
    pub kind: OpSequenceSignalKind,
    pub subject: String,
    pub source_name: String,
    pub contributing_sources: Vec<String>,
    pub parser_quarantined: bool,
    pub object: String,
    pub observed: f64,
    pub expected: f64,
    pub peer_expected: f64,
    pub surprise_bits: f64,
    pub unary_surprise_bits: f64,
    pub privileged: bool,
    pub event_time_ms: i64,
    pub ingest_time_ms: i64,
    pub exemplar_uids: Vec<String>,
    pub src_ip: Option<String>,
    pub device_hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct PersistedDeniedEntry {
    op: String,
    event_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_uid: Option<String>,
}

impl PersistedDeniedEntry {
    fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.op.capacity()
            + self.event_uid.as_ref().map_or(0, String::capacity)
    }
}

struct PersistedDeniedEntrySeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for PersistedDeniedEntrySeed<'_> {
    type Value = PersistedDeniedEntry;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = PersistedDeniedEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "PersistedDeniedEntry map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                self.0.charge(CHARGE_DENIED_MAP)?;
                let mut op: Option<String> = None;
                let mut event_time_ms: Option<i64> = None;
                let mut event_uid: Option<String> = None;
                #[derive(Copy, Clone)]
                enum Field {
                    Op,
                    EventTimeMs,
                    EventUid,
                    Unknown,
                }
                while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                    "op" => Field::Op,
                    "event_time_ms" => Field::EventTimeMs,
                    "event_uid" => Field::EventUid,
                    _ => Field::Unknown,
                }))? {
                    match field {
                        Field::Op => op = Some(map.next_value_seed(BudgetStrSeed::<128>(self.0))?),
                        Field::EventTimeMs => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            event_time_ms = Some(map.next_value()?);
                        }
                        Field::EventUid => {
                            event_uid = map.next_value_seed(BudgetOptStrSeed::<128>(self.0))?;
                        }
                        Field::Unknown => {
                            map.next_value_seed(BoundedSkipSeed {
                                budget: self.0,
                                depth: 0,
                            })?;
                        }
                    }
                }
                Ok(PersistedDeniedEntry {
                    op: op.ok_or_else(|| de::Error::missing_field("op"))?,
                    event_time_ms: event_time_ms
                        .ok_or_else(|| de::Error::missing_field("event_time_ms"))?,
                    event_uid,
                })
            }
        }
        deserializer.deserialize_map(V(self.0))
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct EntityProbeState {
    #[serde(default)]
    denied_ops: Vec<PersistedDeniedEntry>,
    #[serde(default)]
    max_event_time_ms: i64,
    #[serde(default)]
    last_access_seq: u64,
    #[serde(default)]
    cooldowns: Vec<(String, i64)>,
}

impl EntityProbeState {
    fn heap_bytes(&self) -> usize {
        let denied_b: usize = self.denied_ops.iter().map(PersistedDeniedEntry::heap_bytes).sum();
        let cd_b: usize = self
            .cooldowns
            .iter()
            .map(|(op, _)| op.capacity() + std::mem::size_of::<(String, i64)>())
            .sum();
        std::mem::size_of::<Self>()
            + self.denied_ops.capacity() * std::mem::size_of::<PersistedDeniedEntry>()
            + denied_b
            + self.cooldowns.capacity() * std::mem::size_of::<(String, i64)>()
            + cd_b
    }
}

struct ProbeCooldownSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for ProbeCooldownSeed<'_> {
    type Value = (String, i64);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, i64);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "probe cooldown tuple (op, ts)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                self.0.charge(16)?;
                let op = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let ts = seq
                    .next_element::<i64>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok((op, ts))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct EntityProbeStateSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for EntityProbeStateSeed<'_> {
    type Value = EntityProbeState;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = EntityProbeState;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "EntityProbeState map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                self.0.charge(CHARGE_PROBE_MAP)?;
                let mut denied_ops = Vec::new();
                let mut max_event_time_ms = 0i64;
                let mut last_access_seq = 0u64;
                let mut cooldowns = Vec::new();
                #[derive(Copy, Clone)]
                enum Field {
                    DeniedOps,
                    MaxEventTimeMs,
                    LastAccessSeq,
                    Cooldowns,
                    Unknown,
                }
                while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                    "denied_ops" => Field::DeniedOps,
                    "max_event_time_ms" => Field::MaxEventTimeMs,
                    "last_access_seq" => Field::LastAccessSeq,
                    "cooldowns" => Field::Cooldowns,
                    _ => Field::Unknown,
                }))? {
                    match field {
                        Field::DeniedOps => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<PersistedDeniedEntry>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<PersistedDeniedEntry>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded denied_ops sequence")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(PersistedDeniedEntrySeed(self.0))? {
                                                if out.len() >= OP_PROBE_MAX_OPS_PER_ENTITY {
                                                    return Err(de::Error::custom("denied_ops exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            denied_ops = map.next_value_seed(S(self.0))?;
                        }
                        Field::MaxEventTimeMs => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            max_event_time_ms = map.next_value()?;
                        }
                        Field::LastAccessSeq => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            last_access_seq = map.next_value()?;
                        }
                        Field::Cooldowns => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, i64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, i64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded probe cooldowns")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(ProbeCooldownSeed(self.0))? {
                                                if out.len() >= MAX_COOLDOWNS_PER_PROBE_ENTITY {
                                                    return Err(de::Error::custom("probe cooldowns exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            cooldowns = map.next_value_seed(S(self.0))?;
                        }
                        Field::Unknown => {
                            map.next_value_seed(BoundedSkipSeed {
                                budget: self.0,
                                depth: 0,
                            })?;
                        }
                    }
                }
                Ok(EntityProbeState {
                    denied_ops,
                    max_event_time_ms,
                    last_access_seq,
                    cooldowns,
                })
            }
        }
        deserializer.deserialize_map(V(self.0))
    }
}

#[derive(Debug, Clone, Serialize)]
struct LastOpMark {
    op: String,
    #[serde(default)]
    #[allow(dead_code)]
    privileged: bool,
    event_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_uid: Option<String>,
}

impl LastOpMark {
    fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.op.capacity()
            + self.event_uid.as_ref().map_or(0, String::capacity)
    }
}

struct LastOpMarkOptSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for LastOpMarkOptSeed<'_> {
    type Value = Option<LastOpMark>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct OptV<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for OptV<'_> {
            type Value = Option<LastOpMark>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "optional LastOpMark")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                self.0.charge(4)?;
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                self.0.charge(4)?;
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                struct MapV<'b>(&'b mut DecodeBudget);
                impl<'de> Visitor<'de> for MapV<'_> {
                    type Value = LastOpMark;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "LastOpMark map")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                        self.0.charge(CHARGE_LAST_OP_MAP)?;
                        let mut op: Option<String> = None;
                        let mut privileged = false;
                        let mut event_time_ms: Option<i64> = None;
                        let mut event_uid: Option<String> = None;
                        #[derive(Copy, Clone)]
                        enum Field {
                            Op,
                            Privileged,
                            EventTimeMs,
                            EventUid,
                            Unknown,
                        }
                        while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                            "op" => Field::Op,
                            "privileged" => Field::Privileged,
                            "event_time_ms" => Field::EventTimeMs,
                            "event_uid" => Field::EventUid,
                            _ => Field::Unknown,
                        }))? {
                            match field {
                                Field::Op => op = Some(map.next_value_seed(BudgetStrSeed::<128>(self.0))?),
                                Field::Privileged => {
                                    self.0.charge(CHARGE_BOOL_FIELD)?;
                                    privileged = map.next_value()?;
                                }
                                Field::EventTimeMs => {
                                    self.0.charge(CHARGE_SCALAR_FIELD)?;
                                    event_time_ms = Some(map.next_value()?);
                                }
                                Field::EventUid => {
                                    event_uid = map.next_value_seed(BudgetOptStrSeed::<128>(self.0))?;
                                }
                                Field::Unknown => {
                                    map.next_value_seed(BoundedSkipSeed {
                                        budget: self.0,
                                        depth: 0,
                                    })?;
                                }
                            }
                        }
                        Ok(LastOpMark {
                            op: op.ok_or_else(|| de::Error::missing_field("op"))?,
                            privileged,
                            event_time_ms: event_time_ms
                                .ok_or_else(|| de::Error::missing_field("event_time_ms"))?,
                            event_uid,
                        })
                    }
                }
                d.deserialize_map(MapV(self.0)).map(Some)
            }
        }
        deserializer.deserialize_option(OptV(self.0))
    }
}

#[derive(Debug, Clone, Default)]
struct EntityMarkovState {
    last_op: Option<LastOpMark>,
    bigrams: HashMap<(String, String), (u64, u64)>,
    from_totals: HashMap<String, u64>,
    unary: HashMap<String, u64>,
    total_transitions: u64,
    total_ops: u64,
    last_access_seq: u64,
    cooldowns: Vec<(String, String, i64)>,
    bigram_str_bytes: usize,
    ft_str_bytes: usize,
    unary_str_bytes: usize,
    cooldown_str_bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
struct EntityMarkovCheckpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_op: Option<LastOpMark>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bigrams: Vec<(String, String, u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unary: Vec<(String, u64)>,
    #[serde(default)]
    total_transitions: u64,
    #[serde(default)]
    total_ops: u64,
    #[serde(default)]
    last_access_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cooldowns: Vec<(String, String, i64)>,
}

struct BigramTupleSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for BigramTupleSeed<'_> {
    type Value = (String, String, u64, u64);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, String, u64, u64);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "bigram tuple (prev, cur, count, seq)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                self.0.charge(24)?;
                let p = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let c = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let cnt = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                let s = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(3, &self))?;
                Ok((p, c, cnt, s))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct UnaryTupleSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for UnaryTupleSeed<'_> {
    type Value = (String, u64);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, u64);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "unary tuple (op, count)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                self.0.charge(16)?;
                let o = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let cnt = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok((o, cnt))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct MarkovCooldownSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for MarkovCooldownSeed<'_> {
    type Value = (String, String, i64);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, String, i64);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "markov cooldown tuple (prev, cur, ts)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                self.0.charge(20)?;
                let p = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let c = seq
                    .next_element_seed(BudgetStrSeed::<128>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let ts = seq
                    .next_element::<i64>()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                Ok((p, c, ts))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct EntityMarkovCheckpointSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for EntityMarkovCheckpointSeed<'_> {
    type Value = EntityMarkovCheckpoint;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = EntityMarkovCheckpoint;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "EntityMarkovCheckpoint map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                self.0.charge(CHARGE_MARKOV_MAP)?;
                let mut last_op = None;
                let mut bigrams = Vec::new();
                let mut unary = Vec::new();
                let mut total_transitions = 0u64;
                let mut total_ops = 0u64;
                let mut last_access_seq = 0u64;
                let mut cooldowns = Vec::new();
                #[derive(Copy, Clone)]
                enum Field {
                    LastOp,
                    Bigrams,
                    Unary,
                    TotalTransitions,
                    TotalOps,
                    LastAccessSeq,
                    Cooldowns,
                    Unknown,
                }
                while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                    "last_op" => Field::LastOp,
                    "bigrams" => Field::Bigrams,
                    "unary" => Field::Unary,
                    "total_transitions" => Field::TotalTransitions,
                    "total_ops" => Field::TotalOps,
                    "last_access_seq" => Field::LastAccessSeq,
                    "cooldowns" => Field::Cooldowns,
                    _ => Field::Unknown,
                }))? {
                    match field {
                        Field::LastOp => last_op = map.next_value_seed(LastOpMarkOptSeed(self.0))?,
                        Field::Bigrams => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, String, u64, u64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, String, u64, u64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded entity bigrams")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(BigramTupleSeed(self.0))? {
                                                if out.len() >= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY {
                                                    return Err(de::Error::custom("entity bigrams exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            bigrams = map.next_value_seed(S(self.0))?;
                        }
                        Field::Unary => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, u64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, u64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded entity unary")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(UnaryTupleSeed(self.0))? {
                                                if out.len() >= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY {
                                                    return Err(de::Error::custom("entity unary exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            unary = map.next_value_seed(S(self.0))?;
                        }
                        Field::TotalTransitions => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            total_transitions = map.next_value()?;
                        }
                        Field::TotalOps => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            total_ops = map.next_value()?;
                        }
                        Field::LastAccessSeq => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            last_access_seq = map.next_value()?;
                        }
                        Field::Cooldowns => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, String, i64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, String, i64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded markov cooldowns")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(MarkovCooldownSeed(self.0))? {
                                                if out.len() >= MAX_COOLDOWNS_PER_MARKOV_ENTITY {
                                                    return Err(de::Error::custom("markov cooldowns exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            cooldowns = map.next_value_seed(S(self.0))?;
                        }
                        Field::Unknown => {
                            map.next_value_seed(BoundedSkipSeed {
                                budget: self.0,
                                depth: 0,
                            })?;
                        }
                    }
                }
                Ok(EntityMarkovCheckpoint {
                    last_op,
                    bigrams,
                    unary,
                    total_transitions,
                    total_ops,
                    last_access_seq,
                    cooldowns,
                })
            }
        }
        deserializer.deserialize_map(V(self.0))
    }
}

/// Zero-allocation borrowed lookup key for `HashMap<(String, String), V>` (`Fable P1-8`).
trait StrPairKey {
    fn pair(&self) -> (&str, &str);
}

impl<'a> std::borrow::Borrow<dyn StrPairKey + 'a> for (String, String) {
    fn borrow(&self) -> &(dyn StrPairKey + 'a) {
        self
    }
}

impl StrPairKey for (String, String) {
    fn pair(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl<'a> StrPairKey for (&'a str, &'a str) {
    fn pair(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl PartialEq for dyn StrPairKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.pair() == other.pair()
    }
}

impl Eq for dyn StrPairKey + '_ {}

impl std::hash::Hash for dyn StrPairKey + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (a, b) = self.pair();
        a.hash(state);
        b.hash(state);
    }
}

/// Conservative retained heap bytes for a `hashbrown`-backed `HashMap<K, V>` table.
#[inline]
fn hashbrown_table_bytes<K, V>(cap: usize) -> usize {
    if cap == 0 {
        return 0;
    }
    let min_buckets = cap.saturating_mul(8).saturating_add(6) / 7;
    let buckets = min_buckets.max(4).next_power_of_two();
    let slot = std::mem::size_of::<(K, V)>().saturating_add(2);
    buckets.saturating_mul(slot).saturating_add(32)
}

/// Conservative transient peak heap delta when inserting one new key into a
/// `HashMap<K, V>`: when `len >= cap`, `hashbrown` allocates the full doubled
/// table BEFORE freeing the old table, so BOTH tables are live simultaneously!
#[inline]
fn hashmap_insert_transient_bytes<K, V>(len: usize, cap: usize) -> usize {
    if len < cap {
        return 0;
    }
    let next_min_cap = if cap == 0 {
        3
    } else {
        cap.saturating_mul(2).max(7)
    };
    hashbrown_table_bytes::<K, V>(next_min_cap)
}

/// Conservative transient peak heap delta when pushing one item onto a `Vec<T>`:
/// when `len >= cap`, `Vec` allocates the full doubled buffer BEFORE freeing the old buffer.
#[inline]
fn vec_push_transient_bytes<T>(len: usize, cap: usize) -> usize {
    if len < cap {
        return 0;
    }
    let next_cap = if cap == 0 { 4 } else { cap.saturating_mul(2) };
    next_cap.saturating_mul(std::mem::size_of::<T>())
}

/// Conservative size of one Rust std `BTreeMap<K, V>` node (`B = 6`, capacity 11 keys+vals).
#[inline]
fn btree_node_bytes<K, V>() -> usize {
    11 * (std::mem::size_of::<K>() + std::mem::size_of::<V>())
        + 12 * std::mem::size_of::<usize>()
        + 64
}

/// Conservative retained B-tree node bytes for `len` entries (minimum fill `B - 1 = 5`).
#[inline]
fn btree_retained_bytes<K, V>(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        let leaf_nodes = len.saturating_add(4) / 5;
        let internal_nodes = (leaf_nodes / 4).saturating_add(1);
        leaf_nodes
            .saturating_add(internal_nodes)
            .saturating_mul(btree_node_bytes::<K, V>())
    }
}

/// Additional `BTreeMap<K, V>` node allocation bytes beyond `len * (size_of::<V>() + 32)`
/// already tallied per entry in incremental byte counters.
#[inline]
fn btree_extra_node_overhead<K, V>(len: usize) -> usize {
    let inline_tallied = len.saturating_mul(std::mem::size_of::<V>().saturating_add(32));
    btree_retained_bytes::<K, V>(len).saturating_sub(inline_tallied)
}

/// Worst-case transient heap allocation delta when inserting one new entry into
/// `BTreeMap<K, V>` (covers root leaf creation and worst-case leaf + internal split).
#[inline]
fn btree_insert_transient_bytes<K, V>(len: usize) -> usize {
    let node_b = btree_node_bytes::<K, V>();
    if len == 0 {
        node_b
    } else {
        let next_extra = btree_extra_node_overhead::<K, V>(len.saturating_add(1));
        let cur_extra = btree_extra_node_overhead::<K, V>(len);
        next_extra
            .saturating_sub(cur_extra)
            .max(node_b.saturating_mul(2))
    }
}

impl EntityMarkovState {
    /// Strict `O(1)` incrementally maintained heap-byte accounting (`Fable P1-8`, `P2-10`,
    /// zero map traversal on any learned Markov event!).
    #[inline]
    fn heap_bytes(&self) -> usize {
        let last_b = self.last_op.as_ref().map_or(0, LastOpMark::heap_bytes);
        std::mem::size_of::<Self>()
            + last_b
            + self.bigram_str_bytes
            + hashbrown_table_bytes::<(String, String), (u64, u64)>(self.bigrams.capacity())
            + self.ft_str_bytes
            + hashbrown_table_bytes::<String, u64>(self.from_totals.capacity())
            + self.unary_str_bytes
            + hashbrown_table_bytes::<String, u64>(self.unary.capacity())
            + self.cooldown_str_bytes
            + self.cooldowns.capacity() * std::mem::size_of::<(String, String, i64)>()
    }

    #[cfg(test)]
    fn compute_heap_bytes(&self) -> usize {
        let last_b = self.last_op.as_ref().map_or(0, LastOpMark::heap_bytes);
        let bg_str_b: usize = self
            .bigrams
            .keys()
            .map(|(p, c)| p.capacity() + c.capacity())
            .sum();
        let bg_table_b =
            hashbrown_table_bytes::<(String, String), (u64, u64)>(self.bigrams.capacity());
        let ft_str_b: usize = self.from_totals.keys().map(String::capacity).sum();
        let ft_table_b = hashbrown_table_bytes::<String, u64>(self.from_totals.capacity());
        let un_str_b: usize = self.unary.keys().map(String::capacity).sum();
        let un_table_b = hashbrown_table_bytes::<String, u64>(self.unary.capacity());
        let cd_b: usize = self
            .cooldowns
            .iter()
            .map(|(p, c, _)| p.capacity() + c.capacity())
            .sum::<usize>()
            + self.cooldowns.capacity() * std::mem::size_of::<(String, String, i64)>();
        std::mem::size_of::<Self>()
            + last_b
            + bg_str_b
            + bg_table_b
            + ft_str_b
            + ft_table_b
            + un_str_b
            + un_table_b
            + cd_b
    }

    fn to_checkpoint(&self) -> EntityMarkovCheckpoint {
        let mut bigrams: Vec<(String, String, u64, u64)> = self
            .bigrams
            .iter()
            .map(|((p, c), (cnt, seq))| (p.clone(), c.clone(), *cnt, *seq))
            .collect();
        bigrams.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        bigrams.truncate(OP_MARKOV_MAX_BIGRAMS_PER_ENTITY);

        let mut unary: Vec<(String, u64)> =
            self.unary.iter().map(|(o, cnt)| (o.clone(), *cnt)).collect();
        unary.sort_by(|a, b| a.0.cmp(&b.0));
        unary.truncate(OP_MARKOV_MAX_BIGRAMS_PER_ENTITY);

        EntityMarkovCheckpoint {
            last_op: self.last_op.clone(),
            bigrams,
            unary,
            total_transitions: self.total_transitions,
            total_ops: self.total_ops,
            last_access_seq: self.last_access_seq,
            cooldowns: self.cooldowns.clone(),
        }
    }

    /// Budget-aware, frequency/recency-prioritized incremental reconstruction
    /// (`Fable P1-8`, `P2-38`):
    /// - Sorts transitions, unary counts, and cooldowns IN-PLACE (zero heap alloc) by
    ///   frequency/recency descending with deterministic lexical tie-breaking.
    /// - Checks remaining byte budget INCLUDING full transient rehash/realloc double-tables
    ///   and uses zero-allocation borrowed `StrPairKey` lookups BEFORE allocating or
    ///   inserting any entry!
    fn from_checkpoint_with_budget(
        mut ckpt: EntityMarkovCheckpoint,
        max_bytes: usize,
    ) -> Option<Self> {
        let last_b = ckpt.last_op.as_ref().map_or(0, LastOpMark::heap_bytes);
        let base_bytes = std::mem::size_of::<Self>().saturating_add(last_b);
        if base_bytes > max_bytes {
            return None;
        }

        // P2-38: Prioritize hottest/freshest entries in-place (ZERO heap allocation!).
        ckpt.bigrams.sort_unstable_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        ckpt.unary
            .sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ckpt.cooldowns.sort_unstable_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut st = Self {
            last_op: ckpt.last_op,
            bigrams: HashMap::new(),
            from_totals: HashMap::new(),
            unary: HashMap::new(),
            total_transitions: ckpt.total_transitions,
            total_ops: ckpt.total_ops,
            last_access_seq: ckpt.last_access_seq,
            cooldowns: Vec::new(),
            bigram_str_bytes: 0,
            ft_str_bytes: 0,
            unary_str_bytes: 0,
            cooldown_str_bytes: 0,
        };

        for (p, c, cnt, seq) in ckpt
            .bigrams
            .into_iter()
            .take(OP_MARKOV_MAX_BIGRAMS_PER_ENTITY)
        {
            if st
                .bigrams
                .contains_key(&(p.as_str(), c.as_str()) as &dyn StrPairKey)
            {
                continue;
            }
            let cur = st.heap_bytes();
            let bg_peak = hashmap_insert_transient_bytes::<(String, String), (u64, u64)>(
                st.bigrams.len(),
                st.bigrams.capacity(),
            );
            let need_new_ft = !st.from_totals.contains_key(p.as_str());
            let ft_peak = if need_new_ft {
                hashmap_insert_transient_bytes::<String, u64>(
                    st.from_totals.len(),
                    st.from_totals.capacity(),
                )
            } else {
                0
            };
            let str_add = p
                .capacity()
                .saturating_add(c.capacity())
                .saturating_add(if need_new_ft { p.len() } else { 0 });
            if cur
                .saturating_add(bg_peak)
                .saturating_add(ft_peak)
                .saturating_add(str_add)
                > max_bytes
            {
                continue;
            }
            if let Some(ft) = st.from_totals.get_mut(p.as_str()) {
                *ft = ft.saturating_add(cnt);
            } else {
                let pk = p.clone();
                st.ft_str_bytes = st.ft_str_bytes.saturating_add(pk.capacity());
                st.from_totals.insert(pk, cnt);
            }
            st.bigram_str_bytes = st.bigram_str_bytes.saturating_add(p.capacity() + c.capacity());
            st.bigrams.insert((p, c), (cnt, seq));
        }

        for (o, cnt) in ckpt
            .unary
            .into_iter()
            .take(OP_MARKOV_MAX_BIGRAMS_PER_ENTITY)
        {
            if st.unary.contains_key(o.as_str()) {
                continue;
            }
            let cur = st.heap_bytes();
            let un_peak = hashmap_insert_transient_bytes::<String, u64>(
                st.unary.len(),
                st.unary.capacity(),
            );
            if cur.saturating_add(un_peak).saturating_add(o.capacity()) > max_bytes {
                continue;
            }
            st.unary_str_bytes = st.unary_str_bytes.saturating_add(o.capacity());
            st.unary.insert(o, cnt);
        }

        for (p, c, ts) in ckpt
            .cooldowns
            .into_iter()
            .take(MAX_COOLDOWNS_PER_MARKOV_ENTITY)
        {
            let cur = st.heap_bytes();
            let cd_peak = vec_push_transient_bytes::<(String, String, i64)>(
                st.cooldowns.len(),
                st.cooldowns.capacity(),
            );
            if cur
                .saturating_add(cd_peak)
                .saturating_add(p.capacity())
                .saturating_add(c.capacity())
                > max_bytes
            {
                continue;
            }
            st.cooldown_str_bytes = st
                .cooldown_str_bytes
                .saturating_add(p.capacity() + c.capacity());
            st.cooldowns.push((p, c, ts));
        }

        Some(st)
    }
}

/// Source-isolated sequence state for one `(tenant_hash, source_name)` partition.
///
/// Structurally guarantees that denied or quarantined sources can NEVER cross-pollinate
/// probe windows, `last_op` chains, or Markov priors of another source.
/// Maintains exact `O(1)` incremental heap-byte accounting (`Fable P1-8`, `P1-10`).
#[derive(Debug, Clone, Default)]
struct PartitionOpSeqState {
    probe_entities: BTreeMap<String, EntityProbeState>,
    markov_entities: BTreeMap<String, EntityMarkovState>,
    part_bigrams: HashMap<(String, String), (u64, u64)>,
    part_from_totals: HashMap<String, u64>,
    part_unary: HashMap<String, u64>,
    part_total_transitions: u64,
    part_total_ops: u64,
    last_access_seq: u64,
    probe_bytes: usize,
    markov_bytes: usize,
    part_bigram_str_bytes: usize,
    part_ft_str_bytes: usize,
    part_unary_str_bytes: usize,
    #[cfg(test)]
    subject_unary_evictions: u64,
    #[cfg(test)]
    subject_bigram_evictions: u64,
    #[cfg(test)]
    partition_unary_evictions: u64,
    #[cfg(test)]
    partition_bigram_evictions: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
struct PartitionOpSeqCheckpoint {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    probe_entities: Vec<(String, EntityProbeState)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    markov_entities: Vec<(String, EntityMarkovCheckpoint)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    part_bigrams: Vec<(String, String, u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    part_unary: Vec<(String, u64)>,
    #[serde(default)]
    part_total_transitions: u64,
    #[serde(default)]
    part_total_ops: u64,
    #[serde(default)]
    last_access_seq: u64,
}

struct ProbeEntityEntrySeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for ProbeEntityEntrySeed<'_> {
    type Value = (String, EntityProbeState);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, EntityProbeState);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "probe entity tuple (subject, state)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let subj = seq
                    .next_element_seed(BudgetStrSeed::<256>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let st = seq
                    .next_element_seed(EntityProbeStateSeed(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok((subj, st))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct MarkovEntityEntrySeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for MarkovEntityEntrySeed<'_> {
    type Value = (String, EntityMarkovCheckpoint);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = (String, EntityMarkovCheckpoint);
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "markov entity tuple (subject, state)")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let subj = seq
                    .next_element_seed(BudgetStrSeed::<256>(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let st = seq
                    .next_element_seed(EntityMarkovCheckpointSeed(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok((subj, st))
            }
        }
        deserializer.deserialize_seq(V(self.0))
    }
}

struct PartitionOpSeqCheckpointSeed<'a>(&'a mut DecodeBudget);
impl<'de> DeserializeSeed<'de> for PartitionOpSeqCheckpointSeed<'_> {
    type Value = PartitionOpSeqCheckpoint;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut DecodeBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = PartitionOpSeqCheckpoint;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "PartitionOpSeqCheckpoint map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                self.0.charge(CHARGE_PART_MAP)?;
                let mut probe_entities = Vec::new();
                let mut markov_entities = Vec::new();
                let mut part_bigrams = Vec::new();
                let mut part_unary = Vec::new();
                let mut part_total_transitions = 0u64;
                let mut part_total_ops = 0u64;
                let mut last_access_seq = 0u64;
                #[derive(Copy, Clone)]
                enum Field {
                    ProbeEntities,
                    MarkovEntities,
                    PartBigrams,
                    PartUnary,
                    PartTotalTransitions,
                    PartTotalOps,
                    LastAccessSeq,
                    Unknown,
                }
                while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                    "probe_entities" => Field::ProbeEntities,
                    "markov_entities" => Field::MarkovEntities,
                    "part_bigrams" => Field::PartBigrams,
                    "part_unary" => Field::PartUnary,
                    "part_total_transitions" => Field::PartTotalTransitions,
                    "part_total_ops" => Field::PartTotalOps,
                    "last_access_seq" => Field::LastAccessSeq,
                    _ => Field::Unknown,
                }))? {
                    match field {
                        Field::ProbeEntities => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, EntityProbeState)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, EntityProbeState)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded probe_entities")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(ProbeEntityEntrySeed(self.0))? {
                                                if out.len() >= OP_SEQ_MAX_ENTITIES_PER_PARTITION {
                                                    return Err(de::Error::custom("probe_entities exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            probe_entities = map.next_value_seed(S(self.0))?;
                        }
                        Field::MarkovEntities => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, EntityMarkovCheckpoint)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, EntityMarkovCheckpoint)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded markov_entities")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(MarkovEntityEntrySeed(self.0))? {
                                                if out.len() >= OP_SEQ_MAX_ENTITIES_PER_PARTITION {
                                                    return Err(de::Error::custom("markov_entities exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            markov_entities = map.next_value_seed(S(self.0))?;
                        }
                        Field::PartBigrams => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, String, u64, u64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, String, u64, u64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded part_bigrams")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(BigramTupleSeed(self.0))? {
                                                if out.len() >= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION {
                                                    return Err(de::Error::custom("part_bigrams exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            part_bigrams = map.next_value_seed(S(self.0))?;
                        }
                        Field::PartUnary => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(String, u64)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(String, u64)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded part_unary")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(UnaryTupleSeed(self.0))? {
                                                if out.len() >= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION {
                                                    return Err(de::Error::custom("part_unary exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            part_unary = map.next_value_seed(S(self.0))?;
                        }
                        Field::PartTotalTransitions => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            part_total_transitions = map.next_value()?;
                        }
                        Field::PartTotalOps => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            part_total_ops = map.next_value()?;
                        }
                        Field::LastAccessSeq => {
                            self.0.charge(CHARGE_SCALAR_FIELD)?;
                            last_access_seq = map.next_value()?;
                        }
                        Field::Unknown => {
                            map.next_value_seed(BoundedSkipSeed {
                                budget: self.0,
                                depth: 0,
                            })?;
                        }
                    }
                }
                Ok(PartitionOpSeqCheckpoint {
                    probe_entities,
                    markov_entities,
                    part_bigrams,
                    part_unary,
                    part_total_transitions,
                    part_total_ops,
                    last_access_seq,
                })
            }
        }
        deserializer.deserialize_map(V(self.0))
    }
}

/// Amortized batch eviction for unary count maps (`O(1)` amortized per insert at saturation).
fn evict_unary_batch(
    map: &mut HashMap<String, u64>,
    str_bytes_tracker: Option<&mut usize>,
    cap: usize,
) {
    if map.is_empty() {
        return;
    }
    let batch = (cap / 16).max(1).min(map.len());
    let mut ranked: Vec<(u64, String)> = map.iter().map(|(k, &c)| (c, k.clone())).collect();
    if batch < ranked.len() {
        ranked.select_nth_unstable_by(batch, |(ca, ka), (cb, kb)| {
            ca.cmp(cb).then_with(|| ka.cmp(kb))
        });
        ranked.truncate(batch);
    }
    let mut removed_str_bytes = 0usize;
    for (_, victim) in ranked {
        if let Some((stored_k, _)) = map.remove_entry(&victim) {
            removed_str_bytes = removed_str_bytes.saturating_add(stored_k.capacity());
        }
    }
    if let Some(tracker) = str_bytes_tracker {
        *tracker = tracker.saturating_sub(removed_str_bytes);
    }
}

impl PartitionOpSeqState {
    /// Strict `O(1)` incremental heap-byte accounting including exact conservative
    /// `hashbrown` table footprints and `BTreeMap` node overheads (`Fable P1-8`).
    #[inline]
    fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.probe_bytes
            + btree_extra_node_overhead::<String, EntityProbeState>(self.probe_entities.len())
            + self.markov_bytes
            + btree_extra_node_overhead::<String, EntityMarkovState>(self.markov_entities.len())
            + self.part_bigram_str_bytes
            + hashbrown_table_bytes::<(String, String), (u64, u64)>(self.part_bigrams.capacity())
            + self.part_ft_str_bytes
            + hashbrown_table_bytes::<String, u64>(self.part_from_totals.capacity())
            + self.part_unary_str_bytes
            + hashbrown_table_bytes::<String, u64>(self.part_unary.capacity())
    }

    #[cfg(test)]
    fn recompute_exact_heap_bytes(&self) -> usize {
        let probe_b: usize = self
            .probe_entities
            .iter()
            .map(|(k, v)| k.capacity() + v.heap_bytes() + 32)
            .sum();
        let markov_b: usize = self
            .markov_entities
            .iter()
            .map(|(k, v)| k.capacity() + v.compute_heap_bytes() + 32)
            .sum();
        let bg_str_b: usize = self
            .part_bigrams
            .keys()
            .map(|(p, c)| p.capacity() + c.capacity())
            .sum();
        let bg_table_b =
            hashbrown_table_bytes::<(String, String), (u64, u64)>(self.part_bigrams.capacity());
        let ft_str_b: usize = self.part_from_totals.keys().map(String::capacity).sum();
        let ft_table_b = hashbrown_table_bytes::<String, u64>(self.part_from_totals.capacity());
        let un_str_b: usize = self.part_unary.keys().map(String::capacity).sum();
        let un_table_b = hashbrown_table_bytes::<String, u64>(self.part_unary.capacity());
        std::mem::size_of::<Self>()
            + probe_b
            + btree_extra_node_overhead::<String, EntityProbeState>(self.probe_entities.len())
            + markov_b
            + btree_extra_node_overhead::<String, EntityMarkovState>(self.markov_entities.len())
            + bg_str_b
            + bg_table_b
            + ft_str_b
            + ft_table_b
            + un_str_b
            + un_table_b
    }

    fn evict_probe_entities_batch(&mut self, cap: usize) {
        if self.probe_entities.is_empty() {
            return;
        }
        let batch = (cap / 16).max(1).min(self.probe_entities.len());
        let mut ranked: Vec<(u64, String)> = self
            .probe_entities
            .iter()
            .map(|(k, s)| (s.last_access_seq, k.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(sa, ka), (sb, kb)| {
                sa.cmp(sb).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            if let Some((stored_k, st)) = self.probe_entities.remove_entry(&victim) {
                self.probe_bytes = self
                    .probe_bytes
                    .saturating_sub(stored_k.capacity() + st.heap_bytes() + 32);
            }
        }
    }

    fn evict_markov_entities_batch(&mut self, cap: usize) {
        if self.markov_entities.is_empty() {
            return;
        }
        let batch = (cap / 16).max(1).min(self.markov_entities.len());
        let mut ranked: Vec<(u64, String)> = self
            .markov_entities
            .iter()
            .map(|(k, s)| (s.last_access_seq, k.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(sa, ka), (sb, kb)| {
                sa.cmp(sb).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            if let Some((stored_k, st)) = self.markov_entities.remove_entry(&victim) {
                self.markov_bytes = self
                    .markov_bytes
                    .saturating_sub(stored_k.capacity() + st.heap_bytes() + 32);
            }
        }
    }

    fn evict_part_bigrams_batch(&mut self, cap: usize) {
        if self.part_bigrams.is_empty() {
            return;
        }
        let batch = (cap / 16).max(1).min(self.part_bigrams.len());
        let mut ranked: Vec<((u64, u64), (String, String))> = self
            .part_bigrams
            .iter()
            .map(|(k, (cnt, s))| (((*cnt).min(16), *s), k.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by(batch, |(pa, ka), (pb, kb)| {
                pa.cmp(pb).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(batch);
        }
        for (_, victim) in ranked {
            if let Some(((sp, sc), (cnt, _))) = self.part_bigrams.remove_entry(&victim) {
                self.part_bigram_str_bytes = self
                    .part_bigram_str_bytes
                    .saturating_sub(sp.capacity() + sc.capacity());
                let remove_ft = if let Some(ft) = self.part_from_totals.get_mut(&sp) {
                    *ft = ft.saturating_sub(cnt);
                    *ft == 0
                } else {
                    false
                };
                if remove_ft {
                    if let Some((stored_ft, _)) = self.part_from_totals.remove_entry(&sp) {
                        self.part_ft_str_bytes =
                            self.part_ft_str_bytes.saturating_sub(stored_ft.capacity());
                    }
                }
            }
        }
    }

    fn trim_for_ram_pressure(&mut self) -> bool {
        if !self.markov_entities.is_empty() {
            let cap = self.markov_entities.len().max(16);
            self.evict_markov_entities_batch(cap);
            return true;
        }
        if !self.probe_entities.is_empty() {
            let cap = self.probe_entities.len().max(16);
            self.evict_probe_entities_batch(cap);
            return true;
        }
        if !self.part_bigrams.is_empty() {
            let cap = self.part_bigrams.len().max(16);
            self.evict_part_bigrams_batch(cap);
            if self.part_bigrams.len() * 2 < self.part_bigrams.capacity() {
                self.part_bigrams.shrink_to_fit();
            }
            if self.part_from_totals.len() * 2 < self.part_from_totals.capacity() {
                self.part_from_totals.shrink_to_fit();
            }
            return true;
        }
        if !self.part_unary.is_empty() {
            let cap = self.part_unary.len().max(16);
            evict_unary_batch(&mut self.part_unary, Some(&mut self.part_unary_str_bytes), cap);
            if self.part_unary.len() * 2 < self.part_unary.capacity() {
                self.part_unary.shrink_to_fit();
            }
            return true;
        }
        false
    }

    fn is_completely_empty(&self) -> bool {
        self.probe_entities.is_empty()
            && self.markov_entities.is_empty()
            && self.part_bigrams.is_empty()
            && self.part_unary.is_empty()
    }

    /// Construct a bounded [`PartitionOpSeqCheckpoint`] WITHOUT cloning entries
    /// that exceed `max_decode_charge` (`Fable P1-8`, `P1-29`), prioritizing freshest
    /// entities and hottest/freshest bigrams, then sorting deterministically by key.
    fn to_checkpoint_with_budget(
        &self,
        src: &str,
        max_decode_charge: usize,
    ) -> Option<PartitionOpSeqCheckpoint> {
        let base = CHARGE_PART_TUPLE + charge_str_bytes(src) + CHARGE_PART_MAP + (3 * CHARGE_SCALAR_FIELD);
        if base > max_decode_charge {
            return None;
        }
        let mut rem = max_decode_charge - base;

        // 1. Select freshest probe entities within decode budget BEFORE cloning.
        let mut probe_refs: Vec<(&String, &EntityProbeState)> =
            self.probe_entities.iter().collect();
        probe_refs.sort_by(|a, b| b.1.last_access_seq.cmp(&a.1.last_access_seq).then_with(|| a.0.cmp(b.0)));
        let mut probe_entities = Vec::new();
        for (k, v) in probe_refs.into_iter().take(OP_SEQ_MAX_ENTITIES_PER_PARTITION) {
            let cost = charge_probe_entry(k, v);
            if cost <= rem {
                rem -= cost;
                probe_entities.push((k.clone(), v.clone()));
            }
        }
        probe_entities.sort_by(|a, b| a.0.cmp(&b.0));

        // 2. Select freshest markov entities within decode budget BEFORE cloning.
        let mut markov_refs: Vec<(&String, &EntityMarkovState)> =
            self.markov_entities.iter().collect();
        markov_refs.sort_by(|a, b| b.1.last_access_seq.cmp(&a.1.last_access_seq).then_with(|| a.0.cmp(b.0)));
        let mut markov_entities = Vec::new();
        for (k, v) in markov_refs.into_iter().take(OP_SEQ_MAX_ENTITIES_PER_PARTITION) {
            let cost = charge_markov_live_entry(k, v);
            if cost <= rem {
                rem -= cost;
                markov_entities.push((k.clone(), v.to_checkpoint()));
            }
        }
        markov_entities.sort_by(|a, b| a.0.cmp(&b.0));

        // 3. Select freshest/hottest partition bigrams within remaining decode budget.
        let mut bg_refs: Vec<(&(String, String), &(u64, u64))> = self.part_bigrams.iter().collect();
        bg_refs.sort_by(|a, b| {
            b.1 .1
                .cmp(&a.1 .1)
                .then_with(|| b.1 .0.cmp(&a.1 .0))
                .then_with(|| a.0.cmp(b.0))
        });
        let mut part_bigrams = Vec::new();
        for ((p, c), &(cnt, seq)) in bg_refs.into_iter().take(OP_MARKOV_MAX_BIGRAMS_PER_PARTITION) {
            let cost = CHARGE_BIGRAM_TUPLE + charge_str_bytes(p) + charge_str_bytes(c);
            if cost <= rem {
                rem -= cost;
                part_bigrams.push((p.clone(), c.clone(), cnt, seq));
            }
        }
        part_bigrams.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // 4. Select hottest partition unary entries within remaining decode budget.
        let mut un_refs: Vec<(&String, &u64)> = self.part_unary.iter().collect();
        un_refs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let mut part_unary = Vec::new();
        for (o, &cnt) in un_refs.into_iter().take(OP_MARKOV_MAX_BIGRAMS_PER_PARTITION) {
            let cost = CHARGE_UNARY_TUPLE + charge_str_bytes(o);
            if cost <= rem {
                rem -= cost;
                part_unary.push((o.clone(), cnt));
            }
        }
        part_unary.sort_by(|a, b| a.0.cmp(&b.0));

        Some(PartitionOpSeqCheckpoint {
            probe_entities,
            markov_entities,
            part_bigrams,
            part_unary,
            part_total_transitions: self.part_total_transitions,
            part_total_ops: self.part_total_ops,
            last_access_seq: self.last_access_seq,
        })
    }

    /// Budget-aware, recency/frequency-prioritized incremental partition reconstruction
    /// (`Fable P1-8`, `P2-38`):
    /// - Consumes `ckpt` by value, moving owned strings without duplication and sorting
    ///   all vectors IN-PLACE (zero heap allocation!) so freshest entities and hottest
    ///   transitions always survive tight RAM budgets ahead of stale early-alphabet entries.
    /// - Accounts for full transient `HashMap` rehash double-tables and `BTreeMap` node
    ///   splits BEFORE every insertion, and never calls `shrink_to_fit()` before budget
    ///   checks, guaranteeing actual live peak allocation stays strictly `<= max_bytes`.
    fn from_checkpoint_with_budget(
        mut ckpt: PartitionOpSeqCheckpoint,
        max_bytes: usize,
    ) -> Self {
        let mut part = Self {
            probe_entities: BTreeMap::new(),
            markov_entities: BTreeMap::new(),
            part_bigrams: HashMap::new(),
            part_from_totals: HashMap::new(),
            part_unary: HashMap::new(),
            part_total_transitions: ckpt.part_total_transitions,
            part_total_ops: ckpt.part_total_ops,
            last_access_seq: ckpt.last_access_seq,
            probe_bytes: 0,
            markov_bytes: 0,
            part_bigram_str_bytes: 0,
            part_ft_str_bytes: 0,
            part_unary_str_bytes: 0,
            #[cfg(test)]
            subject_unary_evictions: 0,
            #[cfg(test)]
            subject_bigram_evictions: 0,
            #[cfg(test)]
            partition_unary_evictions: 0,
            #[cfg(test)]
            partition_bigram_evictions: 0,
        };
        if part.heap_bytes() > max_bytes {
            return part;
        }

        // P2-38: Deterministic recency & frequency priority IN-PLACE (ZERO heap alloc!).
        ckpt.part_bigrams.sort_unstable_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        ckpt.part_unary
            .sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ckpt.probe_entities.sort_unstable_by(|a, b| {
            b.1.last_access_seq
                .cmp(&a.1.last_access_seq)
                .then_with(|| b.1.max_event_time_ms.cmp(&a.1.max_event_time_ms))
                .then_with(|| a.0.cmp(&b.0))
        });
        ckpt.markov_entities.sort_unstable_by(|a, b| {
            b.1.last_access_seq
                .cmp(&a.1.last_access_seq)
                .then_with(|| b.1.total_ops.cmp(&a.1.total_ops))
                .then_with(|| a.0.cmp(&b.0))
        });

        let has_entities = !ckpt.probe_entities.is_empty() || !ckpt.markov_entities.is_empty();
        // Reserve a bounded slice for hottest shared partition priors when entities also exist
        // so entities never starve partition bigrams (and vice versa) under tight budgets.
        let part_bg_cap = if has_entities {
            max_bytes.saturating_mul(35) / 100
        } else {
            max_bytes
        };
        let part_un_cap = if has_entities {
            max_bytes.saturating_mul(45) / 100
        } else {
            max_bytes
        };

        for (p, c, cnt, seq) in ckpt
            .part_bigrams
            .into_iter()
            .take(OP_MARKOV_MAX_BIGRAMS_PER_PARTITION)
        {
            if part
                .part_bigrams
                .contains_key(&(p.as_str(), c.as_str()) as &dyn StrPairKey)
            {
                continue;
            }
            let cur = part.heap_bytes();
            let bg_peak = hashmap_insert_transient_bytes::<(String, String), (u64, u64)>(
                part.part_bigrams.len(),
                part.part_bigrams.capacity(),
            );
            let need_new_ft = !part.part_from_totals.contains_key(p.as_str());
            let ft_peak = if need_new_ft {
                hashmap_insert_transient_bytes::<String, u64>(
                    part.part_from_totals.len(),
                    part.part_from_totals.capacity(),
                )
            } else {
                0
            };
            let str_add = p
                .capacity()
                .saturating_add(c.capacity())
                .saturating_add(if need_new_ft { p.len() } else { 0 });
            if cur
                .saturating_add(bg_peak)
                .saturating_add(ft_peak)
                .saturating_add(str_add)
                > part_bg_cap
            {
                continue;
            }
            if let Some(ft) = part.part_from_totals.get_mut(p.as_str()) {
                *ft = ft.saturating_add(cnt);
            } else {
                let p_key = p.clone();
                part.part_ft_str_bytes = part.part_ft_str_bytes.saturating_add(p_key.capacity());
                part.part_from_totals.insert(p_key, cnt);
            }
            part.part_bigram_str_bytes = part
                .part_bigram_str_bytes
                .saturating_add(p.capacity() + c.capacity());
            part.part_bigrams.insert((p, c), (cnt, seq));
        }

        for (o, cnt) in ckpt
            .part_unary
            .into_iter()
            .take(OP_MARKOV_MAX_BIGRAMS_PER_PARTITION)
        {
            if part.part_unary.contains_key(o.as_str()) {
                continue;
            }
            let cur = part.heap_bytes();
            let un_peak = hashmap_insert_transient_bytes::<String, u64>(
                part.part_unary.len(),
                part.part_unary.capacity(),
            );
            if cur.saturating_add(un_peak).saturating_add(o.capacity()) > part_un_cap {
                continue;
            }
            part.part_unary_str_bytes = part.part_unary_str_bytes.saturating_add(o.capacity());
            part.part_unary.insert(o, cnt);
        }

        for (subj, mut st) in ckpt
            .probe_entities
            .into_iter()
            .take(OP_SEQ_MAX_ENTITIES_PER_PARTITION)
        {
            if part.probe_entities.contains_key(subj.as_str()) {
                continue;
            }
            // Truncate in place WITHOUT `shrink_to_fit()` so we never allocate a transient copy!
            st.denied_ops.truncate(OP_PROBE_MAX_OPS_PER_ENTITY);
            st.cooldowns.truncate(MAX_COOLDOWNS_PER_PROBE_ENTITY);
            let entry_b = subj.capacity().saturating_add(st.heap_bytes()).saturating_add(32);
            let btree_peak =
                btree_insert_transient_bytes::<String, EntityProbeState>(part.probe_entities.len());
            if part
                .heap_bytes()
                .saturating_add(entry_b)
                .saturating_add(btree_peak)
                > max_bytes
            {
                continue;
            }
            part.probe_bytes = part.probe_bytes.saturating_add(entry_b);
            part.probe_entities.insert(subj, st);
        }

        for (subj, st_ckpt) in ckpt
            .markov_entities
            .into_iter()
            .take(OP_SEQ_MAX_ENTITIES_PER_PARTITION)
        {
            if part.markov_entities.contains_key(subj.as_str()) {
                continue;
            }
            let overhead = subj.capacity().saturating_add(32);
            let btree_peak = btree_insert_transient_bytes::<String, EntityMarkovState>(
                part.markov_entities.len(),
            );
            let reserved = part
                .heap_bytes()
                .saturating_add(overhead)
                .saturating_add(btree_peak);
            if reserved >= max_bytes {
                continue;
            }
            let rem = max_bytes.saturating_sub(reserved);
            let Some(st) = EntityMarkovState::from_checkpoint_with_budget(st_ckpt, rem) else {
                continue;
            };
            let entry_b = overhead.saturating_add(st.heap_bytes());
            if part
                .heap_bytes()
                .saturating_add(entry_b)
                .saturating_add(btree_peak)
                > max_bytes
            {
                continue;
            }
            part.markov_bytes = part.markov_bytes.saturating_add(entry_b);
            part.markov_entities.insert(subj, st);
        }

        part
    }
}

impl PartitionOpSeqCheckpoint {
    #[inline]
    fn total_items(&self) -> usize {
        self.markov_entities.len()
            + self.probe_entities.len()
            + self.part_bigrams.len()
            + self.part_unary.len()
    }

    /// Deterministically shrink the checkpoint by one halving step, returning `true`
    /// iff `self.total_items()` strictly decreased (guarantees loop termination!).
    fn shrink_one_step(&mut self) -> bool {
        let before = self.total_items();
        if before == 0 {
            return false;
        }
        if !self.markov_entities.is_empty() {
            self.markov_entities.sort_by(|a, b| {
                b.1.last_access_seq
                    .cmp(&a.1.last_access_seq)
                    .then_with(|| a.0.cmp(&b.0))
            });
            self.markov_entities.truncate(self.markov_entities.len() / 2);
            self.markov_entities.sort_by(|a, b| a.0.cmp(&b.0));
        } else if !self.probe_entities.is_empty() {
            self.probe_entities.sort_by(|a, b| {
                b.1.last_access_seq
                    .cmp(&a.1.last_access_seq)
                    .then_with(|| a.0.cmp(&b.0))
            });
            self.probe_entities.truncate(self.probe_entities.len() / 2);
            self.probe_entities.sort_by(|a, b| a.0.cmp(&b.0));
        } else if !self.part_bigrams.is_empty() {
            self.part_bigrams.sort_by(|a, b| {
                b.3.cmp(&a.3)
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.1.cmp(&b.1))
            });
            self.part_bigrams.truncate(self.part_bigrams.len() / 2);
            self.part_bigrams
                .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        } else if !self.part_unary.is_empty() {
            self.part_unary
                .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            self.part_unary.truncate(self.part_unary.len() / 2);
            self.part_unary.sort_by(|a, b| a.0.cmp(&b.0));
        }
        debug_assert!(self.total_items() < before);
        self.total_items() < before
    }
}

/// Trim a single `(tenant_hash, src, PartitionOpSeqCheckpoint)` tuple deterministically
/// until BOTH its **exact** JSON-encoded length (measured via zero-alloc [`CountingWriter`],
/// including all JSON escaping) AND its **exact** decoder charge fit inside
/// `(max_encoded_bytes, max_decode_charge)`. Provably terminates (`Fable P1-28`, `P1-29`):
/// every iteration strictly decreases `ckpt.total_items()` or returns `None`.
fn trim_partition_checkpoint_exact(
    th: u64,
    src: &str,
    ckpt: &mut PartitionOpSeqCheckpoint,
    max_encoded_bytes: usize,
    max_decode_charge: usize,
) -> Option<(usize, usize)> {
    loop {
        let enc = encoded_json_len(&(th, src, &*ckpt))?.saturating_add(1);
        let dec = charge_partition_checkpoint(src, ckpt);
        if enc <= max_encoded_bytes && dec <= max_decode_charge {
            return Some((enc, dec));
        }
        if !ckpt.shrink_one_step() {
            return None;
        }
    }
}

/// Compact JSON-safe, streaming-bounded serializable checkpoint payload for
/// [`OpSequenceReducerState`].
///
/// Deserializing this struct enforces BOTH per-element string/sequence bounds AND
/// a hard cumulative 4 MiB byte budget (`OP_SEQ_MAX_CHECKPOINT_BYTES`) DURING
/// streaming JSON parsing (`Fable P1-9`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct OpSequenceCheckpointState {
    #[serde(default)]
    partitions: Vec<(u64, String, PartitionOpSeqCheckpoint)>,
    #[serde(default)]
    access_seq: u64,
}

impl<'de> Deserialize<'de> for OpSequenceCheckpointState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PartitionTupleSeed<'a>(&'a mut DecodeBudget);
        impl<'de> DeserializeSeed<'de> for PartitionTupleSeed<'_> {
            type Value = (u64, String, PartitionOpSeqCheckpoint);
            fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                struct V<'b>(&'b mut DecodeBudget);
                impl<'de> Visitor<'de> for V<'_> {
                    type Value = (u64, String, PartitionOpSeqCheckpoint);
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "partition tuple (tenant_hash, source_name, state)")
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                        self.0.charge(24)?;
                        let th = seq
                            .next_element::<u64>()?
                            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let src = seq
                            .next_element_seed(BudgetStrictSourceSeed(self.0))?
                            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                        let st = seq
                            .next_element_seed(PartitionOpSeqCheckpointSeed(self.0))?
                            .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                        Ok((th, src, st))
                    }
                }
                d.deserialize_seq(V(self.0))
            }
        }

        struct RootV;
        impl<'de> Visitor<'de> for RootV {
            type Value = OpSequenceCheckpointState;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "OpSequenceCheckpointState map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut budget = DecodeBudget::new(OP_SEQ_MAX_CHECKPOINT_BYTES);
                budget.charge(CHARGE_ROOT_MAP)?;
                let mut partitions = Vec::new();
                let mut access_seq = 0u64;
                #[derive(Copy, Clone)]
                enum Field {
                    Partitions,
                    AccessSeq,
                    Unknown,
                }
                while let Some(field) = map.next_key_seed(BoundedFieldKeySeed(|k| match k {
                    "partitions" => Field::Partitions,
                    "access_seq" => Field::AccessSeq,
                    _ => Field::Unknown,
                }))? {
                    match field {
                        Field::Partitions => {
                            struct S<'b>(&'b mut DecodeBudget);
                            impl<'de> DeserializeSeed<'de> for S<'_> {
                                type Value = Vec<(u64, String, PartitionOpSeqCheckpoint)>;
                                fn deserialize<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                                    struct SV<'c>(&'c mut DecodeBudget);
                                    impl<'de> Visitor<'de> for SV<'_> {
                                        type Value = Vec<(u64, String, PartitionOpSeqCheckpoint)>;
                                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                                            write!(f, "bounded partitions array")
                                        }
                                        fn visit_seq<A2: SeqAccess<'de>>(self, mut seq: A2) -> Result<Self::Value, A2::Error> {
                                            let mut out = Vec::new();
                                            while let Some(item) = seq.next_element_seed(PartitionTupleSeed(self.0))? {
                                                if out.len() >= OP_SEQ_MAX_PARTITIONS {
                                                    return Err(de::Error::custom("partitions exceeds max bound"));
                                                }
                                                out.push(item);
                                            }
                                            Ok(out)
                                        }
                                    }
                                    d.deserialize_seq(SV(self.0))
                                }
                            }
                            partitions = map.next_value_seed(S(&mut budget))?;
                        }
                        Field::AccessSeq => {
                            budget.charge(CHARGE_SCALAR_FIELD)?;
                            access_seq = map.next_value()?;
                        }
                        Field::Unknown => {
                            map.next_value_seed(BoundedSkipSeed {
                                budget: &mut budget,
                                depth: 0,
                            })?;
                        }
                    }
                }
                Ok(OpSequenceCheckpointState {
                    partitions,
                    access_seq,
                })
            }
        }
        deserializer.deserialize_map(RootV)
    }
}

impl OpSequenceCheckpointState {
    pub fn is_empty(&self) -> bool {
        self.partitions.is_empty()
    }
}

/// Source-isolated, memory-capped per-`(tenant, source)` reducer state powering
/// `AccessDeniedThenPrivSuccess` and `RareOpTransition` inside `BehaviorLedgerReducer`.
#[derive(Debug, Clone)]
pub struct OpSequenceReducerState {
    partitions: BTreeMap<(u64, String), PartitionOpSeqState>,
    access_seq: u64,
    max_ram_bytes: usize,
    total_partition_bytes: usize,
    #[cfg(test)]
    peak_restore_bytes: usize,
}

impl Default for OpSequenceReducerState {
    fn default() -> Self {
        Self::with_max_ram_bytes(OP_SEQ_DEFAULT_MAX_RAM_BYTES)
    }
}

impl OpSequenceReducerState {
    pub fn with_max_ram_bytes(max_ram_bytes: usize) -> Self {
        Self {
            partitions: BTreeMap::new(),
            access_seq: 0,
            max_ram_bytes: max_ram_bytes.clamp(64 * 1024, 64 * 1024 * 1024),
            total_partition_bytes: 0,
            #[cfg(test)]
            peak_restore_bytes: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.partitions.is_empty()
    }

    pub fn max_ram_bytes(&self) -> usize {
        self.max_ram_bytes
    }

    /// Strict `O(1)` incrementally maintained owned heap-byte accounting across all
    /// partitions, entities, bigrams, denominators, cooldowns, string buffers,
    /// `hashbrown` tables, and `BTreeMap` node overhead (`Fable P1-8`).
    #[inline]
    pub fn estimated_ram_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.total_partition_bytes
            + btree_extra_node_overhead::<(u64, String), PartitionOpSeqState>(self.partitions.len())
    }

    /// Read-only inspection helper: true iff `subject` is present in the restored
    /// Markov entity table for `(tenant_hash, source)`.
    pub fn has_markov_entity(&self, tenant_hash: u64, source: &str, subject: &str) -> bool {
        let Some(norm_src) = canonicalize_strict_source_name(source) else {
            return false;
        };
        self.partitions
            .get(&(tenant_hash, norm_src))
            .is_some_and(|p| p.markov_entities.contains_key(subject))
    }

    /// Read-only inspection helper: true iff `subject` is present in the restored
    /// probe window table for `(tenant_hash, source)`.
    pub fn has_probe_entity(&self, tenant_hash: u64, source: &str, subject: &str) -> bool {
        let Some(norm_src) = canonicalize_strict_source_name(source) else {
            return false;
        };
        self.partitions
            .get(&(tenant_hash, norm_src))
            .is_some_and(|p| p.probe_entities.contains_key(subject))
    }

    /// Read-only inspection helper: true iff `(prev_op, curr_op)` is present in the
    /// partition-level bigram table for `(tenant_hash, source)`.
    pub fn has_partition_bigram(
        &self,
        tenant_hash: u64,
        source: &str,
        prev_op: &str,
        curr_op: &str,
    ) -> bool {
        let Some(norm_src) = canonicalize_strict_source_name(source) else {
            return false;
        };
        self.partitions
            .get(&(tenant_hash, norm_src))
            .is_some_and(|p| {
                p.part_bigrams
                    .contains_key(&(prev_op, curr_op) as &dyn StrPairKey)
            })
    }

    #[cfg(test)]
    fn recompute_exact_ram_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .partitions
                .iter()
                .map(|((_, src), part)| src.capacity() + part.recompute_exact_heap_bytes() + 48)
                .sum::<usize>()
            + btree_extra_node_overhead::<(u64, String), PartitionOpSeqState>(self.partitions.len())
    }

    fn remove_partition_tracked(&mut self, key: &(u64, String)) {
        if let Some(((_, stored_src), part)) = self.partitions.remove_entry(key) {
            let delta = stored_src.capacity() + part.heap_bytes() + 48;
            self.total_partition_bytes = self.total_partition_bytes.saturating_sub(delta);
        }
    }

    /// Evict coldest entities/bigrams/partitions until resident RAM is GUARANTEED
    /// `<= self.max_ram_bytes` (zero artificial iteration cap, `O(1)` per-partition
    /// byte inspection; `Fable P1-8`, `P1-10`).
    pub fn enforce_ram_budget(&mut self) {
        while self.estimated_ram_bytes() > self.max_ram_bytes && !self.partitions.is_empty() {
            let target_key = self
                .partitions
                .iter()
                .max_by(|(ka, pa), (kb, pb)| {
                    pa.heap_bytes()
                        .cmp(&pb.heap_bytes())
                        .then_with(|| pb.last_access_seq.cmp(&pa.last_access_seq))
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, _)| k.clone());
            let Some(k) = target_key else {
                break;
            };
            let (trimmed, now_empty) = if let Some(part) = self.partitions.get_mut(&k) {
                let before = part.heap_bytes();
                let did_trim = part.trim_for_ram_pressure();
                let after = part.heap_bytes();
                self.total_partition_bytes = self
                    .total_partition_bytes
                    .saturating_sub(before)
                    .saturating_add(after);
                (did_trim, part.is_completely_empty())
            } else {
                (false, true)
            };
            if !trimmed || now_empty {
                self.remove_partition_tracked(&k);
            }
        }
    }

    /// Export a strictly dual-bounded, deterministic JSON-safe checkpoint payload.
    ///
    /// Guarantees BOTH:
    /// 1. `encoded_json_len(&result) <= budget` (exact serialized bytes via zero-alloc
    ///    `CountingWriter`, including all JSON escaping; `Fable P1-8`, `P1-28`).
    /// 2. `charge_root_checkpoint(&result) <= OP_SEQ_MAX_CHECKPOINT_BYTES.min(budget)`
    ///    (exact decoder-charge parity; `Fable P1-29`, EVERY exported checkpoint ALWAYS
    ///    deserializes cleanly through its own decoder!).
    /// 3. Provable termination (every retry iteration strictly decreases state size).
    pub fn to_checkpoint_bounded(&self, max_bytes: usize) -> OpSequenceCheckpointState {
        let enc_budget = max_bytes.clamp(16 * 1024, OP_SEQ_MAX_CHECKPOINT_BYTES);
        let dec_budget = enc_budget;
        let mut ordered: Vec<(&(u64, String), &PartitionOpSeqState)> =
            self.partitions.iter().collect();
        // Keep freshest partitions when checkpoint byte budget is tight, then sort
        // deterministically by key for byte-identical determinism checks!
        ordered.sort_by(|(ka, pa), (kb, pb)| {
            pb.last_access_seq
                .cmp(&pa.last_access_seq)
                .then_with(|| ka.cmp(kb))
        });

        let mut kept: Vec<(u64, String, PartitionOpSeqCheckpoint)> = Vec::new();
        let mut used_enc = 64usize;
        let mut used_dec = CHARGE_ROOT_MAP + CHARGE_SCALAR_FIELD;
        for ((th, src), st) in ordered.into_iter().take(OP_SEQ_MAX_PARTITIONS) {
            let rem_enc = enc_budget.saturating_sub(used_enc);
            let rem_dec = dec_budget.saturating_sub(used_dec);
            if rem_enc < 128 || rem_dec < 128 {
                break;
            }
            // P1-8: Pre-bound partition clone directly against `rem_dec` before constructing!
            let Some(mut ckpt_part) = st.to_checkpoint_with_budget(src, rem_dec) else {
                continue;
            };
            if let Some((enc, dec)) =
                trim_partition_checkpoint_exact(*th, src, &mut ckpt_part, rem_enc, rem_dec)
            {
                used_enc = used_enc.saturating_add(enc);
                used_dec = used_dec.saturating_add(dec);
                kept.push((*th, src.clone(), ckpt_part));
            }
        }
        kept.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut state = OpSequenceCheckpointState {
            partitions: kept,
            access_seq: self.access_seq,
        };
        // Final provably-terminating exact verification of BOTH encoded length AND decode charge.
        while !state.partitions.is_empty() {
            let actual_enc = encoded_json_len(&state).unwrap_or(usize::MAX);
            let actual_dec = charge_root_checkpoint(&state);
            if actual_enc <= enc_budget && actual_dec <= dec_budget {
                break;
            }
            if state.partitions.len() > 1 {
                if let Some((idx, _)) = state
                    .partitions
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| p.2.last_access_seq)
                {
                    state.partitions.remove(idx);
                } else {
                    state.partitions.pop();
                }
            } else {
                // Single remaining partition: strictly reduce items by one halving step,
                // or drop the partition completely if already at 0 items (provably terminates!).
                let shrunk = state.partitions[0].2.shrink_one_step();
                if !shrunk {
                    state.partitions.clear();
                    break;
                }
            }
        }
        state
    }

    pub fn to_checkpoint(&self) -> OpSequenceCheckpointState {
        self.to_checkpoint_bounded(OP_SEQ_MAX_CHECKPOINT_BYTES)
    }

    /// Restore checkpoint partitions while strictly enforcing `self.max_ram_bytes`
    /// **before and during** every collection & entity allocation (`Fable P1-8`, `P2-38`).
    ///
    /// **Memory budget contract (`Fable P1-8`):**
    /// - `self.max_ram_bytes` bounds BOTH the final resident reducer working set AND
    ///   the peak live heap allocation delta incurred during reconstruction (including
    ///   transient `HashMap` table rehashes and `BTreeMap` node splits).
    /// - The caller-owned `ckpt: OpSequenceCheckpointState` input is decoded prior to
    ///   invocation (independently bounded by [`OP_SEQ_MAX_CHECKPOINT_BYTES`] = 4 MiB)
    ///   and consumed by value here: owned `String` buffers are moved directly into
    ///   retained entries without duplication, and partitions/entities/bigrams are
    ///   prioritized in-place by recency and frequency before exhausting the budget.
    pub fn restore_from_checkpoint(&mut self, mut ckpt: OpSequenceCheckpointState) {
        self.access_seq = self.access_seq.max(ckpt.access_seq);
        // P2-38: Prioritize freshest partitions in-place (ZERO heap allocation!).
        ckpt.partitions.sort_unstable_by(|a, b| {
            b.2.last_access_seq
                .cmp(&a.2.last_access_seq)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        for (th, src, st) in ckpt.partitions.into_iter().take(OP_SEQ_MAX_PARTITIONS) {
            let Some(norm_src) = canonicalize_strict_source_name(&src) else {
                continue;
            };
            let key = (th, norm_src);
            self.remove_partition_tracked(&key);
            let key_overhead = key.1.capacity().saturating_add(48);
            let part_btree_peak = btree_insert_transient_bytes::<(u64, String), PartitionOpSeqState>(
                self.partitions.len(),
            );
            let avail_now = self.max_ram_bytes.saturating_sub(
                self.estimated_ram_bytes()
                    .saturating_add(key_overhead)
                    .saturating_add(part_btree_peak),
            );
            if avail_now < std::mem::size_of::<PartitionOpSeqState>() {
                continue;
            }
            let restored_part = PartitionOpSeqState::from_checkpoint_with_budget(st, avail_now);
            #[cfg(test)]
            {
                let live_peak = self
                    .estimated_ram_bytes()
                    .saturating_add(key_overhead)
                    .saturating_add(restored_part.heap_bytes());
                self.peak_restore_bytes = self.peak_restore_bytes.max(live_peak);
            }
            if !restored_part.is_completely_empty() {
                let add_b = key_overhead.saturating_add(restored_part.heap_bytes());
                self.total_partition_bytes = self.total_partition_bytes.saturating_add(add_b);
                self.partitions.insert(key, restored_part);
                if self.estimated_ram_bytes() > self.max_ram_bytes {
                    self.enforce_ram_budget();
                }
            }
        }
    }

    /// GDPR Art. 17 source-only erasure: remove any `(tenant_hash, source_name)` partition whose
    /// `(tenant_hash, hash_fn(source_name))` belongs to `erased_tenant_source_pairs` (`P0-3`).
    pub fn erase_sources(
        &mut self,
        erased_tenant_source_pairs: &HashSet<(u64, u64)>,
        hash_fn: impl Fn(&str) -> u64,
    ) -> usize {
        if erased_tenant_source_pairs.is_empty() {
            return 0;
        }
        let victims: Vec<(u64, String)> = self
            .partitions
            .keys()
            .filter(|(th, src)| erased_tenant_source_pairs.contains(&(*th, hash_fn(src))))
            .cloned()
            .collect();
        let removed = victims.len();
        for k in victims {
            self.remove_partition_tracked(&k);
        }
        removed
    }

    /// Record surviving source name hashes for tenant-safe `source_dict` cleanup (`P0-3`).
    pub fn collect_source_hashes(&self, out: &mut HashSet<u64>, hash_fn: impl Fn(&str) -> u64) {
        for (_, src) in self.partitions.keys() {
            out.insert(hash_fn(src));
        }
    }

    /// GDPR Art. 17 erasure: scrub all per-subject probe and Markov sequence entries,
    /// matching source partitions, and stored event UIDs matching either the ledger's single
    /// canonical [`entity_hash`] (`nano:bhl:entity:v1:`) OR the caller's GDPR `(tenant_id, value)`
    /// predicate (covering subjects, sources, and event UIDs inside sequence windows).
    pub fn scrub_subjects<F>(
        &mut self,
        tenant_dict: &BTreeMap<u64, String>,
        mut predicate: F,
        erased_sub_hashes: &HashSet<(u64, u128)>,
        erased_obj_hashes: &HashSet<(u64, u128)>,
    ) -> usize
    where
        F: FnMut(&str, &str) -> bool,
    {
        let mut removed = 0usize;
        let mut empty_keys = Vec::new();
        for ((th, src), part) in &mut self.partitions {
            let before_part_b = part.heap_bytes();
            let tenant = tenant_dict.get(th).map(String::as_str).unwrap_or("default");
            let src_h = entity_hash(src);
            if predicate(tenant, src)
                || erased_sub_hashes.contains(&(*th, src_h))
                || erased_obj_hashes.contains(&(*th, src_h))
            {
                removed += part
                    .probe_entities
                    .len()
                    .saturating_add(part.markov_entities.len())
                    .max(1);
                empty_keys.push((*th, src.clone()));
                continue;
            }

            let probe_victims: Vec<String> = part
                .probe_entities
                .keys()
                .filter(|subj| {
                    let sh = entity_hash(subj);
                    erased_sub_hashes.contains(&(*th, sh))
                        || erased_obj_hashes.contains(&(*th, sh))
                        || predicate(tenant, subj)
                })
                .cloned()
                .collect();
            for v in probe_victims {
                if let Some((sk, st)) = part.probe_entities.remove_entry(&v) {
                    part.probe_bytes = part
                        .probe_bytes
                        .saturating_sub(sk.capacity() + st.heap_bytes() + 32);
                    removed += 1;
                }
            }
            for st in part.probe_entities.values_mut() {
                let before_st = st.heap_bytes();
                let mut touched = false;
                for entry in &mut st.denied_ops {
                    if let Some(uid) = entry.event_uid.as_deref() {
                        let uh = entity_hash(uid);
                        if erased_sub_hashes.contains(&(*th, uh))
                            || erased_obj_hashes.contains(&(*th, uh))
                            || predicate(tenant, uid)
                        {
                            entry.event_uid = None;
                            removed += 1;
                            touched = true;
                        }
                    }
                }
                if touched {
                    let after_st = st.heap_bytes();
                    part.probe_bytes = part
                        .probe_bytes
                        .saturating_sub(before_st)
                        .saturating_add(after_st);
                }
            }

            let markov_victims: Vec<String> = part
                .markov_entities
                .keys()
                .filter(|subj| {
                    let sh = entity_hash(subj);
                    erased_sub_hashes.contains(&(*th, sh))
                        || erased_obj_hashes.contains(&(*th, sh))
                        || predicate(tenant, subj)
                })
                .cloned()
                .collect();
            for v in markov_victims {
                if let Some((sk, st)) = part.markov_entities.remove_entry(&v) {
                    part.markov_bytes = part
                        .markov_bytes
                        .saturating_sub(sk.capacity() + st.heap_bytes() + 32);
                    removed += 1;
                }
            }
            for st in part.markov_entities.values_mut() {
                let clear_uid = st
                    .last_op
                    .as_ref()
                    .and_then(|last| last.event_uid.as_deref())
                    .is_some_and(|uid| {
                        let uh = entity_hash(uid);
                        erased_sub_hashes.contains(&(*th, uh))
                            || erased_obj_hashes.contains(&(*th, uh))
                            || predicate(tenant, uid)
                    });
                if clear_uid {
                    let before_st = st.heap_bytes();
                    if let Some(ref mut last) = st.last_op {
                        last.event_uid = None;
                    }
                    let after_st = st.heap_bytes();
                    part.markov_bytes = part
                        .markov_bytes
                        .saturating_sub(before_st)
                        .saturating_add(after_st);
                    removed += 1;
                }
            }

            let after_part_b = part.heap_bytes();
            self.total_partition_bytes = self
                .total_partition_bytes
                .saturating_sub(before_part_b)
                .saturating_add(after_part_b);
            if part.is_completely_empty() {
                empty_keys.push((*th, src.clone()));
            }
        }
        for k in empty_keys {
            self.remove_partition_tracked(&k);
        }
        removed
    }

    /// Fold a segment's ordered [`OpSequenceDelta`] records for one tenant (`t_hash`),
    /// applying per-event [`OpEventPolicy`] BEFORE mutating any probe or Markov state,
    /// and enforcing `max_ram_bytes` incrementally on every event (`Fable P1-8`).
    pub fn fold_op_events(
        &mut self,
        t_hash: u64,
        events: &[OpSequenceDelta],
        policy_fn: impl Fn(&OpSequenceDelta) -> OpEventPolicy,
    ) -> Vec<OpSequenceSignalHit> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut ordered: Vec<&OpSequenceDelta> = events.iter().collect();
        ordered.sort_by(|a, b| {
            a.event_time_ms
                .cmp(&b.event_time_ms)
                .then_with(|| a.event_uid.cmp(&b.event_uid))
                .then_with(|| a.operation.cmp(&b.operation))
        });

        let mut hits = Vec::new();
        let mut last_src: Option<(&str, Option<(u64, String)>)> = None;
        for ev in ordered {
            let policy = policy_fn(ev);
            self.apply_op_event(t_hash, ev.as_ref(), policy, &mut last_src, &mut hits);
        }
        hits
    }

    /// Zero-allocation borrowed-event twin of [`Self::fold_op_events`] for folding
    /// arena-compacted [`OpSequenceEventRef`] streams with identical deterministic ordering
    /// and state semantics (`NAN-6267`).
    pub fn fold_op_events_ref<'a, I>(
        &mut self,
        t_hash: u64,
        events: I,
        policy_fn: impl Fn(OpSequenceEventRef<'a>) -> OpEventPolicy,
    ) -> Vec<OpSequenceSignalHit>
    where
        I: IntoIterator<Item = OpSequenceEventRef<'a>>,
    {
        let mut ordered: Vec<OpSequenceEventRef<'a>> = events.into_iter().collect();
        if ordered.is_empty() {
            return Vec::new();
        }
        ordered.sort_by(|a, b| {
            a.event_time_ms
                .cmp(&b.event_time_ms)
                .then_with(|| a.event_uid.cmp(&b.event_uid))
                .then_with(|| a.operation.cmp(&b.operation))
        });

        let mut hits = Vec::new();
        let mut last_src: Option<(&'a str, Option<(u64, String)>)> = None;
        for ev in ordered {
            let policy = policy_fn(ev);
            self.apply_op_event(t_hash, ev, policy, &mut last_src, &mut hits);
        }
        hits
    }

    fn apply_op_event<'a>(
        &mut self,
        t_hash: u64,
        ev: OpSequenceEventRef<'a>,
        policy: OpEventPolicy,
        last_src: &mut Option<(&'a str, Option<(u64, String)>)>,
        hits: &mut Vec<OpSequenceSignalHit>,
    ) {
        // Future-skewed or fully-ineligible events MUST NOT mutate frontiers or state!
        if !policy.allow_advance_frontier || (!policy.allow_learn && !policy.allow_score) {
            return;
        }
        // P0-2: Preserve authoritative source identity; reject invalid/control-char/overlong sources!
        let needs_refresh = match last_src {
            Some((raw, _)) => *raw != ev.source_name,
            None => true,
        };
        if needs_refresh {
            let parsed = canonicalize_strict_source_name(ev.source_name).map(|s| (t_hash, s));
            *last_src = Some((ev.source_name, parsed));
        }
        let Some((_, Some(pkey))) = last_src.as_ref() else {
            return;
        };
        let norm_src: &str = pkey.1.as_str();
        self.access_seq = self.access_seq.saturating_add(1);
        let seq = self.access_seq;

        let is_new_part = !self.partitions.contains_key(pkey);
        if is_new_part && self.partitions.len() >= OP_SEQ_MAX_PARTITIONS {
            let batch = (OP_SEQ_MAX_PARTITIONS / 16)
                .max(1)
                .min(self.partitions.len());
            let mut ranked: Vec<(u64, (u64, String))> = self
                .partitions
                .iter()
                .map(|(k, p)| (p.last_access_seq, k.clone()))
                .collect();
            if batch < ranked.len() {
                ranked.select_nth_unstable_by(batch, |(sa, ka), (sb, kb)| {
                    sa.cmp(sb).then_with(|| ka.cmp(kb))
                });
                ranked.truncate(batch);
            }
            for (_, victim) in ranked {
                self.remove_partition_tracked(&victim);
            }
        }
        let is_new_part = !self.partitions.contains_key(pkey);
        let before_part_b = if is_new_part {
            0
        } else {
            self.partitions
                .get(pkey)
                .map_or(0, PartitionOpSeqState::heap_bytes)
        };
        let part = if is_new_part {
            let owned_pkey = pkey.clone();
            let inserted_src_cap = owned_pkey.1.capacity();
            self.total_partition_bytes = self
                .total_partition_bytes
                .saturating_add(inserted_src_cap + 48);
            self.partitions.entry(owned_pkey).or_default()
        } else {
            self.partitions.get_mut(pkey).expect("partition exists")
        };
        part.last_access_seq = seq;

        // 1. Probe -> Privileged Success (`access_denied_then_priv_success`)
        if let Some(hit) = Self::step_probe_to_priv(part, norm_src, ev, seq, policy) {
            hits.push(hit);
        }

        // 2. Markov Op-Transition Rarity (`rare_op_transition`)
        if let Some(hit) = Self::step_markov_transition(part, norm_src, ev, seq, policy) {
            hits.push(hit);
        }

        let after_part_b = part.heap_bytes();
        self.total_partition_bytes = self
            .total_partition_bytes
            .saturating_sub(before_part_b)
            .saturating_add(after_part_b);

        // P1-8: Incremental O(1) RAM check on every event (zero batch transient overshoot!).
        if self.estimated_ram_bytes() > self.max_ram_bytes {
            self.enforce_ram_budget();
        }
    }

    fn step_probe_to_priv(
        part: &mut PartitionOpSeqState,
        norm_src: &str,
        ev: OpSequenceEventRef<'_>,
        seq: u64,
        policy: OpEventPolicy,
    ) -> Option<OpSequenceSignalHit> {
        let priv_success = !ev.is_denied && ev.is_success && ev.is_privileged;
        if !ev.is_denied && !priv_success {
            return None;
        }
        let subj = ev.subject.trim().to_ascii_lowercase();
        let op = normalize_op_token_bounded(ev.operation);
        if subj.is_empty() || op.is_empty() {
            return None;
        }

        if ev.is_denied {
            // P1-11: NEVER admit parser-quarantined denied events into persistent probe history
            // (so a later unquarantined privileged success can never consume quarantined evidence!).
            if policy.parser_quarantined || (!policy.allow_score && !policy.allow_learn) {
                return None;
            }
            if !part.probe_entities.contains_key(&subj)
                && part.probe_entities.len() >= OP_SEQ_MAX_ENTITIES_PER_PARTITION
            {
                part.evict_probe_entities_batch(OP_SEQ_MAX_ENTITIES_PER_PARTITION);
            }
            let is_new_ent = !part.probe_entities.contains_key(&subj);
            let old_ent_b = if is_new_ent {
                0
            } else {
                part.probe_entities
                    .get(&subj)
                    .map_or(0, EntityProbeState::heap_bytes)
            };
            let new_key_cap = if is_new_ent { subj.capacity() + 32 } else { 0 };
            let ent = part.probe_entities.entry(subj).or_default();
            ent.last_access_seq = seq;
            if ent.max_event_time_ms == 0 || ev.event_time_ms > ent.max_event_time_ms {
                ent.max_event_time_ms = ev.event_time_ms;
            }
            let cutoff = ent.max_event_time_ms.saturating_sub(OP_SEQ_WINDOW_MS);
            ent.denied_ops.retain(|d| d.event_time_ms >= cutoff);
            if ev.event_time_ms >= cutoff {
                if let Some(existing) = ent.denied_ops.iter_mut().find(|d| d.op == op) {
                    if ev.event_time_ms >= existing.event_time_ms {
                        existing.event_time_ms = ev.event_time_ms;
                        if let Some(uid) = ev.event_uid {
                            existing.event_uid = Some(uid.to_string());
                        }
                    }
                } else {
                    if ent.denied_ops.len() >= OP_PROBE_MAX_OPS_PER_ENTITY {
                        if let Some((idx, _)) = ent
                            .denied_ops
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, d)| d.event_time_ms)
                        {
                            ent.denied_ops.remove(idx);
                        }
                    }
                    ent.denied_ops.push(PersistedDeniedEntry {
                        op,
                        event_time_ms: ev.event_time_ms,
                        event_uid: ev.event_uid.map(str::to_string),
                    });
                }
            }
            let new_ent_b = ent.heap_bytes();
            part.probe_bytes = part
                .probe_bytes
                .saturating_sub(old_ent_b)
                .saturating_add(new_key_cap)
                .saturating_add(new_ent_b);
            return None;
        }

        // Privileged success path: require explicit scoring + emission eligibility.
        if !policy.allow_score || !policy.allow_emit {
            return None;
        }
        let old_ent_b = part.probe_entities.get(&subj)?.heap_bytes();
        let ent = part.probe_entities.get_mut(&subj)?;
        ent.last_access_seq = seq;
        if ev.event_time_ms > ent.max_event_time_ms {
            ent.max_event_time_ms = ev.event_time_ms;
        }
        let cutoff = ent.max_event_time_ms.saturating_sub(OP_SEQ_WINDOW_MS);
        ent.denied_ops.retain(|d| d.event_time_ms >= cutoff);

        let mut prior: Vec<&PersistedDeniedEntry> = ent
            .denied_ops
            .iter()
            .filter(|d| {
                let dt = ev.event_time_ms.saturating_sub(d.event_time_ms);
                (0..=OP_SEQ_WINDOW_MS).contains(&dt)
            })
            .collect();
        let mut hit = None;
        if prior.len() >= OP_PROBE_MIN_DISTINCT_DENIED
            && !ent.cooldowns.iter().any(|(o, ts)| {
                o == &op && ev.event_time_ms.saturating_sub(*ts).abs() < OP_SEQ_WINDOW_MS
            })
        {
            if ent.cooldowns.len() >= MAX_COOLDOWNS_PER_PROBE_ENTITY {
                ent.cooldowns.remove(0);
            }
            ent.cooldowns.push((op.clone(), ev.event_time_ms));

            prior.sort_by(|a, b| a.event_time_ms.cmp(&b.event_time_ms).then_with(|| a.op.cmp(&b.op)));
            let distinct_cnt = prior.len();
            let denied_names: Vec<&str> = prior.iter().take(4).map(|d| d.op.as_str()).collect();
            let mut exemplars = Vec::new();
            for d in &prior {
                if let Some(ref u) = d.event_uid {
                    if exemplars.len() < MAX_EXEMPLARS_PER_HIT - 1
                        && !exemplars.iter().any(|x| x == u)
                    {
                        exemplars.push(u.clone());
                    }
                }
            }
            if let Some(u) = ev.event_uid {
                if !exemplars.iter().any(|x| x == u) {
                    exemplars.push(u.to_string());
                }
            }
            let surprise = (9.0 + (distinct_cnt as f64).log2() * 2.5).clamp(0.0, 40.0);

            let resolved_src_ip = ev.src_ip.map(str::to_string).or_else(|| {
                subj.parse::<std::net::IpAddr>()
                    .ok()
                    .map(|_| subj.clone())
            });
            hit = Some(OpSequenceSignalHit {
                kind: OpSequenceSignalKind::AccessDeniedThenPrivSuccess,
                subject: subj,
                source_name: norm_src.to_string(),
                contributing_sources: vec![norm_src.to_string()],
                parser_quarantined: policy.parser_quarantined,
                object: format!("probe({})[{}]->{}", distinct_cnt, denied_names.join(","), op),
                observed: distinct_cnt as f64,
                expected: 0.05,
                peer_expected: 0.01,
                surprise_bits: surprise,
                unary_surprise_bits: 0.0,
                privileged: true,
                event_time_ms: ev.event_time_ms,
                ingest_time_ms: ev.ingest_time_ms,
                exemplar_uids: exemplars,
                src_ip: resolved_src_ip,
                device_hostname: ev.device_hostname.map(str::to_string),
            });
        }
        let new_ent_b = ent.heap_bytes();
        part.probe_bytes = part
            .probe_bytes
            .saturating_sub(old_ent_b)
            .saturating_add(new_ent_b);
        hit
    }

    fn step_markov_transition(
        part: &mut PartitionOpSeqState,
        norm_src: &str,
        ev: OpSequenceEventRef<'_>,
        seq: u64,
        policy: OpEventPolicy,
    ) -> Option<OpSequenceSignalHit> {
        // Model only explicitly successful operations in Markov chains.
        if ev.is_denied || !ev.is_success {
            return None;
        }
        let subj = ev.subject.trim().to_ascii_lowercase();
        let cur_op = normalize_op_token_bounded(ev.operation);
        if subj.is_empty() || cur_op.is_empty() {
            return None;
        }
        let cur_priv = ev.is_privileged;

        // If the entity doesn't exist yet AND we're not allowed to learn (e.g. quarantined),
        // there is no prior `last_op` to score against and no state should be allocated.
        if !part.markov_entities.contains_key(&subj) {
            if !policy.allow_learn {
                return None;
            }
            if part.markov_entities.len() >= OP_SEQ_MAX_ENTITIES_PER_PARTITION {
                part.evict_markov_entities_batch(OP_SEQ_MAX_ENTITIES_PER_PARTITION);
            }
        }

        let part_total_trans = part.part_total_transitions;
        let part_total_ops = part.part_total_ops;
        let part_vocab = (part.part_unary.len() as f64).max(OP_MARKOV_VOCAB_FLOOR);

        let is_new_ent = !part.markov_entities.contains_key(&subj);
        let old_ent_b = if is_new_ent {
            0
        } else {
            part.markov_entities
                .get(&subj)
                .map_or(0, EntityMarkovState::heap_bytes)
        };
        let new_key_cap = if is_new_ent { subj.capacity() + 32 } else { 0 };
        let ent = part.markov_entities.entry(subj.clone()).or_default();
        ent.last_access_seq = seq;

        let mut hit: Option<OpSequenceSignalHit> = None;
        let mut learned_pair: Option<(String, String)> = None;
        let mut suppress_part_learn = false;

        if let Some(prev) = ent.last_op.clone() {
            let dt = ev.event_time_ms.saturating_sub(prev.event_time_ms);
            if dt < 0 {
                if is_new_ent {
                    part.markov_bytes = part
                        .markov_bytes
                        .saturating_add(new_key_cap)
                        .saturating_add(ent.heap_bytes());
                }
                return None;
            }
            if prev.op != cur_op && dt <= OP_SEQ_WINDOW_MS {
                let pair_key = (prev.op.clone(), cur_op.clone());
                let ent_pair_cnt = ent.bigrams.get(&pair_key).map_or(0, |(cnt, _)| *cnt);
                let ent_from_total = ent.from_totals.get(&prev.op).copied().unwrap_or(0);
                let ten_pair_cnt = part.part_bigrams.get(&pair_key).map_or(0, |(cnt, _)| *cnt);
                let ten_from_total = part.part_from_totals.get(&prev.op).copied().unwrap_or(0);

                let ent_burn_ok = ent.total_transitions >= OP_MARKOV_MIN_ENTITY_BURN_IN;
                let ten_burn_ok = part_total_trans >= OP_MARKOV_MIN_TENANT_BURN_IN;
                let ent_vocab = (ent.unary.len() as f64).max(OP_MARKOV_VOCAB_FLOOR);

                let ent_prob = ((ent_pair_cnt as f64) + OP_MARKOV_LAPLACE_ALPHA)
                    / ((ent_from_total as f64) + OP_MARKOV_LAPLACE_ALPHA * ent_vocab);
                let ten_prob = ((ten_pair_cnt as f64) + OP_MARKOV_LAPLACE_ALPHA)
                    / ((ten_from_total as f64) + OP_MARKOV_LAPLACE_ALPHA * part_vocab);

                // Require ACTUAL measured predecessor support (`>= 5` outgoing transitions)
                // before emitting a Markov rarity claim (never manufacture predecessor support!).
                let has_prev_support = ent_from_total >= OP_MARKOV_MIN_PREV_OBSERVATIONS
                    || ten_from_total >= OP_MARKOV_MIN_PREV_OBSERVATIONS;
                let burn_in_passed = if cur_priv {
                    ent_burn_ok || ten_burn_ok
                } else {
                    ent_burn_ok && ten_burn_ok
                };

                if policy.allow_score && policy.allow_emit && burn_in_passed && has_prev_support {
                    let (eff_prob, eff_from_total, observed_cnt) = if cur_priv {
                        if ent_from_total >= OP_MARKOV_MIN_PREV_OBSERVATIONS {
                            (ent_prob, ent_from_total as f64, ent_pair_cnt)
                        } else {
                            (ten_prob, ten_from_total as f64, ten_pair_cnt)
                        }
                    } else {
                        (
                            ent_prob.max(0.5 * ten_prob),
                            ent_from_total.max(ten_from_total) as f64,
                            ent_pair_cnt.max(ten_pair_cnt),
                        )
                    };

                    let habitual = ent_pair_cnt >= 2 || (!cur_priv && ten_pair_cnt >= 3);
                    let prob = eff_prob.clamp(1e-9, 1.0);
                    let surprise = (-prob.log2()).clamp(0.0, 40.0);
                    let threshold = if cur_priv {
                        OP_MARKOV_PRIV_SURPRISE_THRESHOLD_BITS
                    } else {
                        OP_MARKOV_SURPRISE_THRESHOLD_BITS
                    };

                    let ent_unary_cnt = ent.unary.get(&cur_op).copied().unwrap_or(0);
                    let ten_unary_cnt = part.part_unary.get(&cur_op).copied().unwrap_or(0);
                    let unary_prob = if ent.total_ops >= OP_MARKOV_MIN_ENTITY_BURN_IN {
                        (((ent_unary_cnt as f64) + OP_MARKOV_LAPLACE_ALPHA)
                            / ((ent.total_ops as f64) + OP_MARKOV_LAPLACE_ALPHA * ent_vocab))
                            .clamp(1e-9, 1.0)
                    } else {
                        (((ten_unary_cnt as f64) + OP_MARKOV_LAPLACE_ALPHA)
                            / ((part_total_ops as f64) + OP_MARKOV_LAPLACE_ALPHA * part_vocab))
                            .clamp(1e-9, 1.0)
                    };
                    let unary_surprise = (-unary_prob.log2()).clamp(0.0, 40.0);

                    let on_cooldown = ent.cooldowns.iter().any(|(p, c, ts)| {
                        p == &prev.op
                            && c == &cur_op
                            && ev.event_time_ms.saturating_sub(*ts).abs() < OP_SEQ_WINDOW_MS
                    });

                    let cur_is_unary_habitual = ent_unary_cnt >= 3 && unary_surprise < 3.5;

                    if !habitual
                        && !cur_is_unary_habitual
                        && !on_cooldown
                        && surprise >= threshold
                    {
                        if ent.cooldowns.len() >= MAX_COOLDOWNS_PER_MARKOV_ENTITY {
                            let (rp, rc, _) = ent.cooldowns.remove(0);
                            ent.cooldown_str_bytes = ent
                                .cooldown_str_bytes
                                .saturating_sub(rp.capacity() + rc.capacity());
                        }
                        let cp = prev.op.clone();
                        let cc = cur_op.clone();
                        ent.cooldown_str_bytes = ent
                            .cooldown_str_bytes
                            .saturating_add(cp.capacity() + cc.capacity());
                        ent.cooldowns.push((cp, cc, ev.event_time_ms));
                        if cur_priv {
                            suppress_part_learn = true;
                        }
                        let mut exemplars = Vec::new();
                        if let Some(ref puid) = prev.event_uid {
                            exemplars.push(puid.clone());
                        }
                        if let Some(cuid) = ev.event_uid {
                            if !exemplars.iter().any(|u| u == cuid) {
                                exemplars.push(cuid.to_string());
                            }
                        }
                        let expected_count =
                            ((prob * eff_from_total.max(1.0)) * 1_000.0).round() / 1_000.0;
                        hit = Some(OpSequenceSignalHit {
                            kind: OpSequenceSignalKind::RareOpTransition,
                            subject: subj.clone(),
                            source_name: norm_src.to_string(),
                            contributing_sources: vec![norm_src.to_string()],
                            parser_quarantined: policy.parser_quarantined,
                            object: format!("{}->{}", prev.op, cur_op),
                            observed: observed_cnt as f64,
                            expected: expected_count,
                            peer_expected: prob,
                            surprise_bits: (surprise * 100.0).round() / 100.0,
                            unary_surprise_bits: (unary_surprise * 100.0).round() / 100.0,
                            privileged: cur_priv,
                            event_time_ms: ev.event_time_ms,
                            ingest_time_ms: ev.ingest_time_ms,
                            exemplar_uids: exemplars,
                            src_ip: ev.src_ip.map(str::to_string).or_else(|| {
                                subj.parse::<std::net::IpAddr>()
                                    .ok()
                                    .map(|_| subj.clone())
                            }),
                            device_hostname: ev.device_hostname.map(str::to_string),
                        });
                    }
                }
                learned_pair = Some((prev.op, cur_op.clone()));
            }
        }

        // Learn AFTER scoring ONLY when `policy.allow_learn` is true (and never quarantined)!
        if policy.allow_learn && !policy.parser_quarantined {
            if let Some((ref p, ref c)) = learned_pair {
                let key = (p.clone(), c.clone());
                let is_new_bg = !ent.bigrams.contains_key(&key);
                if is_new_bg && ent.bigrams.len() >= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY {
                    #[cfg(test)]
                    {
                        part.subject_bigram_evictions =
                            part.subject_bigram_evictions.saturating_add(1);
                    }
                    let batch = (OP_MARKOV_MAX_BIGRAMS_PER_ENTITY / 16)
                        .max(1)
                        .min(ent.bigrams.len());
                    let mut ranked: Vec<((u64, u64), (String, String))> = ent
                        .bigrams
                        .iter()
                        .map(|(k, (cnt, s))| (((*cnt).min(16), *s), k.clone()))
                        .collect();
                    if batch < ranked.len() {
                        ranked.select_nth_unstable_by(batch, |(pa, ka), (pb, kb)| {
                            pa.cmp(pb).then_with(|| ka.cmp(kb))
                        });
                        ranked.truncate(batch);
                    }
                    for (_, victim) in ranked {
                        if let Some(((sp, sc), (cnt, _))) = ent.bigrams.remove_entry(&victim) {
                            ent.bigram_str_bytes = ent
                                .bigram_str_bytes
                                .saturating_sub(sp.capacity() + sc.capacity());
                            let remove_ft = if let Some(ft) = ent.from_totals.get_mut(&sp) {
                                *ft = ft.saturating_sub(cnt);
                                *ft == 0
                            } else {
                                false
                            };
                            if remove_ft {
                                if let Some((stored_ft, _)) = ent.from_totals.remove_entry(&sp) {
                                    ent.ft_str_bytes =
                                        ent.ft_str_bytes.saturating_sub(stored_ft.capacity());
                                }
                            }
                        }
                    }
                }
                if is_new_bg {
                    ent.bigram_str_bytes = ent
                        .bigram_str_bytes
                        .saturating_add(key.0.capacity() + key.1.capacity());
                    ent.bigrams.insert(key, (1, seq));
                } else if let Some((cnt, s)) = ent.bigrams.get_mut(&key) {
                    *cnt = cnt.saturating_add(1);
                    *s = seq;
                }
                if let Some(ft) = ent.from_totals.get_mut(p) {
                    *ft = ft.saturating_add(1);
                } else {
                    let pk = p.clone();
                    ent.ft_str_bytes = ent.ft_str_bytes.saturating_add(pk.capacity());
                    ent.from_totals.insert(pk, 1);
                }
                ent.total_transitions = ent.total_transitions.saturating_add(1);
            }
            // P1-10 + P2-10: Amortized batch unary eviction + O(1) incremental byte tracking!
            let is_new_unary = !ent.unary.contains_key(&cur_op);
            if is_new_unary && ent.unary.len() >= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY {
                #[cfg(test)]
                {
                    part.subject_unary_evictions = part.subject_unary_evictions.saturating_add(1);
                }
                evict_unary_batch(
                    &mut ent.unary,
                    Some(&mut ent.unary_str_bytes),
                    OP_MARKOV_MAX_BIGRAMS_PER_ENTITY,
                );
            }
            if is_new_unary {
                let uk = cur_op.clone();
                ent.unary_str_bytes = ent.unary_str_bytes.saturating_add(uk.capacity());
                ent.unary.insert(uk, 1);
            } else if let Some(cnt) = ent.unary.get_mut(&cur_op) {
                *cnt = cnt.saturating_add(1);
            }
            ent.total_ops = ent.total_ops.saturating_add(1);
            ent.last_op = Some(LastOpMark {
                op: cur_op.clone(),
                privileged: cur_priv,
                event_time_ms: ev.event_time_ms,
                event_uid: ev.event_uid.map(str::to_string),
            });
        }

        let new_ent_b = ent.heap_bytes();
        part.markov_bytes = part
            .markov_bytes
            .saturating_sub(old_ent_b)
            .saturating_add(new_key_cap)
            .saturating_add(new_ent_b);

        if policy.allow_learn && !policy.parser_quarantined && !suppress_part_learn {
            if let Some((p, c)) = learned_pair {
                let key = (p.clone(), c);
                let is_new_pbg = !part.part_bigrams.contains_key(&key);
                if is_new_pbg && part.part_bigrams.len() >= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION {
                    #[cfg(test)]
                    {
                        part.partition_bigram_evictions =
                            part.partition_bigram_evictions.saturating_add(1);
                    }
                    part.evict_part_bigrams_batch(OP_MARKOV_MAX_BIGRAMS_PER_PARTITION);
                }
                if is_new_pbg {
                    part.part_bigram_str_bytes = part
                        .part_bigram_str_bytes
                        .saturating_add(key.0.capacity() + key.1.capacity());
                    part.part_bigrams.insert(key, (1, seq));
                } else if let Some((cnt, s)) = part.part_bigrams.get_mut(&key) {
                    *cnt = cnt.saturating_add(1);
                    *s = seq;
                }
                if let Some(ft) = part.part_from_totals.get_mut(&p) {
                    *ft = ft.saturating_add(1);
                } else {
                    part.part_ft_str_bytes = part.part_ft_str_bytes.saturating_add(p.capacity());
                    part.part_from_totals.insert(p, 1);
                }
                part.part_total_transitions = part.part_total_transitions.saturating_add(1);
            }
            let is_new_pu = !part.part_unary.contains_key(&cur_op);
            if is_new_pu && part.part_unary.len() >= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION {
                #[cfg(test)]
                {
                    part.partition_unary_evictions =
                        part.partition_unary_evictions.saturating_add(1);
                }
                evict_unary_batch(
                    &mut part.part_unary,
                    Some(&mut part.part_unary_str_bytes),
                    OP_MARKOV_MAX_BIGRAMS_PER_PARTITION,
                );
            }
            if is_new_pu {
                part.part_unary_str_bytes =
                    part.part_unary_str_bytes.saturating_add(cur_op.capacity());
                part.part_unary.insert(cur_op, 1);
            } else if let Some(cnt) = part.part_unary.get_mut(&cur_op) {
                *cnt = cnt.saturating_add(1);
            }
            part.part_total_ops = part.part_total_ops.saturating_add(1);
        }

        hit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_760_000_000_000;

    #[test]
    fn spool_op_sequence_probe_and_markov_and_checkpoint_and_gdpr() {
        let mut acc = OpSequenceAccumulator::default();
        let mut t = T0;
        for i in 0..30 {
            for op in ["GetCallerIdentity", "DescribeInstances", "ListRoles", "GetRole"] {
                t += 2_000;
                acc.record(
                    "svc-ci",
                    "aws_cloudtrail",
                    op,
                    false,
                    true,
                    false,
                    None,
                    t,
                    t,
                    Some(&format!("w-{i}-{op}")),
                    Some("10.0.0.1"),
                    None,
                );
            }
        }
        let warm_events = acc.finish();
        let mut reducer = OpSequenceReducerState::default();
        let warm_hits = reducer.fold_op_events(1, &warm_events, |_| OpEventPolicy::live_normal());
        assert!(warm_hits.is_empty(), "benign burn-in must emit 0 hits");

        // Checkpoint JSON roundtrip preserves burn-in state and produces valid JSON.
        let ckpt = reducer.to_checkpoint();
        let ckpt_json = serde_json::to_vec(&ckpt).expect("checkpoint must serialize to JSON");
        let decoded_ckpt: OpSequenceCheckpointState =
            serde_json::from_slice(&ckpt_json).expect("checkpoint JSON must deserialize");
        let mut restored = OpSequenceReducerState::default();
        restored.restore_from_checkpoint(decoded_ckpt);

        let mut adv = OpSequenceAccumulator::default();
        t += 60_000;
        adv.record("svc-ci", "aws_cloudtrail", "ListUsers", true, false, false, Some("AccessDenied"), t, t, Some("d1"), None, None);
        adv.record("svc-ci", "aws_cloudtrail", "ListSecrets", true, false, false, Some("AccessDenied"), t + 5_000, t + 5_000, Some("d2"), None, None);
        adv.record("svc-ci", "aws_cloudtrail", "PutRolePolicy", false, true, true, None, t + 10_000, t + 10_000, Some("p1"), None, None);
        adv.record("svc-ci", "aws_cloudtrail", "GetCallerIdentity", false, true, false, None, t + 20 * 60_000, t + 20 * 60_000, Some("m1"), None, None);
        adv.record("svc-ci", "aws_cloudtrail", "CreateAccessKey", false, true, true, None, t + 20 * 60_000 + 5_000, t + 20 * 60_000 + 5_000, Some("m2"), None, None);

        let hits = restored.fold_op_events(1, &adv.finish(), |_| OpEventPolicy::live_normal());
        assert!(
            hits.iter().any(|h| h.kind == OpSequenceSignalKind::AccessDeniedThenPrivSuccess
                && h.exemplar_uids.contains(&"d1".to_string())
                && h.exemplar_uids.contains(&"p1".to_string())
                && h.contributing_sources == vec!["aws_cloudtrail".to_string()]),
            "expected AccessDeniedThenPrivSuccess hit: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.kind == OpSequenceSignalKind::RareOpTransition
                && h.object == "getcalleridentity->createaccesskey"),
            "expected RareOpTransition hit: {hits:?}"
        );

        // Cross-tenant isolation.
        let mut t2 = OpSequenceAccumulator::default();
        t2.record("svc-ci", "aws_cloudtrail", "PutRolePolicy", false, true, true, None, t + 15_000, t + 15_000, Some("t2-p"), None, None);
        assert!(restored
            .fold_op_events(2, &t2.finish(), |_| OpEventPolicy::live_normal())
            .is_empty());

        // Canonical GDPR `entity_hash` scrub removes `svc-ci` cleanly.
        let mut erased = HashSet::new();
        erased.insert((1u64, entity_hash("svc-ci")));
        let scrubbed = restored.scrub_subjects(&BTreeMap::new(), |_, _| false, &erased, &HashSet::new());
        assert!(scrubbed >= 2);
    }

    #[test]
    fn fable_r1_p0_2_cross_source_evidence_cannot_launder_in_spool() {
        let mut reducer = OpSequenceReducerState::default();
        let mut acc = OpSequenceAccumulator::default();
        let mut t = T0;
        for i in 0..25 {
            for op in ["GetCallerIdentity", "ListRoles", "GetRole"] {
                t += 2_000;
                acc.record("alice", "source_b", op, false, true, false, None, t, t, Some(&format!("b-{i}-{op}")), None, None);
            }
        }
        assert!(reducer
            .fold_op_events(1, &acc.finish(), |_| OpEventPolicy::live_normal())
            .is_empty());

        // Denied ops on `source_a` (denied to analyst) + privileged success on `source_b` (allowed)!
        t += 30_000;
        let mut cross = OpSequenceAccumulator::default();
        cross.record("alice", "source_a", "ListUsers", true, false, false, Some("AccessDenied"), t, t, Some("srcA-d1"), None, None);
        cross.record("alice", "source_a", "ListSecrets", true, false, false, Some("AccessDenied"), t + 2_000, t + 2_000, Some("srcA-d2"), None, None);
        cross.record("alice", "source_b", "PutRolePolicy", false, true, true, None, t + 5_000, t + 5_000, Some("srcB-priv"), None, None);
        // Also test Markov cross-source: GetCallerIdentity on source_a -> CreateAccessKey on source_b!
        cross.record("alice", "source_a", "GetCallerIdentity", false, true, false, None, t + 20 * 60_000, t + 20 * 60_000, Some("srcA-m1"), None, None);
        cross.record("alice", "source_b", "CreateAccessKey", false, true, true, None, t + 20 * 60_000 + 3_000, t + 20 * 60_000 + 3_000, Some("srcB-m2"), None, None);

        let hits = reducer.fold_op_events(1, &cross.finish(), |_| OpEventPolicy::live_normal());
        assert!(
            !hits.iter().any(|h| h.source_name == "source_b"
                && (h.exemplar_uids.iter().any(|u| u.starts_with("srcA-"))
                    || h.kind == OpSequenceSignalKind::AccessDeniedThenPrivSuccess)),
            "denied source_a evidence MUST NEVER launder into source_b hit: {hits:?}"
        );
    }

    #[test]
    fn fable_r1_7_8_9_10_11_12_13_hard_caps_ram_serde_policy_outcomes_and_churn() {
        // #7: Flooding 15,000 priority (denied + privileged) events MUST stay <= 8,192!
        let mut flood = OpSequenceAccumulator::default();
        for i in 0..15_000u64 {
            let subj = format!("actor-{}", i % 500);
            flood.record(
                &subj,
                "aws_cloudtrail",
                &format!("Op{}", i % 40),
                i % 2 == 0,
                i % 2 == 1,
                i % 2 == 1,
                Some("AccessDenied"),
                T0 + (i as i64) * 100,
                T0 + (i as i64) * 100,
                Some(&format!("u-{i}")),
                None,
                None,
            );
        }
        let finished = flood.finish();
        assert!(
            finished.len() <= MAX_OP_SEQ_EVENTS_PER_SEGMENT,
            "segment cap bypassed: {} > {}",
            finished.len(),
            MAX_OP_SEQ_EVENTS_PER_SEGMENT
        );

        // #8 + #10: Tight RAM budget (256 KiB) + saturated churn stays strictly bounded and fast.
        let mut capped = OpSequenceReducerState::with_max_ram_bytes(256 * 1024);
        let start = std::time::Instant::now();
        let mut churn_events = Vec::with_capacity(4_000);
        for i in 0..4_000u64 {
            churn_events.push(OpSequenceDelta {
                subject: format!("churn-user-{}", i % 600),
                source_name: format!("src-{}", i % 8),
                operation: format!("op_{}", i % 50),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + (i as i64) * 1_000,
                ingest_time_ms: T0 + (i as i64) * 1_000,
                event_uid: Some(format!("c-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        let _ = capped.fold_op_events(1, &churn_events, |_| OpEventPolicy::live_normal());
        let elapsed = start.elapsed();
        assert!(
            capped.estimated_ram_bytes() <= capped.max_ram_bytes(),
            "RAM budget exceeded: {} > {}",
            capped.estimated_ram_bytes(),
            capped.max_ram_bytes()
        );
        assert!(elapsed < std::time::Duration::from_secs(5), "churn too slow: {elapsed:?}");

        // #9: Bounded deserialization rejects oversized string (> 256 bytes) & oversized array BEFORE alloc!
        let giant_subj = "a".repeat(512);
        let bad_delta_json = format!(
            r#"{{"subject":"{giant_subj}","source_name":"aws","operation":"get","is_denied":false,"is_success":true,"is_privileged":false,"event_time_ms":1000,"ingest_time_ms":1000}}"#
        );
        assert!(
            serde_json::from_str::<OpSequenceDelta>(&bad_delta_json).is_err(),
            "oversized subject string must be rejected during deserialization"
        );
        let mut too_many_parts = String::from(r#"{"partitions":["#);
        for i in 0..(OP_SEQ_MAX_PARTITIONS + 2) {
            if i > 0 {
                too_many_parts.push(',');
            }
            too_many_parts.push_str(&format!("[{i},\"s\",{{}}]"));
        }
        too_many_parts.push_str(r#"],"access_seq":1}"#);
        assert!(
            serde_json::from_str::<OpSequenceCheckpointState>(&too_many_parts).is_err(),
            "oversized checkpoint partition array must be rejected during deserialization"
        );

        // #11: Per-event backfill learns WITHOUT emitting; future-skewed event does NOT advance frontier!
        let mut pol_red = OpSequenceReducerState::default();
        let mut t = T0;
        let mut b_ev = Vec::new();
        for i in 0..25 {
            for op in ["GetCallerIdentity", "ListRoles", "GetRole"] {
                t += 2_000;
                b_ev.push(OpSequenceDelta {
                    subject: "bob".into(),
                    source_name: "aws_cloudtrail".into(),
                    operation: op.into(),
                    is_denied: false,
                    is_success: true,
                    is_privileged: false,
                    status_code: None,
                    event_time_ms: t,
                    ingest_time_ms: t,
                    event_uid: Some(format!("bf-{i}-{op}")),
                    src_ip: None,
                    device_hostname: None,
                });
            }
        }
        assert!(pol_red
            .fold_op_events(1, &b_ev, |_| OpEventPolicy::learn_only_backfill())
            .is_empty());
        // Future-dated event (+24h) rejected by policy must NOT advance frontier and suppress a real attack!
        let future_ev = OpSequenceDelta {
            subject: "bob".into(),
            source_name: "aws_cloudtrail".into(),
            operation: "ListBuckets".into(),
            is_denied: false,
            is_success: true,
            is_privileged: false,
            status_code: None,
            event_time_ms: t + 86_400_000,
            ingest_time_ms: t,
            event_uid: Some("future-1".into()),
            src_ip: None,
            device_hostname: None,
        };
        assert!(pol_red
            .fold_op_events(1, &[future_ev], |_| OpEventPolicy::reject_future_skew())
            .is_empty());
        // Legitimate attack right after `t` STILL triggers!
        let real_attack = vec![
            OpSequenceDelta {
                subject: "bob".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "GetCallerIdentity".into(),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: t + 10_000,
                ingest_time_ms: t + 10_000,
                event_uid: Some("atk-1".into()),
                src_ip: None,
                device_hostname: None,
            },
            OpSequenceDelta {
                subject: "bob".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "CreateAccessKey".into(),
                is_denied: false,
                is_success: true,
                is_privileged: true,
                status_code: None,
                event_time_ms: t + 15_000,
                ingest_time_ms: t + 15_000,
                event_uid: Some("atk-2".into()),
                src_ip: None,
                device_hostname: None,
            },
        ];
        // Backfill policy on the attack does NOT emit; live policy DOES emit!
        let mut pol_backfill_copy = pol_red.clone();
        assert!(pol_backfill_copy
            .fold_op_events(1, &real_attack, |_| OpEventPolicy::learn_only_backfill())
            .is_empty());
        let live_hits = pol_red.fold_op_events(1, &real_attack, |_| OpEventPolicy::live_normal());
        assert!(
            live_hits
                .iter()
                .any(|h| h.kind == OpSequenceSignalKind::RareOpTransition
                    && h.object == "getcalleridentity->createaccesskey"),
            "future-skewed event must not suppress real live hit: {live_hits:?}"
        );

        // #12: Shared canonical OCSF outcome parity checks (including contradictory evidence).
        assert_eq!(
            classify_ocsf_op_outcome(Some(2), None, None, Some(503), Some("ThrottlingException")),
            OcsfOpOutcome::OperationalError
        );
        assert_eq!(
            classify_ocsf_op_outcome(None, None, None, None, None),
            OcsfOpOutcome::Unknown
        );
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), None, Some(25), Some(200), None),
            OcsfOpOutcome::AuthzDenied
        );
        assert_eq!(
            classify_ocsf_op_outcome(Some(1), None, None, None, None),
            OcsfOpOutcome::ExplicitSuccess
        );
        assert_eq!(
            classify_ocsf_op_outcome(Some(2), Some(2), None, Some(403), Some("AccessDenied")),
            OcsfOpOutcome::AuthzDenied
        );
        // Contradictory evidence: action_id=1 (Allowed) with non-authz error status_code MUST NOT be ExplicitSuccess!
        assert_eq!(
            classify_ocsf_op_outcome(None, Some(1), None, None, Some("InternalError")),
            OcsfOpOutcome::OperationalError
        );
        // Policy allow alone without execution outcome (`status_id=1` or HTTP `2xx`) -> Unknown!
        assert_eq!(
            classify_ocsf_op_outcome(None, Some(1), Some(1), None, None),
            OcsfOpOutcome::Unknown
        );

        // #13: Unmeasured predecessor (PutRolePolicy, from_total == 0) -> AssumeRole MUST NOT fire!
        let unmeasured = vec![
            OpSequenceDelta {
                subject: "bob".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "PutRolePolicy".into(),
                is_denied: false,
                is_success: true,
                is_privileged: true,
                status_code: None,
                event_time_ms: t + 60_000,
                ingest_time_ms: t + 60_000,
                event_uid: Some("u1".into()),
                src_ip: None,
                device_hostname: None,
            },
            OpSequenceDelta {
                subject: "bob".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "AssumeRole".into(),
                is_denied: false,
                is_success: true,
                is_privileged: true,
                status_code: None,
                event_time_ms: t + 65_000,
                ingest_time_ms: t + 65_000,
                event_uid: Some("u2".into()),
                src_ip: None,
                device_hostname: None,
            },
        ];
        let unm_hits = pol_red.fold_op_events(1, &unmeasured, |_| OpEventPolicy::live_normal());
        assert!(
            !unm_hits.iter().any(|h| h.object == "putrolepolicy->assumerole"),
            "unmeasured predecessor must NOT manufacture Markov rarity: {unm_hits:?}"
        );
    }

    #[test]
    fn fable_r2_p0_2_and_p1_8_9_10_11_26_regressions() {
        // 1. P0-2: Control-char and >128-byte source names NEVER collide with valid source names!
        let mut acc = OpSequenceAccumulator::default();
        let overlong_a = format!("{}_a", "s".repeat(130));
        let overlong_b = format!("{}_b", "s".repeat(130));
        acc.record("alice", "aws_cloudtrail\x07", "ListUsers", true, false, false, Some("AccessDenied"), T0, T0, Some("ctrl-1"), None, None);
        acc.record("alice", "aws_cloudtrail\x00", "ListSecrets", true, false, false, Some("AccessDenied"), T0 + 1_000, T0 + 1_000, Some("ctrl-2"), None, None);
        acc.record("alice", &overlong_a, "ListRoles", true, false, false, Some("AccessDenied"), T0 + 2_000, T0 + 2_000, Some("over-1"), None, None);
        acc.record("alice", &overlong_b, "GetRole", true, false, false, Some("AccessDenied"), T0 + 3_000, T0 + 3_000, Some("over-2"), None, None);
        acc.record("alice", "aws_cloudtrail", "PutRolePolicy", false, true, true, None, T0 + 5_000, T0 + 5_000, Some("valid-priv"), None, None);
        let deltas = acc.finish();
        assert_eq!(
            deltas.len(),
            1,
            "control-char and >128-byte sources must be rejected BEFORE accumulation: {deltas:?}"
        );
        assert_eq!(deltas[0].source_name, "aws_cloudtrail");

        // 2. P1-8: Single giant partition checkpoint strictly <= 32 KiB + exact incremental RAM accounting!
        let mut big = OpSequenceReducerState::with_max_ram_bytes(2 * 1024 * 1024);
        let mut single_part_events = Vec::with_capacity(6_000);
        for i in 0..6_000u64 {
            single_part_events.push(OpSequenceDelta {
                subject: format!("user-{}", i % 300),
                source_name: "aws_cloudtrail".into(),
                operation: format!("unique_op_{}", i % 1_800),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + (i as i64) * 500,
                ingest_time_ms: T0 + (i as i64) * 500,
                event_uid: Some(format!("sp-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        let start = std::time::Instant::now();
        let _ = big.fold_op_events(1, &single_part_events, |_| OpEventPolicy::live_normal());
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "P1-10 saturated 1,800-op churn too slow: {elapsed:?}"
        );
        assert_eq!(
            big.estimated_ram_bytes(),
            big.recompute_exact_ram_bytes(),
            "incremental O(1) RAM tracker drifted from exact heap bytes!"
        );
        assert!(big.estimated_ram_bytes() <= big.max_ram_bytes());

        let bounded_ckpt = big.to_checkpoint_bounded(32 * 1024);
        let encoded_len = serde_json::to_vec(&bounded_ckpt).unwrap().len();
        assert!(
            encoded_len <= 32 * 1024,
            "P1-8 single-partition checkpoint bypassed hard 32 KiB cap: {encoded_len} bytes"
        );
        let decoded: OpSequenceCheckpointState =
            serde_json::from_slice(&serde_json::to_vec(&bounded_ckpt).unwrap())
                .expect("bounded checkpoint must deserialize cleanly");
        let mut restored = OpSequenceReducerState::with_max_ram_bytes(256 * 1024);
        restored.restore_from_checkpoint(decoded);
        assert!(restored.estimated_ram_bytes() <= restored.max_ram_bytes());
        assert_eq!(restored.estimated_ram_bytes(), restored.recompute_exact_ram_bytes());

        // 3. P1-9: Oversized tuple elements AND >4 MiB cumulative op_sequence_state rejected during parse!
        let oversized_subj_key = "x".repeat(300);
        let bad_tuple_ckpt = format!(
            r#"{{"partitions":[[1,"aws_cloudtrail",{{"probe_entities":[["{oversized_subj_key}",{{"denied_ops":[],"max_event_time_ms":0,"last_access_seq":1,"cooldowns":[]}}]]}}]],"access_seq":1}}"#
        );
        assert!(
            serde_json::from_str::<OpSequenceCheckpointState>(&bad_tuple_ckpt).is_err(),
            "P1-9 oversized subject key inside checkpoint tuple MUST be rejected during streaming parse"
        );
        let oversized_bigram_op = "o".repeat(200);
        let bad_bigram_ckpt = format!(
            r#"{{"partitions":[[1,"aws_cloudtrail",{{"part_bigrams":[["{oversized_bigram_op}","b",1,1]]}}]],"access_seq":1}}"#
        );
        assert!(
            serde_json::from_str::<OpSequenceCheckpointState>(&bad_bigram_ckpt).is_err(),
            "P1-9 oversized bigram key inside checkpoint tuple MUST be rejected during streaming parse"
        );
        // Cumulative > 4 MiB op_sequence_state JSON (many valid partitions with 120-byte bigrams) -> rejected!
        let op_120 = "a".repeat(120);
        let mut over_4m = String::from(r#"{"partitions":["#);
        for p in 0..20usize {
            if p > 0 {
                over_4m.push(',');
            }
            over_4m.push_str(&format!("[{p},\"src_{p}\",{{\"part_bigrams\":["));
            for b in 0..1_000usize {
                if b > 0 {
                    over_4m.push(',');
                }
                over_4m.push_str(&format!("[\"{op_120}\",\"{op_120}\",1,{b}]"));
            }
            over_4m.push_str("]}]");
        }
        over_4m.push_str(r#"],"access_seq":1}"#);
        assert!(over_4m.len() > OP_SEQ_MAX_CHECKPOINT_BYTES);
        assert!(
            serde_json::from_str::<OpSequenceCheckpointState>(&over_4m).is_err(),
            "P1-9 >4 MiB op_sequence_state payload MUST abort during streaming parse"
        );

        // 4. P1-11: Quarantined denied events MUST NOT enter persistent probe history!
        let mut q_red = OpSequenceReducerState::default();
        let q_denied = vec![
            OpSequenceDelta {
                subject: "mallory".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "ListUsers".into(),
                is_denied: true,
                is_success: false,
                is_privileged: false,
                status_code: Some("AccessDenied".into()),
                event_time_ms: T0,
                ingest_time_ms: T0,
                event_uid: Some("qd-1".into()),
                src_ip: None,
                device_hostname: None,
            },
            OpSequenceDelta {
                subject: "mallory".into(),
                source_name: "aws_cloudtrail".into(),
                operation: "ListSecrets".into(),
                is_denied: true,
                is_success: false,
                is_privileged: false,
                status_code: Some("AccessDenied".into()),
                event_time_ms: T0 + 1_000,
                ingest_time_ms: T0 + 1_000,
                event_uid: Some("qd-2".into()),
                src_ip: None,
                device_hostname: None,
            },
        ];
        let q_policy = OpEventPolicy {
            allow_learn: false,
            allow_score: true,
            allow_emit: true,
            allow_advance_frontier: true,
            parser_quarantined: true,
        };
        assert!(q_red.fold_op_events(1, &q_denied, |_| q_policy).is_empty());
        // Follow-up unquarantined privileged success MUST NOT fire using quarantined denied history!
        let clean_priv = vec![OpSequenceDelta {
            subject: "mallory".into(),
            source_name: "aws_cloudtrail".into(),
            operation: "PutRolePolicy".into(),
            is_denied: false,
            is_success: true,
            is_privileged: true,
            status_code: None,
            event_time_ms: T0 + 5_000,
            ingest_time_ms: T0 + 5_000,
            event_uid: Some("cp-1".into()),
            src_ip: None,
            device_hostname: None,
        }];
        let clean_hits = q_red.fold_op_events(1, &clean_priv, |_| OpEventPolicy::live_normal());
        assert!(
            clean_hits.is_empty(),
            "P1-11 quarantined denied events leaked into persistent probe history: {clean_hits:?}"
        );

        // 5. P1-26: Multibyte UTF-8 operation name truncates by UTF-8 BYTES (<= 128) and roundtrips cleanly!
        let multibyte_op = "é".repeat(100); // 100 chars, 200 UTF-8 bytes!
        let mut utf8_acc = OpSequenceAccumulator::default();
        utf8_acc.record(
            "alice",
            "aws_cloudtrail",
            &multibyte_op,
            false,
            true,
            false,
            None,
            T0,
            T0,
            Some("utf8-1"),
            None,
            None,
        );
        let utf8_deltas = utf8_acc.finish();
        assert_eq!(utf8_deltas.len(), 1);
        assert!(utf8_deltas[0].operation.len() <= MAX_OP_NAME_BYTES);
        let json = serde_json::to_string(&utf8_deltas[0]).expect("serialize multibyte OpSequenceDelta");
        let parsed: OpSequenceDelta =
            serde_json::from_str(&json).expect("deserialize multibyte OpSequenceDelta");
        assert_eq!(parsed.operation, utf8_deltas[0].operation);
    }

    #[test]
    fn fable_r4_p2_10_capacity_saturation_triggers_subject_and_partition_evictions() {
        // P2-10: Dedicated deterministic capacity-saturation test with generous 64 MiB RAM
        // cap (so RAM-pressure eviction NEVER interferes with map capacity saturation!).
        let mut sat = OpSequenceReducerState::with_max_ram_bytes(64 * 1024 * 1024);
        let mut events = Vec::with_capacity(6_500);
        // 500 unique ops on ONE hot subject -> exceeds per-subject 128 unary & bigram caps!
        for i in 0..500u64 {
            events.push(OpSequenceDelta {
                subject: "hot-subject".into(),
                source_name: "aws_cloudtrail".into(),
                operation: format!("hot_op_{i}"),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + (i as i64) * 500,
                ingest_time_ms: T0 + (i as i64) * 500,
                event_uid: Some(format!("h-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        // 6,000 continually changing unique ops -> exceeds partition 4,096 unary & bigram caps!
        for i in 0..6_000u64 {
            events.push(OpSequenceDelta {
                subject: format!("u-{}", i % 20),
                source_name: "aws_cloudtrail".into(),
                operation: format!("part_op_{i}"),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + 300_000 + (i as i64) * 500,
                ingest_time_ms: T0 + 300_000 + (i as i64) * 500,
                event_uid: Some(format!("p-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        let _ = sat.fold_op_events(1, &events, |_| OpEventPolicy::live_normal());
        let part = sat
            .partitions
            .get(&(1, "aws_cloudtrail".to_string()))
            .expect("partition present under generous RAM cap");
        assert!(
            part.subject_unary_evictions > 0 && part.subject_bigram_evictions > 0,
            "per-subject 128 capacity eviction branches must have executed"
        );
        assert!(
            part.partition_unary_evictions > 0 && part.partition_bigram_evictions > 0,
            "partition 4,096 capacity eviction branches must have executed"
        );
        assert!(part.part_unary.len() <= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION);
        assert!(part.part_bigrams.len() <= OP_MARKOV_MAX_BIGRAMS_PER_PARTITION);
        for ent in part.markov_entities.values() {
            assert!(ent.unary.len() <= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY);
            assert!(ent.bigrams.len() <= OP_MARKOV_MAX_BIGRAMS_PER_ENTITY);
        }
        assert_eq!(
            sat.estimated_ram_bytes(),
            sat.recompute_exact_ram_bytes(),
            "O(1) incremental RAM tracker drifted after capacity evictions!"
        );
    }

    #[test]
    fn fable_r3_p1_8_9_28_29_and_p2_10_dual_ceiling_churn_and_checkpoint_roundtrip_property() {
        // 1. Tight 256 KiB RAM-pressure churn test (independent of capacity saturation!).
        let mut churn = OpSequenceReducerState::with_max_ram_bytes(256 * 1024);
        let mut events = Vec::with_capacity(2_500);
        for i in 0..2_500u64 {
            events.push(OpSequenceDelta {
                subject: format!("u-{}", i % 20),
                source_name: "aws_cloudtrail".into(),
                operation: format!("ram_op_{i}"),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + (i as i64) * 500,
                ingest_time_ms: T0 + (i as i64) * 500,
                event_uid: Some(format!("p-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        let _ = churn.fold_op_events(1, &events, |_| OpEventPolicy::live_normal());
        assert!(churn.estimated_ram_bytes() <= churn.max_ram_bytes());
        assert_eq!(
            churn.estimated_ram_bytes(),
            churn.recompute_exact_ram_bytes(),
            "O(1) incremental RAM tracker drifted under tight RAM pressure!"
        );

        // 2. P1-29 exact counterexample: 28 partitions x 4,096 3-byte bigrams -> writer enforces
        //    BOTH encoded bytes AND decoder charge <= 4 MiB so exported checkpoint ALWAYS round-trips!
        let mut p29 = OpSequenceReducerState::with_max_ram_bytes(64 * 1024 * 1024);
        for p in 0..28u64 {
            let mut part = PartitionOpSeqState::default();
            part.last_access_seq = p + 1;
            for b in 0..4_096u64 {
                let p_op = format!("{:03x}", b & 0xfff);
                let c_op = format!("{:03x}", (b.wrapping_mul(17) + 3) & 0xfff);
                part.part_bigram_str_bytes += p_op.capacity() + c_op.capacity();
                part.part_bigrams.insert((p_op, c_op), (1, b + 1));
            }
            let src = format!("src_{p:02}");
            p29.total_partition_bytes += src.capacity() + part.heap_bytes() + 48;
            p29.partitions.insert((p + 1, src), part);
        }
        let ckpt29 = p29.to_checkpoint();
        let bytes29 = serde_json::to_vec(&ckpt29).expect("serialize p29 checkpoint");
        assert!(bytes29.len() <= OP_SEQ_MAX_CHECKPOINT_BYTES);
        assert!(charge_root_checkpoint(&ckpt29) <= OP_SEQ_MAX_CHECKPOINT_BYTES);
        let decoded29: OpSequenceCheckpointState =
            serde_json::from_slice(&bytes29).expect("P1-29 exported checkpoint MUST deserialize cleanly!");
        assert!(!decoded29.is_empty());

        // 3. P1-8 peak-allocation restoration regression: restore a LARGE valid single partition
        //    (4,096 bigrams + 200 entities >> 64 KiB!) into a 64 KiB reducer and assert peak
        //    intermediate allocation NEVER exceeded 64 KiB!
        let mut big_single = OpSequenceReducerState::with_max_ram_bytes(64 * 1024 * 1024);
        let mut big_part = PartitionOpSeqState::default();
        big_part.last_access_seq = 1;
        for b in 0..4_096u64 {
            let p_op = format!("prev_op_{b:04}");
            let c_op = format!("curr_op_{b:04}");
            big_part.part_bigram_str_bytes += p_op.capacity() + c_op.capacity();
            big_part.part_bigrams.insert((p_op, c_op), (1, b + 1));
        }
        for e in 0..200u64 {
            let mut m = EntityMarkovState::default();
            m.last_access_seq = e + 1;
            for k in 0..16u64 {
                let op = format!("ent_op_{e}_{k}");
                m.unary_str_bytes += op.capacity();
                m.unary.insert(op, 1);
            }
            let subj = format!("user-{e}@corp.example");
            big_part.markov_bytes += subj.capacity() + m.heap_bytes() + 32;
            big_part.markov_entities.insert(subj, m);
        }
        assert!(
            big_part.heap_bytes() > 512 * 1024,
            "fixture partition must greatly exceed 64 KiB: {}",
            big_part.heap_bytes()
        );
        big_single.total_partition_bytes += "aws_cloudtrail".len() + big_part.heap_bytes() + 48;
        big_single
            .partitions
            .insert((1, "aws_cloudtrail".to_string()), big_part);
        let big_ckpt = big_single.to_checkpoint();
        let mut tiny_restore = OpSequenceReducerState::with_max_ram_bytes(64 * 1024);
        tiny_restore.restore_from_checkpoint(big_ckpt);
        assert!(
            tiny_restore.peak_restore_bytes <= 64 * 1024,
            "P1-8 peak allocation during single-partition restore exceeded 64 KiB cap: {}",
            tiny_restore.peak_restore_bytes
        );
        assert!(tiny_restore.estimated_ram_bytes() <= 64 * 1024);
        assert_eq!(
            tiny_restore.estimated_ram_bytes(),
            tiny_restore.recompute_exact_ram_bytes()
        );

        // 4. P1-28 exact counterexample: single partition with JSON-escaped quotes/backslashes
        //    in source name under tight 16 KiB budget MUST terminate cleanly and round-trip!
        let mut p28 = OpSequenceReducerState::with_max_ram_bytes(4 * 1024 * 1024);
        let escaped_src = r#"src"with\"quotes\\and\slashes\escaped"name"#;
        assert!(canonicalize_strict_source_name(escaped_src).is_some());
        let mut esc_events = Vec::with_capacity(600);
        for i in 0..600u64 {
            esc_events.push(OpSequenceDelta {
                subject: format!("actor-{}", i % 100),
                source_name: escaped_src.into(),
                operation: format!("op_{}", i % 120),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + (i as i64) * 500,
                ingest_time_ms: T0 + (i as i64) * 500,
                event_uid: Some(format!("e-{i}")),
                src_ip: None,
                device_hostname: None,
            });
        }
        let _ = p28.fold_op_events(1, &esc_events, |_| OpEventPolicy::live_normal());
        let ckpt28 = p28.to_checkpoint_bounded(16 * 1024);
        let bytes28 = serde_json::to_vec(&ckpt28).expect("serialize escaped-src checkpoint");
        assert!(
            bytes28.len() <= 16 * 1024,
            "P1-28 escaped-source checkpoint exceeded 16 KiB: {}",
            bytes28.len()
        );
        let _: OpSequenceCheckpointState =
            serde_json::from_slice(&bytes28).expect("P1-28 escaped-source checkpoint MUST round-trip!");

        // 5. P1-9: Grammar-exact pre-serde scanner tests:
        //    (a) >64-byte field key rejected
        //    (b) oversized unknown field rejected by BoundedSkipSeed
        //    (c) literal `"op_sequence_state"` >4 MiB rejected
        //    (d) Unicode-escaped `"\u006fp_sequence_state"` >4 MiB rejected!
        //    (e) duplicate key `{"op_sequence_state":{},"op_sequence_state":{...huge...}}` rejected!
        //    (f) non-object root `[...]` rejected!
        //    (g) giant raw escaped nested key inside `op_sequence_state` rejected BEFORE Serde scratch!
        let giant_key = "k".repeat(128);
        let bad_key_json = format!(r#"{{"{giant_key}":1,"partitions":[],"access_seq":1}}"#);
        assert!(serde_json::from_str::<OpSequenceCheckpointState>(&bad_key_json).is_err());

        let huge_unknown = "z".repeat(OP_SEQ_MAX_CHECKPOINT_BYTES + 1024);
        let bad_unknown_json = format!(r#"{{"unknown_blob":"{huge_unknown}","partitions":[]}}"#);
        assert!(serde_json::from_str::<OpSequenceCheckpointState>(&bad_unknown_json).is_err());

        let ext_literal = format!(r#"{{"other":1,"op_sequence_state":{bad_unknown_json}}}"#);
        assert!(verify_op_sequence_section_encoded_bytes(
            ext_literal.as_bytes(),
            OP_SEQ_MAX_CHECKPOINT_BYTES
        )
        .is_err());

        let ext_escaped =
            format!(r#"{{"other":1,"\u006fp_sequence_state":{bad_unknown_json}}}"#);
        assert!(
            verify_op_sequence_section_encoded_bytes(
                ext_escaped.as_bytes(),
                OP_SEQ_MAX_CHECKPOINT_BYTES
            )
            .is_err(),
            "P1-9 Unicode-escaped op_sequence_state key MUST be caught by pre-serde scanner!"
        );

        let ext_dup = format!(
            r#"{{"op_sequence_state":{{}},"op_sequence_state":{bad_unknown_json}}}"#
        );
        assert!(
            verify_op_sequence_section_encoded_bytes(
                ext_dup.as_bytes(),
                OP_SEQ_MAX_CHECKPOINT_BYTES
            )
            .is_err(),
            "P1-9 duplicate op_sequence_state key MUST NOT bypass encoded byte limit!"
        );

        assert!(
            verify_op_sequence_section_encoded_bytes(b"[[], 1]", OP_SEQ_MAX_CHECKPOINT_BYTES)
                .is_err(),
            "P1-9 non-object positional JSON array root MUST be rejected!"
        );

        let giant_escaped_nested_key = r#"\u0061"#.repeat(80); // 480 raw bytes > 386 cap!
        let ext_nested_key = format!(
            r#"{{"op_sequence_state":{{"{giant_escaped_nested_key}":1,"partitions":[]}}}}"#
        );
        assert!(
            verify_op_sequence_section_encoded_bytes(
                ext_nested_key.as_bytes(),
                OP_SEQ_MAX_CHECKPOINT_BYTES
            )
            .is_err(),
            "P1-9 oversized raw escaped nested key MUST be rejected before Serde scratch allocation!"
        );
    }

    #[test]
    fn fable_r5_p2_37_pre_scanner_rejects_excessive_nesting_with_fixed_stack() {
        // 20 nested objects exceed MAX_SKIP_DEPTH (16) -> rejected immediately during pre-scan!
        let mut deep = String::from(r#"{"op_sequence_state":"#);
        for _ in 0..20 {
            deep.push_str(r#"{"a":"#);
        }
        deep.push('1');
        for _ in 0..20 {
            deep.push('}');
        }
        deep.push('}');
        let err = verify_op_sequence_section_encoded_bytes(
            deep.as_bytes(),
            OP_SEQ_MAX_CHECKPOINT_BYTES,
        )
        .expect_err("nesting > MAX_SKIP_DEPTH must be rejected during pre-scan");
        assert!(err.contains("nesting depth"), "unexpected error: {err}");

        // Valid depth (<= 9 for real checkpoints) still passes cleanly.
        let mut reducer = OpSequenceReducerState::default();
        let evs = vec![OpSequenceDelta {
            subject: "alice".into(),
            source_name: "aws_cloudtrail".into(),
            operation: "ListBuckets".into(),
            is_denied: false,
            is_success: true,
            is_privileged: false,
            status_code: None,
            event_time_ms: T0,
            ingest_time_ms: T0,
            event_uid: Some("u1".into()),
            src_ip: None,
            device_hostname: None,
        }];
        let _ = reducer.fold_op_events(1, &evs, |_| OpEventPolicy::live_normal());
        let valid_ext = serde_json::json!({ "op_sequence_state": reducer.to_checkpoint() });
        let valid_bytes = serde_json::to_vec(&valid_ext).unwrap();
        verify_op_sequence_section_encoded_bytes(&valid_bytes, OP_SEQ_MAX_CHECKPOINT_BYTES)
            .expect("valid real checkpoint must pass fixed-stack pre-scan");
    }

    #[test]
    fn fable_r5_p2_38_constrained_restore_prioritizes_recency_and_frequency_over_lexical_order() {
        let mut full = OpSequenceReducerState::with_max_ram_bytes(16 * 1024 * 1024);
        let mut part = PartitionOpSeqState::default();
        part.last_access_seq = 10_000;

        // Seed 160 stale early-alphabet Markov entities ("aaa-stale-000"..) AND 1 freshest
        // late-alphabet entity ("zzz-freshest-actor") with highest last_access_seq!
        for i in 0..160u64 {
            let mut m = EntityMarkovState::default();
            m.last_access_seq = i + 1;
            m.total_ops = 10;
            for k in 0..8u64 {
                let op = format!("stale_op_{i}_{k}");
                m.unary_str_bytes += op.capacity();
                m.unary.insert(op, 1);
            }
            let subj = format!("aaa-stale-{i:03}@corp.example");
            part.markov_bytes += subj.capacity() + m.heap_bytes() + 32;
            part.markov_entities.insert(subj, m);
        }
        let mut fresh_m = EntityMarkovState::default();
        fresh_m.last_access_seq = 999_999;
        fresh_m.total_ops = 500;
        let hp = "zzz_hot_prev".to_string();
        let hc = "zzz_hot_curr".to_string();
        fresh_m.ft_str_bytes += hp.capacity();
        fresh_m.from_totals.insert(hp.clone(), 420);
        fresh_m.bigram_str_bytes += hp.capacity() + hc.capacity();
        fresh_m.bigrams.insert((hp, hc), (420, 999_999));
        let fresh_subj = "zzz-freshest-actor@corp.example".to_string();
        part.markov_bytes += fresh_subj.capacity() + fresh_m.heap_bytes() + 32;
        part.markov_entities.insert(fresh_subj.clone(), fresh_m);

        // Seed 600 cold early-alphabet partition bigrams ("aaa_prev_000" -> "aaa_curr_000", cnt=1)
        // AND 1 hot late-alphabet transition ("zzz_prev_hot" -> "zzz_curr_hot", cnt=5000)!
        for b in 0..600u64 {
            let p = format!("aaa_prev_{b:04}");
            let c = format!("aaa_curr_{b:04}");
            part.part_bigram_str_bytes += p.capacity() + c.capacity();
            part.part_bigrams.insert((p, c), (1, b + 1));
        }
        let p_hot = "zzz_prev_hot".to_string();
        let c_hot = "zzz_curr_hot".to_string();
        part.part_bigram_str_bytes += p_hot.capacity() + c_hot.capacity();
        part.part_bigrams.insert((p_hot, c_hot), (5_000, 999_999));

        full.total_partition_bytes += "aws_cloudtrail".len() + part.heap_bytes() + 48;
        full.partitions
            .insert((1, "aws_cloudtrail".to_string()), part);

        // Export sorts lexicographically ("aaa-*" first, "zzz-*" dead last!).
        let ckpt = full.to_checkpoint();
        assert_eq!(
            ckpt.partitions[0].2.markov_entities.last().unwrap().0,
            fresh_subj,
            "checkpoint wire serialization places freshest entity lexicographically last"
        );

        // Restore under tight 64 KiB budget: freshest late-alphabet entity AND hottest
        // late-alphabet transition MUST survive ahead of stale early-alphabet entries!
        let mut constrained = OpSequenceReducerState::with_max_ram_bytes(64 * 1024);
        constrained.restore_from_checkpoint(ckpt);
        assert!(constrained.estimated_ram_bytes() <= 64 * 1024);
        assert!(
            constrained.has_markov_entity(1, "aws_cloudtrail", &fresh_subj),
            "freshest late-alphabet entity MUST survive tight-budget restoration!"
        );
        assert!(
            constrained.has_partition_bigram(1, "aws_cloudtrail", "zzz_prev_hot", "zzz_curr_hot"),
            "hottest late-alphabet partition bigram MUST survive tight-budget restoration!"
        );
        assert!(
            !constrained.has_markov_entity(1, "aws_cloudtrail", "aaa-stale-000@corp.example"),
            "stalest early-alphabet entity should be shed when budget is constrained"
        );
    }

    #[test]
    fn nan_6267_fable_r1_p1_5_and_p2_1_op_seq_ip_restore_hostname_and_collapse() {
        // P1-5: IP-subject omits redundant `src_ip` on wire and restores it on both signal types;
        // non-IP subject retains both `src_ip` and `device_hostname` even when equal to subject!
        let mut acc = OpSequenceAccumulator::default();
        acc.record(
            "wkstn-01",
            "aws_cloudtrail",
            "GetCallerIdentity",
            false,
            true,
            false,
            None,
            T0,
            T0,
            Some("u-host"),
            Some("10.0.0.9"),
            Some("wkstn-01"),
        );
        acc.record(
            "198.51.100.5",
            "aws_cloudtrail",
            "ListUsers",
            true,
            false,
            false,
            Some("AccessDenied"),
            T0 + 1_000,
            T0 + 1_000,
            Some("u-ip-d1"),
            Some("198.51.100.5"),
            Some("edge-gw-01"),
        );
        let wire = acc.finish();
        let host_ev = wire.iter().find(|e| e.subject == "wkstn-01").unwrap();
        assert_eq!(host_ev.device_hostname.as_deref(), Some("wkstn-01"), "device_hostname must NOT be stripped");
        assert_eq!(host_ev.src_ip.as_deref(), Some("10.0.0.9"));
        let ip_ev = wire.iter().find(|e| e.subject == "198.51.100.5").unwrap();
        assert_eq!(ip_ev.src_ip, None, "IP-subject duplicate src_ip omitted on wire");
        assert_eq!(ip_ev.device_hostname.as_deref(), Some("edge-gw-01"));

        // Verify IP-subject restores `src_ip` on BOTH AccessDeniedThenPrivSuccess AND RareOpTransition!
        let mut reducer = OpSequenceReducerState::default();
        let mut warm = OpSequenceAccumulator::default();
        let mut t = T0;
        for i in 0..30 {
            for op in ["GetCallerIdentity", "DescribeInstances", "ListRoles", "GetRole"] {
                t += 2_000;
                warm.record("198.51.100.5", "aws_cloudtrail", op, false, true, false, None, t, t, Some(&format!("w-{i}-{op}")), Some("198.51.100.5"), None);
            }
        }
        assert!(reducer.fold_op_events(1, &warm.finish(), |_| OpEventPolicy::live_normal()).is_empty());

        let mut atk = OpSequenceAccumulator::default();
        t += 60_000;
        atk.record("198.51.100.5", "aws_cloudtrail", "ListUsers", true, false, false, Some("AccessDenied"), t, t, Some("d1"), Some("198.51.100.5"), None);
        atk.record("198.51.100.5", "aws_cloudtrail", "ListSecrets", true, false, false, Some("AccessDenied"), t + 2_000, t + 2_000, Some("d2"), Some("198.51.100.5"), None);
        atk.record("198.51.100.5", "aws_cloudtrail", "PutRolePolicy", false, true, true, None, t + 4_000, t + 4_000, Some("p1"), Some("198.51.100.5"), None);
        atk.record("198.51.100.5", "aws_cloudtrail", "GetCallerIdentity", false, true, false, None, t + 20 * 60_000, t + 20 * 60_000, Some("m1"), Some("198.51.100.5"), None);
        atk.record("198.51.100.5", "aws_cloudtrail", "CreateAccessKey", false, true, true, None, t + 20 * 60_000 + 3_000, t + 20 * 60_000 + 3_000, Some("m2"), Some("198.51.100.5"), None);
        let hits = reducer.fold_op_events(1, &atk.finish(), |_| OpEventPolicy::live_normal());
        let probe_hit = hits
            .iter()
            .find(|h| h.kind == OpSequenceSignalKind::AccessDeniedThenPrivSuccess)
            .expect("expected AccessDeniedThenPrivSuccess hit");
        assert_eq!(probe_hit.src_ip.as_deref(), Some("198.51.100.5"), "IP-subject src_ip must be restored on probe hit");
        let markov_hit = hits
            .iter()
            .find(|h| h.kind == OpSequenceSignalKind::RareOpTransition)
            .expect("expected RareOpTransition hit");
        assert_eq!(markov_hit.src_ip.as_deref(), Some("198.51.100.5"), "IP-subject src_ip must be restored on markov hit");

        // P2-1: Consecutive benign-op collapse keeps first 3 occurrences (preserving `ent_unary_cnt >= 3`
        // habitual checks + A->A self-loop), collapses 4th+ updating `event_uid`, does NOT collapse across
        // `dt > OP_SEQ_WINDOW_MS`, and does NOT collapse across mismatched clock validity!
        let mut col = OpSequenceAccumulator::default();
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, T0, T0, Some("c1"), None, None);
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, T0 + 1_000, T0 + 1_000, Some("c2"), None, None);
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, T0 + 2_000, T0 + 2_000, Some("c3"), None, None);
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, T0 + 3_000, T0 + 3_000, Some("c4"), None, None);
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, T0 + 4_000, T0 + 4_000, Some("c4b"), None, None);
        // Beyond OP_SEQ_WINDOW_MS: must NOT collapse!
        let after_win = T0 + 4_000 + OP_SEQ_WINDOW_MS + 1_000;
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, after_win, after_win, Some("c5-after-win"), None, None);
        // Mismatched clock validity (ingest_time_ms == 0 vs > 0): must NOT collapse!
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, after_win + 1_000, 0, Some("c6-zero-ing"), None, None);
        // Future-skewed event (> 300s ahead of ingest_time_ms): must NOT collapse!
        col.record("alice", "aws_cloudtrail", "DescribeInstances", false, true, false, None, after_win + 400_000, after_win + 1_000, Some("c7-skew"), None, None);

        let col_wire = col.finish();
        assert_eq!(col_wire.len(), 6, "expected [c1, c2, c4b(collapsed c3..c4b), c5, c6, c7], got: {col_wire:?}");
        assert_eq!(col_wire[0].event_uid.as_deref(), Some("c1"));
        assert_eq!(col_wire[1].event_uid.as_deref(), Some("c2"));
        assert_eq!(col_wire[2].event_uid.as_deref(), Some("c4b"), "collapsed run must keep latest event_uid");
        assert_eq!(col_wire[2].event_time_ms, T0 + 4_000);
        assert_eq!(col_wire[3].event_uid.as_deref(), Some("c5-after-win"));
        assert_eq!(col_wire[4].event_uid.as_deref(), Some("c6-zero-ing"));
        assert_eq!(col_wire[5].event_uid.as_deref(), Some("c7-skew"));
    }

    fn probe_hits(events: &[OpSequenceDelta]) -> Vec<OpSequenceSignalHit> {
        OpSequenceReducerState::default()
            .fold_op_events(1, events, |_| OpEventPolicy::live_normal())
            .into_iter()
            .filter(|h| h.kind == OpSequenceSignalKind::AccessDeniedThenPrivSuccess)
            .collect()
    }

    fn rec_op(acc: &mut OpSequenceAccumulator, subj: &str, op: &str, denied: bool, ts: i64) {
        acc.record(
            subj,
            "aws_cloudtrail",
            op,
            denied,
            !denied,
            !denied,
            denied.then_some("AccessDenied"),
            ts,
            ts,
            Some(&format!("{subj}-{op}-{ts}")),
            None,
            None,
        );
    }

    #[test]
    fn probe_burst_cannot_push_out_the_privileged_success() {
        // 1. 200 distinct denied probes, then success.
        let mut acc = OpSequenceAccumulator::default();
        for i in 0..200 {
            rec_op(&mut acc, "mallory", &format!("Probe{i}"), true, T0 + i * 100);
        }
        rec_op(&mut acc, "mallory", "PutRolePolicy", false, T0 + 30_000);
        let wire = acc.finish();
        assert!(wire.len() <= MAX_OP_SEQ_EVENTS_PER_ACTOR);
        assert_eq!(probe_hits(&wire).len(), 1, "distinct-op burst hid the success");

        // 2. Two distinct probes padded with repeats of one op.
        let mut acc = OpSequenceAccumulator::default();
        rec_op(&mut acc, "mallory", "ListSecrets", true, T0);
        for i in 0..200 {
            rec_op(&mut acc, "mallory", "ListUsers", true, T0 + 100 + i * 100);
        }
        rec_op(&mut acc, "mallory", "PutRolePolicy", false, T0 + 30_000);
        assert_eq!(probe_hits(&acc.finish()).len(), 1, "repeated-op burst hid the success");

        // 3. A burst AFTER the success must not erase the probes that preceded it.
        let mut acc = OpSequenceAccumulator::default();
        rec_op(&mut acc, "mallory", "ListSecrets", true, T0);
        rec_op(&mut acc, "mallory", "ListUsers", true, T0 + 100);
        rec_op(&mut acc, "mallory", "PutRolePolicy", false, T0 + 200);
        for i in 0..200 {
            rec_op(&mut acc, "mallory", &format!("Probe{}", i % 90), true, T0 + 1_000 + i * 100);
        }
        let hits = probe_hits(&acc.finish());
        assert!(hits.iter().any(|h| h.object.ends_with("->putrolepolicy")), "{hits:?}");
    }

    #[test]
    fn probe_burst_at_the_segment_ceiling_keeps_the_same_actors_privileged_success() {
        let mut acc = OpSequenceAccumulator::default();
        for a in 0..(MAX_OP_SEQ_EVENTS_PER_SEGMENT / MAX_OP_SEQ_EVENTS_PER_ACTOR) {
            for i in 0..MAX_OP_SEQ_EVENTS_PER_ACTOR {
                rec_op(&mut acc, &format!("a-{a}"), &format!("Probe{i}"), true, T0 + i as i64);
            }
        }
        rec_op(&mut acc, "a-0", "PutRolePolicy", false, T0 + 30_000);
        let wire = acc.finish();
        assert!(wire.len() <= MAX_OP_SEQ_EVENTS_PER_SEGMENT);
        assert_eq!(probe_hits(&wire).len(), 1);
    }

    /// Fold with the reducer's real clock policy instead of "everything is live".
    fn probe_hits_with_reducer_policy(events: &[OpSequenceDelta]) -> Vec<OpSequenceSignalHit> {
        use crate::storage::behavior_ledger::{derive_op_event_policy, BehaviorLedgerConfig};
        let cfg = BehaviorLedgerConfig::default();
        let max_ing = events.iter().map(|e| e.ingest_time_ms).max().unwrap_or(0);
        OpSequenceReducerState::default()
            .fold_op_events(1, events, |e| {
                derive_op_event_policy(&cfg, e, false, max_ing, &HashSet::new())
            })
            .into_iter()
            .filter(|h| h.kind == OpSequenceSignalKind::AccessDeniedThenPrivSuccess)
            .collect()
    }

    fn rec_op_ingest(acc: &mut OpSequenceAccumulator, op: &str, denied: bool, ts: i64, ingest: i64) {
        let uid = format!("{op}-{ts}");
        let code = denied.then_some("AccessDenied");
        acc.record(
            "mallory", "aws_cloudtrail", op, denied, !denied, !denied, code, ts, ingest,
            Some(&uid), None, None,
        );
    }

    #[test]
    fn full_buffer_keeps_probes_the_reducer_would_accept() {
        // (event clock ahead of ours, ingest time present on the probes)
        for (ahead_ms, has_ingest) in [(3_600_000i64, true), (0, false), (3_600_000, false)] {
            let mut acc = OpSequenceAccumulator::default();
            // An unrelated record supplies the segment's ingest time.
            rec_op(&mut acc, "bystander", "GetObject", false, T0);
            // Exactly full, so the privileged success is what forces something out.
            for i in 0..MAX_OP_SEQ_EVENTS_PER_ACTOR as i64 {
                let ts = T0 + i * 100;
                let ing = if has_ingest { ts } else { 0 };
                rec_op_ingest(&mut acc, &format!("Probe{i}"), true, ts + ahead_ms, ing);
            }
            let ts = T0 + 30_000;
            let ing = if has_ingest { ts } else { 0 };
            rec_op_ingest(&mut acc, "PutRolePolicy", false, ts + ahead_ms, ing);
            let wire = acc.finish();
            assert_eq!(
                probe_hits_with_reducer_policy(&wire).len(),
                1,
                "ahead={ahead_ms} has_ingest={has_ingest}"
            );
        }
    }

    #[test]
    fn future_dated_denials_are_shed_first_and_one_at_a_time() {
        let mut acc = OpSequenceAccumulator::default();
        rec_op(&mut acc, "mallory", "ListSecrets", true, T0);
        rec_op(&mut acc, "mallory", "ListUsers", true, T0 + 100);
        let far = T0 + 30 * 86_400_000;
        for i in 0..62i64 {
            rec_op_ingest(&mut acc, &format!("Junk{i}"), true, far + i, T0 + 200);
        }
        let key = ("mallory".to_string(), "aws_cloudtrail".to_string());
        assert_eq!(acc.by_actor[&key].len(), MAX_OP_SEQ_EVENTS_PER_ACTOR);
        rec_op(&mut acc, "mallory", "PutRolePolicy", false, T0 + 1_000);
        let buf = &acc.by_actor[&key];
        assert_eq!(buf.len(), MAX_OP_SEQ_EVENTS_PER_ACTOR, "only one event may be given up");
        assert_eq!(buf.iter().filter(|e| e.event_time_ms >= far).count(), 61);
        assert_eq!(probe_hits_with_reducer_policy(&acc.finish()).len(), 1);
    }

    #[test]
    fn segment_ceiling_filled_by_one_group_does_not_drop_another_actors_success() {
        let mut acc = OpSequenceAccumulator::default();
        rec_op(&mut acc, "mallory", "ListSecrets", true, T0);
        rec_op(&mut acc, "mallory", "ListUsers", true, T0 + 100);
        let mut a = 0;
        while acc.total_buffered < MAX_OP_SEQ_EVENTS_PER_SEGMENT {
            for i in 0..MAX_OP_SEQ_EVENTS_PER_ACTOR {
                rec_op(&mut acc, &format!("noise-{a}"), &format!("Probe{i}"), true, T0 + i as i64);
            }
            a += 1;
        }
        rec_op(&mut acc, "mallory", "PutRolePolicy", false, T0 + 30_000);
        // An actor with no buffered event yet gets its success in too.
        rec_op(&mut acc, "late", "PutRolePolicy", false, T0 + 30_000);
        let wire = acc.finish();
        assert!(wire.len() <= MAX_OP_SEQ_EVENTS_PER_SEGMENT);
        let hits = probe_hits(&wire);
        assert_eq!(hits.iter().filter(|h| h.subject == "mallory").count(), 1, "{hits:?}");
        assert!(wire.iter().any(|e| e.subject == "late"));
        for a in 0..a {
            let name = format!("noise-{a}");
            let left = wire.iter().filter(|e| e.subject == name && e.is_denied).count();
            assert!(left >= 2, "{name} kept {left}");
        }
    }

    #[test]
    fn full_actor_at_the_segment_ceiling_costs_other_actors_nothing() {
        let mut acc = OpSequenceAccumulator::default();
        // Distinct privileged successes: nothing in this buffer can be given up.
        for i in 0..MAX_OP_SEQ_EVENTS_PER_ACTOR {
            rec_op(&mut acc, "bob", &format!("PutRolePolicy{i}"), false, T0 + i as i64);
        }
        let mut a = 0;
        while acc.total_buffered < MAX_OP_SEQ_EVENTS_PER_SEGMENT {
            for i in 0..MAX_OP_SEQ_EVENTS_PER_ACTOR {
                rec_op(&mut acc, &format!("noise-{a}"), &format!("Probe{i}"), true, T0 + i as i64);
            }
            a += 1;
        }
        for i in 0..10 {
            rec_op(&mut acc, "bob", &format!("AttachRolePolicy{i}"), false, T0 + 30_000 + i);
        }
        assert_eq!(acc.dropped_priority, 10);
        assert_eq!(acc.total_buffered, MAX_OP_SEQ_EVENTS_PER_SEGMENT);
        assert!(acc.by_actor.values().all(|v| v.len() == MAX_OP_SEQ_EVENTS_PER_ACTOR));
    }
}
