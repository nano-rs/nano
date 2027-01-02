// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

//! Standalone lossless `Fixed16DeltaZstd` codec for 16-byte event `_id` columns (`NAN-6527`).
//!
//! Exploits the monotonic RFC 9562 `UUIDv8` tail layout (`shard_id:10 | boot_nonce:16 | seq:36`)
//! while preserving 100% bit-for-bit lossless identity for EVERY 16-byte input (monotonic UUIDv8,
//! multi-shard interleaved stripes, arrival-jitter reordered stripes, legacy random UUIDv8,
//! arbitrary UUIDv4/UUIDv7, and edge-case raw byte sequences):
//!
//! - **Per-stream `(class_slot:12, shard_id:10, boot_nonce:16)` dictionary** (up to 256 streams,
//!   5 bytes/entry): eliminates multi-pod sequence bounces when compacted segments interleave rows
//!   from multiple ingest pods sorted by `event_time_ms`.
//! - **Signed zigzag varint deltas** on both global `event_time_ms` (`ts48`) and per-stream
//!   `seq36`: handles arrival-jitter reordering (`±200ms+`) cleanly with 1–2 byte raw deltas.
//! - **1-bit `is_monotonic_v8` bitmap** (elided to 0 bytes when all-monotonic or all-verbatim):
//!   legacy random UUIDv8s and arbitrary UUIDv4/UUIDv7 rows are stored verbatim (16-lane
//!   byte-transposed) and reconstructed 100% bit-for-bit identically.
//! - **Adaptive mode racing** (`encode_fixed16_ids_adaptive`): races `Fixed16DeltaZstd` against
//!   plain 16-lane byte-transposed+Zstd and plain raw+Zstd, picking strictly smallest so random
//!   non-UUIDv8 workloads never regress.
//! - **Hard CF4 bounds checks on decode**: validates version, mode, exact row count, tight
//!   per-mode uncompressed byte ceilings, bitmap/stream-index canonical padding, varint lengths,
//!   48-bit timestamp and 36-bit sequence bounds, and zero trailing bytes before/after Zstd
//!   decompression (zero panics, zero OOM on adversarial inputs).

use crate::storage::{zstd_decompress_bounded, zstd_pool, Result, StorageError, MAX_DECOMPRESSED_CHUNK_BYTES};
use crate::types::UUIDV8_SEQ36_MASK;
use std::cmp::Reverse;
use std::collections::HashMap;

/// Wire format version for `Fixed16DeltaZstd` frames.
pub const ID_CODEC_FORMAT_VERSION: u8 = 1;

/// Fixed uncompressed frame preamble length:
/// `version(1) | mode(1) | row_count(4 LE) | uncompressed_len(4 LE)`.
pub const ID_CODEC_HEADER_LEN: usize = 10;

/// Maximum rows accepted in a single encoded/decoded `_id` chunk (`4_000_000 * 16 = 64 MB`,
/// guaranteed strictly below [`MAX_DECOMPRESSED_CHUNK_BYTES`] even with bitmap + dictionary).
pub const ID_CODEC_MAX_ROWS: usize = 4_000_000;

/// Maximum distinct `(class_slot, shard_id, boot_nonce)` monotonic streams tracked per chunk.
/// Any excess streams spill losslessly into the verbatim section.
pub const ID_CODEC_MAX_STREAMS: usize = 256;

const MODE_DELTA_V8: u8 = 1;
const MODE_TRANSPOSED: u8 = 2;
const MODE_RAW: u8 = 3;

const BITMAP_ALL_MONOTONIC: u8 = 0;
const BITMAP_ALL_VERBATIM: u8 = 1;
const BITMAP_MIXED: u8 = 2;

/// Maximum consecutive `|delta_seq36|` considered "monotonic" when auto-classifying streams vs
/// legacy random UUIDv8s. For random 36-bit numbers, `P(|d| <= 2^22) = 1 / 8,192`, yielding
/// near-zero false positives on legacy random UUIDv8 stripes while admitting genuine monotonic
/// streams even across massive arrival jitter or burst gaps.
const MAX_MONOTONIC_SEQ_DELTA: i64 = 1i64 << 22;

const MAX_TS48: i64 = 0x0000_FFFF_FFFF_FFFF;
const MAX_SEQ36: i64 = UUIDV8_SEQ36_MASK as i64;
const STREAM_KEY_MASK: u64 = (1u64 << 38) - 1;

#[inline]
const fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
const fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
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
fn read_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut out: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let Some(&b) = buf.get(*pos) else {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "truncated varint".into(),
            });
        };
        *pos += 1;
        if shift == 63 && b > 1 {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "varint overflows u64".into(),
            });
        }
        out |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
        if shift > 63 {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "varint exceeds 10 bytes".into(),
            });
        }
    }
}

/// Extract `(stream_key_38, ts48, seq36)` if `id` is a valid RFC 9562 `UUIDv8`
/// (`version == 8` and `variant == 0b10`).
#[inline]
fn split_uuidv8(id: &[u8; 16]) -> Option<(u64, u64, u64)> {
    if (id[6] >> 4) != 8 || (id[8] >> 6) != 0b10 {
        return None;
    }
    let ts48: u64 = ((id[0] as u64) << 40)
        | ((id[1] as u64) << 32)
        | ((id[2] as u64) << 24)
        | ((id[3] as u64) << 16)
        | ((id[4] as u64) << 8)
        | (id[5] as u64);
    let class_slot: u64 = (((id[6] & 0x0F) as u64) << 8) | (id[7] as u64);
    let tail_with_var = u64::from_be_bytes([
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    ]);
    let shard_id: u64 = (tail_with_var >> 52) & 0x03FF;
    let boot_nonce: u64 = (tail_with_var >> 36) & 0xFFFF;
    let seq36: u64 = tail_with_var & UUIDV8_SEQ36_MASK;
    let stream_key: u64 = (class_slot << 26) | (shard_id << 16) | boot_nonce;
    Some((stream_key, ts48, seq36))
}

/// Reconstruct an exact 16-byte RFC 9562 `UUIDv8` from `(stream_key_38, ts48, seq36)`.
#[inline]
fn reconstruct_uuidv8(stream_key: u64, ts48: u64, seq36: u64) -> [u8; 16] {
    let class_slot = (stream_key >> 26) & 0x0FFF;
    let shard_id = (stream_key >> 16) & 0x03FF;
    let boot_nonce = stream_key & 0xFFFF;

    let mut b = [0u8; 16];
    b[0] = ((ts48 >> 40) & 0xFF) as u8;
    b[1] = ((ts48 >> 32) & 0xFF) as u8;
    b[2] = ((ts48 >> 24) & 0xFF) as u8;
    b[3] = ((ts48 >> 16) & 0xFF) as u8;
    b[4] = ((ts48 >> 8) & 0xFF) as u8;
    b[5] = (ts48 & 0xFF) as u8;
    b[6] = 0x80 | (((class_slot >> 8) & 0x0F) as u8);
    b[7] = (class_slot & 0xFF) as u8;
    let tail_with_var: u64 =
        0x8000_0000_0000_0000 | (shard_id << 52) | (boot_nonce << 36) | (seq36 & UUIDV8_SEQ36_MASK);
    b[8..16].copy_from_slice(&tail_with_var.to_be_bytes());
    b
}

#[inline]
const fn bits_per_stream_index(stream_count: usize) -> usize {
    if stream_count <= 1 {
        0
    } else if stream_count <= 2 {
        1
    } else if stream_count <= 4 {
        2
    } else if stream_count <= 16 {
        4
    } else {
        8
    }
}

#[inline]
fn packed_stream_index_bytes(monotonic_count: usize, stream_count: usize) -> usize {
    match bits_per_stream_index(stream_count) {
        0 => 0,
        1 => monotonic_count.div_ceil(8),
        2 => monotonic_count.div_ceil(4),
        4 => monotonic_count.div_ceil(2),
        _ => monotonic_count,
    }
}

/// Tight mathematical ceiling on uncompressed `MODE_DELTA_V8` payload bytes for `expected_rows`,
/// enforced BEFORE allocating or invoking Zstd decompression.
#[inline]
fn max_delta_uncompressed_len(expected_rows: usize) -> usize {
    // 1 (bitmap_mode) + 2 (stream_count) + bitmap + stream_dict + per-row worst case (<= 16 B)
    let base = 3usize
        .saturating_add(expected_rows.div_ceil(8))
        .saturating_add(expected_rows.min(ID_CODEC_MAX_STREAMS).saturating_mul(5))
        .saturating_add(expected_rows.saturating_mul(16));
    base.min(MAX_DECOMPRESSED_CHUNK_BYTES)
}

fn write_frame(mode: u8, row_count: usize, uncompressed: &[u8], zstd_level: i32) -> Result<Vec<u8>> {
    if row_count > ID_CODEC_MAX_ROWS {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("row_count {row_count} exceeds maximum {ID_CODEC_MAX_ROWS}"),
        });
    }
    if uncompressed.len() > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "uncompressed payload {} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}",
                uncompressed.len()
            ),
        });
    }
    if row_count == 0 {
        let mut frame = Vec::with_capacity(ID_CODEC_HEADER_LEN);
        frame.push(ID_CODEC_FORMAT_VERSION);
        frame.push(mode);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        return Ok(frame);
    }
    let compressed = zstd_pool::compress(uncompressed, zstd_level)?;
    let mut frame = Vec::with_capacity(ID_CODEC_HEADER_LEN + compressed.len());
    frame.push(ID_CODEC_FORMAT_VERSION);
    frame.push(mode);
    frame.extend_from_slice(&(row_count as u32).to_le_bytes());
    frame.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
    frame.extend_from_slice(&compressed);
    Ok(frame)
}

#[derive(Debug, Clone, Copy)]
struct StreamStats {
    count: u32,
    last_seq: i64,
    small_deltas: u32,
}

fn encode_delta_v8_raw(ids: &[[u8; 16]]) -> Vec<u8> {
    let n = ids.len();
    if n == 0 {
        return Vec::new();
    }

    // Pass 1: discover candidate monotonic UUIDv8 streams keyed by
    // `(class_slot:12, shard_id:10, boot_nonce:16)`.
    let mut stats_by_key: HashMap<u64, StreamStats> = HashMap::new();
    let mut parsed_rows: Vec<Option<(u64, u64, u64)>> = Vec::with_capacity(n);
    for id in ids {
        let parsed = split_uuidv8(id);
        if let Some((key, _ts48, seq36)) = parsed {
            let seq_i64 = seq36 as i64;
            stats_by_key
                .entry(key)
                .and_modify(|st| {
                    let delta = (seq_i64 - st.last_seq).abs();
                    if delta <= MAX_MONOTONIC_SEQ_DELTA {
                        st.small_deltas = st.small_deltas.saturating_add(1);
                    }
                    st.last_seq = seq_i64;
                    st.count = st.count.saturating_add(1);
                })
                .or_insert(StreamStats {
                    count: 1,
                    last_seq: seq_i64,
                    small_deltas: 0,
                });
        }
        parsed_rows.push(parsed);
    }

    // Select genuine monotonic streams deterministically (top-256 by frequency, tie-broken by key).
    let mut admitted: Vec<(u64, u32)> = stats_by_key
        .into_iter()
        .filter_map(|(key, st)| {
            let is_monotonic_stream = (st.count >= 2
                && st.small_deltas.saturating_mul(2) >= st.count - 1)
                || (n <= 4 && st.count >= 1);
            is_monotonic_stream.then_some((key, st.count))
        })
        .collect();
    admitted.sort_unstable_by_key(|&(key, count)| (Reverse(count), key));
    admitted.truncate(ID_CODEC_MAX_STREAMS);

    let stream_count = admitted.len();
    let mut stream_to_idx: HashMap<u64, u8> = HashMap::with_capacity(stream_count);
    for (idx, &(key, _)) in admitted.iter().enumerate() {
        stream_to_idx.insert(key, idx as u8);
    }

    // Pass 2: assign every row either a monotonic stream index or verbatim fallback.
    let mut row_stream: Vec<Option<u8>> = Vec::with_capacity(n);
    let mut monotonic_count = 0usize;
    for parsed in &parsed_rows {
        let assigned = parsed.and_then(|(key, _, _)| stream_to_idx.get(&key).copied());
        if assigned.is_some() {
            monotonic_count += 1;
        }
        row_stream.push(assigned);
    }
    let verbatim_count = n - monotonic_count;

    // Pre-size uncompressed payload buffer.
    let bitmap_mode = if verbatim_count == 0 {
        BITMAP_ALL_MONOTONIC
    } else if monotonic_count == 0 {
        BITMAP_ALL_VERBATIM
    } else {
        BITMAP_MIXED
    };
    let bitmap_bytes = if bitmap_mode == BITMAP_MIXED {
        n.div_ceil(8)
    } else {
        0
    };
    let idx_bytes = packed_stream_index_bytes(monotonic_count, stream_count);
    let mut raw = Vec::with_capacity(
        3 + bitmap_bytes + stream_count * 5 + idx_bytes + monotonic_count * 3 + verbatim_count * 16,
    );

    // 1. `is_monotonic_v8` bitmap.
    raw.push(bitmap_mode);
    if bitmap_mode == BITMAP_MIXED {
        let start = raw.len();
        raw.resize(start + bitmap_bytes, 0u8);
        for (i, assigned) in row_stream.iter().enumerate() {
            if assigned.is_some() {
                raw[start + (i >> 3)] |= 1u8 << (i & 7);
            }
        }
    }

    // 2. Stream dictionary (5 bytes per 38-bit stream key, little-endian).
    raw.extend_from_slice(&(stream_count as u16).to_le_bytes());
    for &(key, _) in &admitted {
        let le = key.to_le_bytes();
        raw.extend_from_slice(&le[..5]);
    }

    // 3. Bit-packed stream indices for monotonic rows (omitted when `stream_count <= 1`).
    let idx_bits = bits_per_stream_index(stream_count);
    if idx_bits > 0 && monotonic_count > 0 {
        let start = raw.len();
        raw.resize(start + idx_bytes, 0u8);
        let mut mono_pos = 0usize;
        for assigned in &row_stream {
            if let Some(s_idx) = *assigned {
                match idx_bits {
                    1 => raw[start + (mono_pos >> 3)] |= (s_idx & 0x01) << (mono_pos & 7),
                    2 => raw[start + (mono_pos >> 2)] |= (s_idx & 0x03) << ((mono_pos & 3) * 2),
                    4 => raw[start + (mono_pos >> 1)] |= (s_idx & 0x0F) << ((mono_pos & 1) * 4),
                    _ => raw[start + mono_pos] = s_idx,
                }
                mono_pos += 1;
            }
        }
    }

    // 4. Global signed zigzag varint deltas for monotonic `ts48` timestamps.
    if monotonic_count > 0 {
        let mut prev_ts: i64 = 0;
        for (parsed, assigned) in parsed_rows.iter().zip(row_stream.iter()) {
            if assigned.is_some() {
                let (_, ts48, _) = parsed.expect("monotonic row is valid UUIDv8");
                let ts = ts48 as i64;
                let delta = ts - prev_ts;
                prev_ts = ts;
                write_varint_u64(zigzag_encode(delta), &mut raw);
            }
        }

        // 5. Per-stream signed zigzag varint deltas for monotonic `seq36` counters.
        let mut prev_seq = [0i64; ID_CODEC_MAX_STREAMS];
        for (parsed, assigned) in parsed_rows.iter().zip(row_stream.iter()) {
            if let Some(s_idx) = *assigned {
                let (_, _, seq36) = parsed.expect("monotonic row is valid UUIDv8");
                let seq = seq36 as i64;
                let slot = s_idx as usize;
                let delta = seq - prev_seq[slot];
                prev_seq[slot] = seq;
                write_varint_u64(zigzag_encode(delta), &mut raw);
            }
        }
    }

    // 6. 16-lane byte-transposed verbatim fallback for non-monotonic / legacy / UUIDv4 / UUIDv7 rows.
    if verbatim_count > 0 {
        for lane in 0..16 {
            for (id, assigned) in ids.iter().zip(row_stream.iter()) {
                if assigned.is_none() {
                    raw.push(id[lane]);
                }
            }
        }
    }

    raw
}

fn encode_transposed_raw(ids: &[[u8; 16]]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(ids.len() * 16);
    for lane in 0..16 {
        for id in ids {
            raw.push(id[lane]);
        }
    }
    raw
}

fn encode_plain_raw(ids: &[[u8; 16]]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(ids.len() * 16);
    for id in ids {
        raw.extend_from_slice(id);
    }
    raw
}

/// Encode 16-byte event IDs using the lossless `Fixed16DeltaZstd` representation.
///
/// Output is decoded 100% bit-for-bit identically by [`decode_fixed16_ids`].
pub fn encode_fixed16_ids(ids: &[[u8; 16]], zstd_level: i32) -> Result<Vec<u8>> {
    if ids.len() > ID_CODEC_MAX_ROWS {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("row_count {} exceeds maximum {ID_CODEC_MAX_ROWS}", ids.len()),
        });
    }
    if ids.is_empty() {
        return write_frame(MODE_DELTA_V8, 0, &[], zstd_level);
    }
    let raw = encode_delta_v8_raw(ids);
    write_frame(MODE_DELTA_V8, ids.len(), &raw, zstd_level)
}

/// Adaptively encode 16-byte event IDs by racing `Fixed16DeltaZstd` against 16-lane
/// byte-transposed+Zstd and plain raw+Zstd, returning `(encoded_bytes, used_delta)` for the
/// strictly smallest representation.
///
/// Output is decoded 100% bit-for-bit identically by [`decode_fixed16_ids`].
pub fn encode_fixed16_ids_adaptive(ids: &[[u8; 16]], zstd_level: i32) -> Result<(Vec<u8>, bool)> {
    if ids.len() > ID_CODEC_MAX_ROWS {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("row_count {} exceeds maximum {ID_CODEC_MAX_ROWS}", ids.len()),
        });
    }
    if ids.is_empty() {
        return Ok((write_frame(MODE_RAW, 0, &[], zstd_level)?, false));
    }

    let delta = encode_fixed16_ids(ids, zstd_level)?;
    let transposed = {
        let transposed_raw = encode_transposed_raw(ids);
        write_frame(MODE_TRANSPOSED, ids.len(), &transposed_raw, zstd_level)?
    };
    let plain = {
        let plain_raw = encode_plain_raw(ids);
        write_frame(MODE_RAW, ids.len(), &plain_raw, zstd_level)?
    };

    let best_non_delta = if transposed.len() <= plain.len() {
        transposed
    } else {
        plain
    };
    if delta.len() < best_non_delta.len() {
        Ok((delta, true))
    } else {
        Ok((best_non_delta, false))
    }
}

/// Decode a frame emitted by [`encode_fixed16_ids`] or [`encode_fixed16_ids_adaptive`], verifying
/// exact `expected_rows` parity and full CF4 corrupt-input bounds checks (never panics, never OOMs).
pub fn decode_fixed16_ids(bytes: &[u8], expected_rows: usize) -> Result<Vec<[u8; 16]>> {
    if expected_rows > ID_CODEC_MAX_ROWS {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("expected_rows {expected_rows} exceeds maximum {ID_CODEC_MAX_ROWS}"),
        });
    }
    if bytes.len() < ID_CODEC_HEADER_LEN {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "truncated frame header: {} bytes (need at least {ID_CODEC_HEADER_LEN})",
                bytes.len()
            ),
        });
    }

    let version = bytes[0];
    if version != ID_CODEC_FORMAT_VERSION {
        return Err(StorageError::UnsupportedVersion(u32::from(version)));
    }
    let mode = bytes[1];
    if !matches!(mode, MODE_DELTA_V8 | MODE_TRANSPOSED | MODE_RAW) {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("unknown codec mode tag {mode}"),
        });
    }

    let row_count = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let uncompressed_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;

    if row_count != expected_rows {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("row count mismatch: header has {row_count}, expected {expected_rows}"),
        });
    }

    if row_count == 0 {
        if uncompressed_len != 0 || bytes.len() != ID_CODEC_HEADER_LEN {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: format!(
                    "non-empty payload on 0-row frame (uncompressed_len={uncompressed_len}, frame_len={})",
                    bytes.len()
                ),
            });
        }
        return Ok(Vec::new());
    }

    let max_allowed = match mode {
        MODE_DELTA_V8 => max_delta_uncompressed_len(expected_rows),
        MODE_TRANSPOSED | MODE_RAW => {
            let exact = expected_rows
                .checked_mul(16)
                .ok_or_else(|| StorageError::Corrupt {
                    kind: "Fixed16IdCodec",
                    detail: "row_count * 16 overflow".into(),
                })?;
            if uncompressed_len != exact {
                return Err(StorageError::Corrupt {
                    kind: "Fixed16IdCodec",
                    detail: format!(
                        "mode {mode} uncompressed_len {uncompressed_len} != expected {exact}"
                    ),
                });
            }
            exact.min(MAX_DECOMPRESSED_CHUNK_BYTES)
        }
        _ => unreachable!(),
    };

    if uncompressed_len == 0 || uncompressed_len > max_allowed {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "uncompressed_len {uncompressed_len} outside valid range 1..={max_allowed} for {expected_rows} rows"
            ),
        });
    }

    let compressed = &bytes[ID_CODEC_HEADER_LEN..];
    if compressed.is_empty() {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "missing compressed Zstd payload".into(),
        });
    }
    let frame_compressed_len = zstd::zstd_safe::find_frame_compressed_size(compressed)
        .map_err(|code| StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("invalid Zstd frame header/body: {}", zstd::zstd_safe::get_error_name(code)),
        })?;
    if frame_compressed_len != compressed.len() {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "trailing bytes after Zstd frame: frame consumes {frame_compressed_len} of {} compressed bytes",
                compressed.len()
            ),
        });
    }
    let raw = zstd_decompress_bounded(compressed, uncompressed_len).map_err(|err| match err {
        StorageError::Io(io_err) => StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("Zstd decompression failed: {io_err}"),
        },
        other => other,
    })?;
    if raw.len() != uncompressed_len {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "decompressed payload length {} != declared uncompressed_len {uncompressed_len}",
                raw.len()
            ),
        });
    }

    match mode {
        MODE_RAW => decode_plain_raw(&raw, expected_rows),
        MODE_TRANSPOSED => decode_transposed_raw(&raw, expected_rows),
        MODE_DELTA_V8 => decode_delta_v8_raw(&raw, expected_rows),
        _ => unreachable!(),
    }
}

fn decode_plain_raw(raw: &[u8], expected_rows: usize) -> Result<Vec<[u8; 16]>> {
    let expected_bytes = expected_rows.checked_mul(16).ok_or_else(|| StorageError::Corrupt {
        kind: "Fixed16IdCodec",
        detail: "row_count * 16 overflow".into(),
    })?;
    if raw.len() != expected_bytes {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("plain payload len {} != expected {expected_bytes}", raw.len()),
        });
    }
    let mut out = Vec::with_capacity(expected_rows);
    for chunk in raw.chunks_exact(16) {
        let mut id = [0u8; 16];
        id.copy_from_slice(chunk);
        out.push(id);
    }
    Ok(out)
}

fn decode_transposed_raw(raw: &[u8], expected_rows: usize) -> Result<Vec<[u8; 16]>> {
    let expected_bytes = expected_rows.checked_mul(16).ok_or_else(|| StorageError::Corrupt {
        kind: "Fixed16IdCodec",
        detail: "row_count * 16 overflow".into(),
    })?;
    if raw.len() != expected_bytes {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "transposed payload len {} != expected {expected_bytes}",
                raw.len()
            ),
        });
    }
    let mut out = vec![[0u8; 16]; expected_rows];
    for lane in 0..16 {
        let base = lane * expected_rows;
        let slice = &raw[base..base + expected_rows];
        for (dst, &byte) in out.iter_mut().zip(slice.iter()) {
            dst[lane] = byte;
        }
    }
    Ok(out)
}

fn decode_delta_v8_raw(raw: &[u8], expected_rows: usize) -> Result<Vec<[u8; 16]>> {
    let mut pos = 0usize;
    let Some(&bitmap_mode) = raw.get(pos) else {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "missing delta bitmap_mode".into(),
        });
    };
    pos += 1;

    let (bitmap_slice, monotonic_count) = match bitmap_mode {
        BITMAP_ALL_MONOTONIC => (&[][..], expected_rows),
        BITMAP_ALL_VERBATIM => (&[][..], 0usize),
        BITMAP_MIXED => {
            let bm_bytes = expected_rows.div_ceil(8);
            let Some(end) = pos.checked_add(bm_bytes).filter(|&e| e <= raw.len()) else {
                return Err(StorageError::Corrupt {
                    kind: "Fixed16IdCodec",
                    detail: "truncated is_monotonic_v8 bitmap".into(),
                });
            };
            let bm = &raw[pos..end];
            pos = end;
            let rem_bits = expected_rows & 7;
            if rem_bits != 0 {
                let valid_mask = (1u8 << rem_bits) - 1;
                if (bm[bm_bytes - 1] & !valid_mask) != 0 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16IdCodec",
                        detail: "non-zero padding bits in is_monotonic_v8 bitmap".into(),
                    });
                }
            }
            let ones: usize = bm.iter().map(|b| b.count_ones() as usize).sum();
            (bm, ones)
        }
        other => {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: format!("invalid bitmap_mode {other}"),
            });
        }
    };
    let verbatim_count = expected_rows - monotonic_count;

    // 2. Read stream dictionary.
    let Some(sc_end) = pos.checked_add(2).filter(|&e| e <= raw.len()) else {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "truncated stream_count".into(),
        });
    };
    let stream_count = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos = sc_end;

    if stream_count > ID_CODEC_MAX_STREAMS {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!("stream_count {stream_count} exceeds maximum {ID_CODEC_MAX_STREAMS}"),
        });
    }
    if stream_count > monotonic_count {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "stream_count {stream_count} exceeds monotonic_count {monotonic_count}"
            ),
        });
    }
    if monotonic_count > 0 && stream_count == 0 {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "monotonic rows present with stream_count == 0".into(),
        });
    }

    let dict_bytes = stream_count * 5;
    let Some(dict_end) = pos.checked_add(dict_bytes).filter(|&e| e <= raw.len()) else {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "truncated stream dictionary".into(),
        });
    };
    let mut streams = [0u64; ID_CODEC_MAX_STREAMS];
    for (slot, chunk) in streams[..stream_count]
        .iter_mut()
        .zip(raw[pos..dict_end].chunks_exact(5))
    {
        let key = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], 0, 0, 0]);
        if (key & !STREAM_KEY_MASK) != 0 {
            return Err(StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "non-zero reserved top bits in stream dictionary entry".into(),
            });
        }
        *slot = key;
    }
    pos = dict_end;

    // 3. Read bit-packed stream indices for monotonic rows.
    let idx_bits = bits_per_stream_index(stream_count);
    let idx_bytes = packed_stream_index_bytes(monotonic_count, stream_count);
    let Some(idx_end) = pos.checked_add(idx_bytes).filter(|&e| e <= raw.len()) else {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "truncated stream indices".into(),
        });
    };
    let idx_slice = &raw[pos..idx_end];
    pos = idx_end;

    let mut mono_streams: Vec<u8> = Vec::with_capacity(monotonic_count);
    if monotonic_count > 0 {
        match idx_bits {
            0 => mono_streams.resize(monotonic_count, 0),
            1 => {
                let rem = monotonic_count & 7;
                if rem != 0 && (idx_slice[idx_bytes - 1] & !((1u8 << rem) - 1)) != 0 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16IdCodec",
                        detail: "non-zero padding bits in 1-bit stream indices".into(),
                    });
                }
                for m in 0..monotonic_count {
                    let s = (idx_slice[m >> 3] >> (m & 7)) & 0x01;
                    if (s as usize) >= stream_count {
                        return Err(StorageError::Corrupt {
                            kind: "Fixed16IdCodec",
                            detail: format!("stream index {s} >= stream_count {stream_count}"),
                        });
                    }
                    mono_streams.push(s);
                }
            }
            2 => {
                let rem = monotonic_count & 3;
                if rem != 0 && (idx_slice[idx_bytes - 1] & !((1u8 << (rem * 2)) - 1)) != 0 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16IdCodec",
                        detail: "non-zero padding bits in 2-bit stream indices".into(),
                    });
                }
                for m in 0..monotonic_count {
                    let s = (idx_slice[m >> 2] >> ((m & 3) * 2)) & 0x03;
                    if (s as usize) >= stream_count {
                        return Err(StorageError::Corrupt {
                            kind: "Fixed16IdCodec",
                            detail: format!("stream index {s} >= stream_count {stream_count}"),
                        });
                    }
                    mono_streams.push(s);
                }
            }
            4 => {
                if (monotonic_count & 1) != 0 && (idx_slice[idx_bytes - 1] & 0xF0) != 0 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16IdCodec",
                        detail: "non-zero padding nibble in 4-bit stream indices".into(),
                    });
                }
                for m in 0..monotonic_count {
                    let s = (idx_slice[m >> 1] >> ((m & 1) * 4)) & 0x0F;
                    if (s as usize) >= stream_count {
                        return Err(StorageError::Corrupt {
                            kind: "Fixed16IdCodec",
                            detail: format!("stream index {s} >= stream_count {stream_count}"),
                        });
                    }
                    mono_streams.push(s);
                }
            }
            _ => {
                for &s in idx_slice {
                    if (s as usize) >= stream_count {
                        return Err(StorageError::Corrupt {
                            kind: "Fixed16IdCodec",
                            detail: format!("stream index {s} >= stream_count {stream_count}"),
                        });
                    }
                    mono_streams.push(s);
                }
            }
        }
    }

    // 4. Decode monotonic `ts48` deltas.
    let mut mono_ts = Vec::with_capacity(monotonic_count);
    let mut prev_ts: i64 = 0;
    for _ in 0..monotonic_count {
        let delta = zigzag_decode(read_varint_u64(raw, &mut pos)?);
        let cur = prev_ts
            .checked_add(delta)
            .filter(|&v| (0..=MAX_TS48).contains(&v))
            .ok_or_else(|| StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "decoded ts48 delta out of 48-bit range".into(),
            })?;
        prev_ts = cur;
        mono_ts.push(cur as u64);
    }

    // 5. Decode monotonic per-stream `seq36` deltas.
    let mut mono_seq = Vec::with_capacity(monotonic_count);
    let mut prev_seq = [0i64; ID_CODEC_MAX_STREAMS];
    for &s_idx in &mono_streams {
        let delta = zigzag_decode(read_varint_u64(raw, &mut pos)?);
        let slot = s_idx as usize;
        let cur = prev_seq[slot]
            .checked_add(delta)
            .filter(|&v| (0..=MAX_SEQ36).contains(&v))
            .ok_or_else(|| StorageError::Corrupt {
                kind: "Fixed16IdCodec",
                detail: "decoded seq36 delta out of 36-bit range".into(),
            })?;
        prev_seq[slot] = cur;
        mono_seq.push(cur as u64);
    }

    // 6. Verify exact verbatim section length and zero trailing garbage.
    let verbatim_bytes = verbatim_count
        .checked_mul(16)
        .ok_or_else(|| StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "verbatim_count * 16 overflow".into(),
        })?;
    let Some(end_pos) = pos.checked_add(verbatim_bytes) else {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: "verbatim section offset overflow".into(),
        });
    };
    if end_pos != raw.len() {
        return Err(StorageError::Corrupt {
            kind: "Fixed16IdCodec",
            detail: format!(
                "delta payload length mismatch: expected end at {end_pos}, actual {}",
                raw.len()
            ),
        });
    }
    let verbatim_slice = &raw[pos..end_pos];

    // 7. Reassemble output rows in exact original order.
    let mut out = Vec::with_capacity(expected_rows);
    let mut mono_cursor = 0usize;
    let mut verb_cursor = 0usize;
    for row_idx in 0..expected_rows {
        let is_mono = match bitmap_mode {
            BITMAP_ALL_MONOTONIC => true,
            BITMAP_ALL_VERBATIM => false,
            BITMAP_MIXED => ((bitmap_slice[row_idx >> 3] >> (row_idx & 7)) & 1) != 0,
            _ => unreachable!(),
        };
        if is_mono {
            let s_idx = mono_streams[mono_cursor] as usize;
            let id = reconstruct_uuidv8(streams[s_idx], mono_ts[mono_cursor], mono_seq[mono_cursor]);
            out.push(id);
            mono_cursor += 1;
        } else {
            let mut id = [0u8; 16];
            for (lane, byte) in id.iter_mut().enumerate() {
                *byte = verbatim_slice[lane * verbatim_count + verb_cursor];
            }
            out.push(id);
            verb_cursor += 1;
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::DEFAULT_ZSTD_LEVEL;
    use crate::types::{mint_uuidv8, MonotonicTail52Generator, UUIDV8_SEQ36_MASK};

    /// Deterministic SplitMix64 PRNG matching the legacy per-event `UUIDv8` tail generator so
    /// compression benchmarks are 100% reproducible.
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    /// Replicates the legacy `writer.rs::encode_fixed16_col` + Zstd-6 (`ZstdBinary`) wire layout
    /// for apples-to-apples compressed bytes/event comparison against legacy random UUIDv8s.
    fn legacy_zstd_binary_bytes(ids: &[[u8; 16]], zstd_level: i32) -> usize {
        let mut raw = Vec::with_capacity(16 + ids.len() * 12);
        // PresenceBitmap (all_true) header = 5 bytes
        raw.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        raw.push(1);
        let mut prev: i64 = 0;
        for id in ids {
            let ts = (((id[0] as u64) << 40)
                | ((id[1] as u64) << 32)
                | ((id[2] as u64) << 24)
                | ((id[3] as u64) << 16)
                | ((id[4] as u64) << 8)
                | (id[5] as u64)) as i64;
            let d = ts.wrapping_sub(prev);
            prev = ts;
            write_varint_u64(zigzag_encode(d), &mut raw);
        }
        for lane in 6..16 {
            for id in ids {
                raw.push(id[lane]);
            }
        }
        zstd_pool::compress(&raw, zstd_level).unwrap().len()
    }

    fn assert_round_trip(label: &str, ids: &[[u8; 16]]) {
        let delta = encode_fixed16_ids(ids, DEFAULT_ZSTD_LEVEL).expect(label);
        let dec_delta = decode_fixed16_ids(&delta, ids.len()).expect(label);
        assert_eq!(dec_delta, ids, "{label}: delta round-trip mismatch");

        let (adaptive, _used_delta) =
            encode_fixed16_ids_adaptive(ids, DEFAULT_ZSTD_LEVEL).expect(label);
        let dec_adaptive = decode_fixed16_ids(&adaptive, ids.len()).expect(label);
        assert_eq!(dec_adaptive, ids, "{label}: adaptive round-trip mismatch");
        assert!(
            adaptive.len() <= delta.len(),
            "{label}: adaptive ({}) exceeded delta ({})",
            adaptive.len(),
            delta.len()
        );
    }

    #[test]
    fn round_trip_all_workloads_and_edge_cases() {
        let base_ts = 1_800_000_000_000i64;
        let mut rng = SplitMix64(0xCAFE_BABE_1234_5678);

        // 1. 0 rows & 1 row & small stripes.
        assert_round_trip("empty_0", &[]);
        let single_gen = MonotonicTail52Generator::with_initial_state(0x3141, 42);
        assert_round_trip("single_1", &[single_gen.mint_uuidv8(base_ts, 4001, 7)]);
        assert_round_trip("single_zeros", &[[0u8; 16]]);
        assert_round_trip("single_all_ff", &[[0xFFu8; 16]]);

        // 2. Pure monotonic single-shard (8,192 rows).
        let gen0 = MonotonicTail52Generator::with_initial_state(0xBEEF, 1_000_000);
        let pure_mono: Vec<[u8; 16]> = (0..8_192usize)
            .map(|i| gen0.mint_uuidv8(base_ts + (i as i64) * 2, 4001, 3))
            .collect();
        assert_round_trip("pure_monotonic_8192", &pure_mono);

        // 3. Multi-shard interleaved (2, 4, 8, 16, and 300 pods > MAX_STREAMS=256).
        for num_shards in [2usize, 4, 8, 16, 300] {
            let gens: Vec<MonotonicTail52Generator> = (0..num_shards)
                .map(|s| {
                    MonotonicTail52Generator::with_initial_state(
                        (0x1000u16).wrapping_add((s as u16).wrapping_mul(0x0137)),
                        (s as u64) * 10_000_000 + 7,
                    )
                })
                .collect();
            let ids: Vec<[u8; 16]> = (0..8_192usize)
                .map(|i| {
                    let s = i % num_shards;
                    gens[s].mint_uuidv8(base_ts + (i as i64), 3002, (s % 1024) as u16)
                })
                .collect();
            assert_round_trip(&format!("multi_shard_{num_shards}"), &ids);
        }

        // 4. Arrival-jitter reordered (±200ms) both sorted by event_time_ms and unsorted.
        let jitter_gen = MonotonicTail52Generator::with_initial_state(0x7777, 500_000);
        let mut jittered: Vec<(i64, [u8; 16])> = (0..8_192usize)
            .map(|i| {
                let jitter = ((rng.next_u64() % 401) as i64) - 200; // [-200ms, +200ms]
                let ts = base_ts + (i as i64) + jitter;
                (ts, jitter_gen.mint_uuidv8(ts, 1007, 5))
            })
            .collect();
        let unsorted_ids: Vec<[u8; 16]> = jittered.iter().map(|(_, id)| *id).collect();
        assert_round_trip("arrival_jitter_unsorted_8192", &unsorted_ids);
        jittered.sort_by_key(|(ts, id)| (*ts, *id));
        let sorted_jitter_ids: Vec<[u8; 16]> = jittered.into_iter().map(|(_, id)| id).collect();
        assert_round_trip("arrival_jitter_sorted_8192", &sorted_jitter_ids);

        // 5. Mixed legacy random UUIDv8 + new monotonic UUIDv8 (50/50 interleaved).
        let mix_gen = MonotonicTail52Generator::with_initial_state(0x4242, 99_000);
        let mixed_legacy_and_mono: Vec<[u8; 16]> = (0..8_192usize)
            .map(|i| {
                let ts = base_ts + (i as i64);
                if i % 2 == 0 {
                    mix_gen.mint_uuidv8(ts, 4001, 2)
                } else {
                    mint_uuidv8(ts, 4001, 0, rng.next_u64())
                }
            })
            .collect();
        assert_round_trip("mixed_legacy_and_monotonic_8192", &mixed_legacy_and_mono);

        // 6. Arbitrary UUIDv4 & UUIDv7 + mixed with monotonic UUIDv8.
        let uuidv4_ids: Vec<[u8; 16]> = (0..1_024)
            .map(|_| *uuid::Uuid::new_v4().as_bytes())
            .collect();
        assert_round_trip("uuidv4_1024", &uuidv4_ids);
        let (v4_enc, v4_used_delta) =
            encode_fixed16_ids_adaptive(&uuidv4_ids, DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(
            !v4_used_delta,
            "pure random UUIDv4 should select non-delta fallback cleanly"
        );
        assert_eq!(decode_fixed16_ids(&v4_enc, uuidv4_ids.len()).unwrap(), uuidv4_ids);

        let uuidv7_ids: Vec<[u8; 16]> = (0..1_024)
            .map(|_| *uuid::Uuid::now_v7().as_bytes())
            .collect();
        assert_round_trip("uuidv7_1024", &uuidv7_ids);

        let mut mixed_v4_v7_v8 = Vec::with_capacity(2_048);
        for i in 0..2_048usize {
            match i % 4 {
                0 | 1 => mixed_v4_v7_v8.push(mix_gen.mint_uuidv8(base_ts + i as i64, 4003, 9)),
                2 => mixed_v4_v7_v8.push(*uuid::Uuid::new_v4().as_bytes()),
                _ => mixed_v4_v7_v8.push(*uuid::Uuid::now_v7().as_bytes()),
            }
        }
        assert_round_trip("mixed_v4_v7_v8_2048", &mixed_v4_v7_v8);

        // 7. 36-bit sequence wraparound mid-stripe (boot_nonce rotation mid-stripe!).
        let wrap_gen =
            MonotonicTail52Generator::with_initial_state(0xABCD, UUIDV8_SEQ36_MASK - 500);
        let wrap_ids: Vec<[u8; 16]> = (0..1_024usize)
            .map(|i| wrap_gen.mint_uuidv8(base_ts + i as i64, 4001, 12))
            .collect();
        assert_round_trip("wraparound_mid_stripe_1024", &wrap_ids);
    }

    #[test]
    fn benchmark_stripe_8192_achieves_at_least_5_bytes_per_event_savings() {
        const STRIPE_ROWS: usize = 8_192;
        let base_ts = 1_800_000_000_000i64;
        let mut rng = SplitMix64(0xDEAD_BEEF_CAFE_0001);

        // Realistic Poisson-like event timestamp stream (random 0..8ms inter-arrival gaps).
        let mut ts_stream = Vec::with_capacity(STRIPE_ROWS);
        let mut cur_ts = base_ts;
        for _ in 0..STRIPE_ROWS {
            cur_ts += (rng.next_u64() % 9) as i64;
            ts_stream.push(cur_ts);
        }

        // Baseline: 8,192 legacy random UUIDv8s encoded via ZstdBinary (`writer.rs` layout).
        let legacy_ids: Vec<[u8; 16]> = ts_stream
            .iter()
            .map(|&ts| mint_uuidv8(ts, 4001, 0, rng.next_u64()))
            .collect();
        let legacy_bytes = legacy_zstd_binary_bytes(&legacy_ids, DEFAULT_ZSTD_LEVEL);
        let legacy_bpe = legacy_bytes as f64 / STRIPE_ROWS as f64;

        // Workload A: Pure monotonic single-shard (8,192 rows).
        let gen_single = MonotonicTail52Generator::with_initial_state(0x55AA, 10_000_000);
        let mono_single: Vec<[u8; 16]> = ts_stream
            .iter()
            .map(|&ts| gen_single.mint_uuidv8(ts, 4001, 3))
            .collect();
        let (single_enc, single_used_delta) =
            encode_fixed16_ids_adaptive(&mono_single, DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(single_used_delta, "single-shard monotonic must pick delta mode");
        assert_eq!(decode_fixed16_ids(&single_enc, STRIPE_ROWS).unwrap(), mono_single);
        let single_bpe = single_enc.len() as f64 / STRIPE_ROWS as f64;
        let single_savings = legacy_bpe - single_bpe;

        // Workload B: Multi-shard RANDOMLY interleaved (8 K8s pods compacted together, 8,192 rows).
        let pod_gens: Vec<MonotonicTail52Generator> = (0..8u16)
            .map(|s| {
                MonotonicTail52Generator::with_initial_state(
                    0x2000u16.wrapping_add(s * 0x1111),
                    (s as u64 + 1) * 50_000_000,
                )
            })
            .collect();
        let mono_multi: Vec<[u8; 16]> = ts_stream
            .iter()
            .map(|&ts| {
                let pod = (rng.next_u64() % 8) as usize;
                pod_gens[pod].mint_uuidv8(ts, 4001, pod as u16)
            })
            .collect();
        let (multi_enc, multi_used_delta) =
            encode_fixed16_ids_adaptive(&mono_multi, DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(multi_used_delta, "multi-shard monotonic must pick delta mode");
        assert_eq!(decode_fixed16_ids(&multi_enc, STRIPE_ROWS).unwrap(), mono_multi);
        let multi_bpe = multi_enc.len() as f64 / STRIPE_ROWS as f64;
        let multi_savings = legacy_bpe - multi_bpe;

        // Workload C: Arrival-jitter reordered (±200ms) sorted by event_time_ms (8,192 rows).
        let gen_jitter = MonotonicTail52Generator::with_initial_state(0x9988, 25_000_000);
        let mut jitter_rows: Vec<(i64, [u8; 16])> = ts_stream
            .iter()
            .map(|&ts| {
                let jitter = ((rng.next_u64() % 401) as i64) - 200;
                let jts = ts + jitter;
                (jts, gen_jitter.mint_uuidv8(jts, 4001, 4))
            })
            .collect();
        jitter_rows.sort_by_key(|(ts, id)| (*ts, *id));
        let mono_jitter: Vec<[u8; 16]> = jitter_rows.into_iter().map(|(_, id)| id).collect();
        let (jitter_enc, jitter_used_delta) =
            encode_fixed16_ids_adaptive(&mono_jitter, DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(jitter_used_delta, "jittered monotonic must pick delta mode");
        assert_eq!(decode_fixed16_ids(&jitter_enc, STRIPE_ROWS).unwrap(), mono_jitter);
        let jitter_bpe = jitter_enc.len() as f64 / STRIPE_ROWS as f64;
        let jitter_savings = legacy_bpe - jitter_bpe;

        eprintln!(
            "Fixed16DeltaZstd 8192-row benchmark (realistic random 0..8ms gaps): \
             legacy_random={legacy_bpe:.3} B/ev | \
             single_shard={single_bpe:.3} B/ev (saves {single_savings:.3} B/ev) | \
             8_pods_random_interleaved={multi_bpe:.3} B/ev (saves {multi_savings:.3} B/ev) | \
             jitter_200ms={jitter_bpe:.3} B/ev (saves {jitter_savings:.3} B/ev)"
        );

        assert!(
            single_savings >= 5.0,
            "single-shard savings {single_savings:.3} B/ev < 5.0 B/ev (legacy={legacy_bpe:.3}, delta={single_bpe:.3})"
        );
        assert!(
            multi_savings >= 5.0,
            "8-pod interleaved savings {multi_savings:.3} B/ev < 5.0 B/ev (legacy={legacy_bpe:.3}, delta={multi_bpe:.3})"
        );
        assert!(
            jitter_savings >= 5.0,
            "±200ms jitter savings {jitter_savings:.3} B/ev < 5.0 B/ev (legacy={legacy_bpe:.3}, delta={jitter_bpe:.3})"
        );
    }

    #[test]
    fn corrupt_input_cf4_bounds_checks_never_panic_or_oom() {
        // 1. Empty / truncated headers.
        assert!(decode_fixed16_ids(&[], 0).is_err());
        assert!(decode_fixed16_ids(&[1, 1, 0, 0, 0], 0).is_err());

        // 2. Bad version / bad mode tag.
        assert!(decode_fixed16_ids(&[99, 1, 0, 0, 0, 0, 0, 0, 0, 0], 0).is_err());
        assert!(decode_fixed16_ids(&[1, 99, 0, 0, 0, 0, 0, 0, 0, 0], 0).is_err());

        // 3. Row count mismatch & trailing bytes on 0-row frame.
        let empty = encode_fixed16_ids(&[], DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(decode_fixed16_ids(&empty, 1).is_err());
        let mut empty_trailing = empty.clone();
        empty_trailing.push(0xAA);
        assert!(decode_fixed16_ids(&empty_trailing, 0).is_err());

        // 4. Forged huge uncompressed_len on a 1-row chunk (anti-OOM / anti-zip-bomb).
        let mut bomb = vec![ID_CODEC_FORMAT_VERSION, MODE_DELTA_V8];
        bomb.extend_from_slice(&1u32.to_le_bytes());
        bomb.extend_from_slice(&(64 * 1024 * 1024u32).to_le_bytes());
        bomb.extend_from_slice(b"not-even-decompressed");
        assert!(decode_fixed16_ids(&bomb, 1).is_err());

        // 5. Row count exceeding ID_CODEC_MAX_ROWS.
        assert!(decode_fixed16_ids(&bomb, ID_CODEC_MAX_ROWS + 1).is_err());

        // 6. Mode RAW / TRANSPOSED with mismatched uncompressed_len.
        let mut bad_raw_len = vec![ID_CODEC_FORMAT_VERSION, MODE_RAW];
        bad_raw_len.extend_from_slice(&2u32.to_le_bytes());
        bad_raw_len.extend_from_slice(&16u32.to_le_bytes()); // should be 32
        bad_raw_len.extend_from_slice(&zstd_pool::compress(&[0u8; 16], 1).unwrap());
        assert!(decode_fixed16_ids(&bad_raw_len, 2).is_err());

        // 7. Corrupt Zstd payload.
        let mut bad_zstd = vec![ID_CODEC_FORMAT_VERSION, MODE_DELTA_V8];
        bad_zstd.extend_from_slice(&1u32.to_le_bytes());
        bad_zstd.extend_from_slice(&16u32.to_le_bytes());
        bad_zstd.extend_from_slice(&[0xFF; 16]);
        assert!(decode_fixed16_ids(&bad_zstd, 1).is_err());

        // Helper to wrap an arbitrary crafted delta payload in a valid Zstd frame.
        let wrap_crafted_delta = |rows: usize, raw: &[u8]| -> Vec<u8> {
            write_frame(MODE_DELTA_V8, rows, raw, 1).unwrap()
        };

        // 8. Invalid bitmap_mode.
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &[9, 0, 0]), 1).is_err());

        // 9. Non-zero padding bits in mixed bitmap (1 row -> bits 1..8 must be 0).
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &[BITMAP_MIXED, 0x81, 1, 0]), 1).is_err());

        // 10. stream_count == 0 with monotonic rows.
        assert!(
            decode_fixed16_ids(&wrap_crafted_delta(1, &[BITMAP_ALL_MONOTONIC, 0, 0]), 1).is_err()
        );

        // 11. stream_count > ID_CODEC_MAX_STREAMS.
        let mut too_many_streams = vec![BITMAP_ALL_MONOTONIC];
        too_many_streams.extend_from_slice(&((ID_CODEC_MAX_STREAMS + 1) as u16).to_le_bytes());
        assert!(decode_fixed16_ids(&wrap_crafted_delta(300, &too_many_streams), 300).is_err());

        // 12. Reserved top 2 bits set in 5-byte stream dictionary entry.
        let mut bad_dict = vec![BITMAP_ALL_MONOTONIC, 1, 0, 0, 0, 0, 0, 0xC0, 0, 0];
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &bad_dict), 1).is_err());
        bad_dict[7] = 0x00; // valid dict, ts48=0, seq36=0 -> valid 1-row chunk!
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &bad_dict), 1).is_ok());

        // 13. Trailing garbage byte inside decompressed delta payload AND appended to outer
        //     compressed frame (including a concatenated second valid Zstd frame!).
        let valid_outer_delta = wrap_crafted_delta(1, &bad_dict);
        assert!(decode_fixed16_ids(&valid_outer_delta, 1).is_ok());

        let mut outer_with_garbage = valid_outer_delta.clone();
        outer_with_garbage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(
            matches!(
                decode_fixed16_ids(&outer_with_garbage, 1),
                Err(StorageError::Corrupt { .. })
            ),
            "trailing garbage bytes on outer compressed delta frame must return StorageError::Corrupt"
        );

        let mut outer_with_second_zstd = valid_outer_delta.clone();
        outer_with_second_zstd.extend_from_slice(&zstd_pool::compress(&[], 1).unwrap());
        assert!(
            matches!(
                decode_fixed16_ids(&outer_with_second_zstd, 1),
                Err(StorageError::Corrupt { .. })
            ),
            "concatenated second Zstd frame appended to outer frame must return StorageError::Corrupt"
        );

        // Also check outer trailing garbage on MODE_RAW and MODE_TRANSPOSED frames.
        for mode in [MODE_RAW, MODE_TRANSPOSED] {
            let mut framed = write_frame(mode, 1, &[0x11; 16], 1).unwrap();
            assert!(decode_fixed16_ids(&framed, 1).is_ok());
            framed.push(0x99);
            assert!(
                matches!(
                    decode_fixed16_ids(&framed, 1),
                    Err(StorageError::Corrupt { .. })
                ),
                "trailing garbage on outer mode {mode} frame must return StorageError::Corrupt"
            );
        }

        bad_dict.push(0x42);
        assert!(matches!(
            decode_fixed16_ids(&wrap_crafted_delta(1, &bad_dict), 1),
            Err(StorageError::Corrupt { .. })
        ));

        // 14. Canonical dictionary bound (`stream_count > monotonic_count`) AND out-of-range
        //     stream index (`stream_count == 3` with 3 rows -> 2-bit index `3` is invalid!).
        let mut excess_dict = vec![BITMAP_ALL_MONOTONIC, 2, 0];
        excess_dict.extend_from_slice(&[0u8; 10]); // 2 dict entries for only 1 monotonic row
        excess_dict.extend_from_slice(&[0, 0, 0]);
        assert!(matches!(
            decode_fixed16_ids(&wrap_crafted_delta(1, &excess_dict), 1),
            Err(StorageError::Corrupt { .. })
        ));

        let mut bad_sidx = vec![BITMAP_ALL_MONOTONIC, 3, 0];
        bad_sidx.extend_from_slice(&[0u8; 15]); // 3 valid 5-byte dict entries for 3 rows
        bad_sidx.push(0b00_00_00_11); // row 0 has stream index 3 >= 3; rows 1..2 have 0, padding 0
        bad_sidx.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // 3 ts48 deltas + 3 seq36 deltas
        assert!(matches!(
            decode_fixed16_ids(&wrap_crafted_delta(3, &bad_sidx), 3),
            Err(StorageError::Corrupt { .. })
        ));

        // 15. Out-of-range ts48 (negative delta from 0) and seq36 (overflow > 36 bits).
        let mut bad_ts = vec![BITMAP_ALL_MONOTONIC, 1, 0, 0, 0, 0, 0, 0];
        write_varint_u64(zigzag_encode(-1), &mut bad_ts); // ts = -1 < 0!
        bad_ts.push(0);
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &bad_ts), 1).is_err());

        let mut bad_seq = vec![BITMAP_ALL_MONOTONIC, 1, 0, 0, 0, 0, 0, 0, 0];
        write_varint_u64(zigzag_encode(MAX_SEQ36 + 1), &mut bad_seq); // seq > 36 bits!
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &bad_seq), 1).is_err());

        // 16. Overlong (> 10 byte) varint.
        let mut overlong_varint = vec![BITMAP_ALL_MONOTONIC, 1, 0, 0, 0, 0, 0, 0];
        overlong_varint.extend_from_slice(&[0xFF; 11]);
        assert!(decode_fixed16_ids(&wrap_crafted_delta(1, &overlong_varint), 1).is_err());
    }
}
