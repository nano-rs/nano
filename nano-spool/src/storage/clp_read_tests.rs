// SPDX-License-Identifier: AGPL-3.0-or-later

//! The reader in `clp_read.rs` against the decoder it replaced ([`reference_decode`], kept here
//! unchanged as the oracle) on randomized log lines, and against corrupted chunks.

use super::*;
use crate::storage::writer::try_encode_clp_strings_pass;
use std::net::Ipv4Addr;

/// xorshift64*: deterministic, so a failure reproduces from its seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Lines that reach every slot kind, marker bytes that need escaping, non-ASCII text, empty and
/// absent rows, and rows deduplicated against `raw_data`.
fn random_lines(rng: &mut Rng) -> (PresenceBitmap, Vec<String>, PresenceBitmap) {
    let n = 64 + rng.below(400);
    let base = rng.next() as i64 >> 20;
    let users = ["alice01", "bob.smith", "svc-é9", "SYSTEM32", "k8s"];
    let (mut presence, mut dedup) = (
        PresenceBitmap::new_all_false(0),
        PresenceBitmap::new_all_false(0),
    );
    let mut lines = Vec::with_capacity(n);
    for i in 0..n {
        let line = match rng.below(9) {
            0 => format!(
                "login failure for {} from 10.{}.{}.7 port {}",
                users[rng.below(5)],
                rng.below(256),
                rng.below(256),
                1024 + rng.below(60_000)
            ),
            1 => format!(
                "{{\"ts\":{},\"pid\":{},\"hash\":\"{:032x}\"}}",
                base + i as i64,
                rng.below(9_999),
                rng.next() as u128 * 7
            ),
            2 => format!(
                "Échec 300\u{212A} nœud{} \u{1}esc\u{2} code {:06x}",
                rng.below(90),
                rng.below(0xFF_FFFF)
            ),
            3 => format!(
                "GET /a/{}/index.html?id={} 200",
                users[rng.below(5)],
                rng.next()
            ),
            4 => format!("ΟΔΟΣ{} İstanbul{} ß", rng.below(50), rng.below(50)),
            5 => format!(
                "neg -{} ver 1.{}.{} plain-{}",
                rng.below(99),
                rng.below(9),
                rng.below(40),
                rng.next()
            ),
            6 => "constant line without variables".to_string(),
            7 => String::new(),
            _ => format!("{}{}", rng.below(100), users[rng.below(5)]),
        };
        let present = rng.below(12) != 0;
        let is_dup = present && rng.below(10) == 0;
        presence.push(present);
        dedup.push(is_dup);
        lines.push(line);
    }
    (presence, lines, dedup)
}

/// What a reader must return for row `i`.
fn stored<'l>(p: &PresenceBitmap, d: &PresenceBitmap, lines: &'l [String], i: usize) -> &'l str {
    if p.get(i) && !d.get(i) {
        &lines[i]
    } else {
        ""
    }
}

fn encoded_cases(seeds: u64) -> Vec<(PresenceBitmap, Vec<String>, PresenceBitmap, Vec<u8>)> {
    let mut out = Vec::new();
    for seed in 1..=seeds {
        let (p, lines, d) = random_lines(&mut Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        for aggressive in [false, true] {
            if let Some((_, raw)) = try_encode_clp_strings_pass(&p, &lines, Some(&d), aggressive) {
                out.push((p.clone(), lines.clone(), d.clone(), raw));
            }
        }
    }
    assert!(
        out.len() as u64 > seeds,
        "most random chunks must encode as CLP, got {}",
        out.len()
    );
    out
}

#[test]
fn every_reader_matches_the_reference_decoder() {
    for (p, lines, d, raw) in encoded_cases(150) {
        let (want, want_dedup) = reference_decode(&raw).unwrap();
        let (got, got_dedup) = decode_clp_strings(&raw).unwrap();
        assert_eq!(got, want);
        assert_eq!(got_dedup, want_dedup);

        let mut bv = ByteViewColumn::new();
        bv.push_empties(3); // a preceding mini-chunk
        let (bv_presence, bv_dedup) = decode_clp_byte_view_append(&raw, &mut bv).unwrap();
        assert_eq!((&bv_presence, &bv_dedup), (&want.presence, &want_dedup));
        assert_eq!(bv.len(), lines.len() + 3);

        let rows: Vec<u32> = (0..lines.len() as u32).filter(|r| r % 7 == 2).collect();
        let (some, some_dedup) = decode_clp_selected_rows(&raw, &rows).unwrap();
        assert_eq!(some_dedup, want_dedup);
        for i in 0..lines.len() {
            let line = stored(&p, &d, &lines, i);
            assert_eq!(want.as_str(i).unwrap_or(""), line, "reference row {i}");
            assert_eq!(bv.get(i + 3), line, "byte view row {i}");
            if rows.contains(&(i as u32)) {
                assert_eq!(some.as_str(i), want.as_str(i), "selected row {i}");
            }
        }
    }
}

/// A proven row must match, for needles cut anywhere from real lines: inside fixed text, inside a
/// variable, and across the boundary between them. The proof may miss rows; it may not invent any.
#[test]
fn proven_rows_always_match_the_full_line() {
    let (mut proven, mut crossing) = (0u64, 0u64);
    for (case, (p, lines, d, raw)) in encoded_cases(60).into_iter().enumerate() {
        let col = ClpColumn::parse(&raw).unwrap();
        let mut rng = Rng(case as u64 + 77);
        for _ in 0..24 {
            let line = &lines[rng.below(lines.len())];
            let chars: Vec<char> = line.chars().collect();
            if chars.is_empty() {
                continue;
            }
            let at = rng.below(chars.len());
            let needle: String = chars[at..(at + 1 + rng.below(12)).min(chars.len())]
                .iter()
                .collect();
            if !needle.is_ascii() {
                continue;
            }
            let needle = needle.to_ascii_lowercase();
            let hit = |s: &str| s.is_ascii() && s.to_ascii_lowercase().contains(&needle);
            let proof = col.prove_rows(hit);
            for i in 0..lines.len() {
                let full = stored(&p, &d, &lines, i).to_lowercase().contains(&needle);
                if proof.is_proven(i) {
                    assert!(
                        full,
                        "row {i} proven for {needle:?} but does not match: {:?}",
                        lines[i]
                    );
                    proven += 1;
                } else if full {
                    crossing += 1;
                }
            }
        }
    }
    assert!(
        proven > 1_000 && crossing > 1_000,
        "both outcomes covered: {proven} / {crossing}"
    );
}

#[test]
fn integers_format_like_to_string() {
    for v in [
        0,
        1,
        -1,
        9,
        10,
        -10,
        255,
        i64::MAX,
        i64::MIN,
        1_798_229_878_359,
    ] {
        let mut out = b"x".to_vec();
        append_i64(v, &mut out);
        assert_eq!(out, format!("x{v}").into_bytes());
    }
}

/// One 3,000-row stripe of CLP text: `message` is equal to `raw_data`, different (non-ASCII),
/// empty or absent, by row.
pub(crate) fn clp_segment() -> crate::storage::reader::SegmentReader {
    clp_segment_with(crate::storage::reader::IoTelemetry::new())
}

fn clp_segment_with(
    telemetry: std::sync::Arc<crate::storage::reader::IoTelemetry>,
) -> crate::storage::reader::SegmentReader {
    use crate::storage::reader::{MemoryByteReader, SegmentReader};
    use crate::storage::writer::{SegmentWriter, WriterConfig};
    use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use std::sync::Arc;

    let records: Vec<OcsfRecord> = (0..3_000u64)
        .map(|i| {
            let ts = 1_760_000_000_000 + i as i64;
            let line = format!(
                "login failure for user-{:03} from 10.1.{}.{} port {}",
                i % 200,
                i % 250,
                i % 13,
                1024 + i * 7 % 60_000
            );
            let message = match i % 5 {
                0 => format!("Échec: nœud {} température {}", i % 40, i),
                1 => String::new(),
                _ => line.clone(),
            };
            let mut payload =
                serde_json::json!({"class_uid": 3002, "raw_data": line, "message": message});
            if i % 11 == 0 {
                payload.as_object_mut().unwrap().remove("message");
            }
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, i),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "linux_auth".into(),
                wire_bytes: 200,
                payload,
                matched_rule_ids: Vec::new(),
            }
        })
        .collect();
    let config = WriterConfig {
        stripe_rows: 3_000,
        ..WriterConfig::default()
    };
    let (bytes, _) = SegmentWriter::write_to_vec(records, config).unwrap();
    SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(bytes, telemetry)))
        .unwrap()
}

/// Whole segments: the borrowed reads of `message` and `raw_data` equal the owned one, with
/// `message` rows stored as "equal to `raw_data`" filled in, for whole stripes and picked rows.
#[test]
fn segment_reads_agree_and_fill_in_deduplicated_messages() {
    use crate::storage::writer::ColumnCodec;

    let reader = clp_segment();
    let stripe = &reader.footer().stripes[0];
    let is_clp = |c: &str| {
        let m = &stripe.columns[c];
        m.codec == ColumnCodec::ClpZstd
            || m.mini_chunks
                .iter()
                .any(|mc| mc.codec == ColumnCodec::ClpZstd)
    };
    assert!(is_clp("raw_data"), "fixture must use the CLP codec");
    assert!(
        stripe.columns["message"].has_msg_eq_raw,
        "fixture must deduplicate messages"
    );

    let cols = ["raw_data", "message"];
    let owned = reader.read_stripe_columns(0, &cols).unwrap();
    let picked: Vec<u32> = (0..stripe.row_count).filter(|r| r % 97 < 2).collect();
    let some = reader
        .read_stripe_columns_for_rows(0, &cols, &picked)
        .unwrap();
    for col in cols {
        let full = owned.column(col).unwrap();
        let (presence, text) = reader.read_stripe_byte_view(0, col).unwrap().expect(col);
        for r in 0..full.len() {
            assert_eq!(presence.get(r), full.is_present(r), "{col} presence {r}");
            if full.is_present(r) {
                assert_eq!(Some(text.get(r)), full.as_str(r), "{col} row {r}");
            }
        }
        for &r in &picked {
            assert_eq!(
                some.get_value_as_string(col, r as usize),
                full.value_as_string(r as usize),
                "{col} picked {r}"
            );
        }
    }
}

/// On remote storage every request costs a round trip, so filters fetch the text columns they
/// need, and the `raw_data` behind deduplicated messages, in one.
#[test]
fn text_columns_are_fetched_in_one_request() {
    let io = crate::storage::reader::IoTelemetry::new();
    let reader = clp_segment_with(std::sync::Arc::clone(&io));
    let gets = |read: &dyn Fn()| {
        io.reset();
        read();
        io.get_count()
    };
    assert_eq!(
        gets(&|| drop(reader.read_stripe_byte_view(0, "message").unwrap())),
        1
    );
    let cols = ["message", "raw_data", "class_uid"];
    assert_eq!(
        gets(&|| assert_eq!(reader.read_stripe_byte_views(0, &cols).unwrap().len(), 2)),
        1
    );
}

/// A template that no row uses is checked like the others: [`ClpColumn::prove_rows`] looks at the
/// slots of every template, so one with too few slots must not get past `parse`.
#[test]
fn unused_template_with_missing_slots_is_corrupt() {
    let chunk = |slots_of_unused: u8| {
        let mut raw = 1u32.to_le_bytes().to_vec(); // one row,
        raw.push(1); // present,
        raw.push(0); // not deduplicated
        raw.push(2); // two templates:
        raw.extend_from_slice(&[4, b'u', b's', b'e', b'd', 0]); // "used", no slots
        raw.extend_from_slice(&[2, b'x', CLP_VAR_MARKER, slots_of_unused]); // "x<variable>"
        raw.extend_from_slice(&[1, 0]); // one-byte template ids; the row uses template 0
        for _ in 0..slots_of_unused {
            raw.extend_from_slice(&[0, CLP_SLOT_PLAIN]); // a slot without values
        }
        raw
    };
    let good = chunk(1);
    let col = ClpColumn::parse(&good).unwrap();
    assert!(col.prove_rows(|piece| piece.contains("use")).is_proven(0));
    assert!(!col.prove_rows(|piece| piece.contains("x")).is_proven(0));

    let bad = chunk(0);
    assert!(matches!(ClpColumn::parse(&bad), Err(StorageError::Corrupt { .. })));
    assert!(decode_clp_strings(&bad).is_err());
}

/// Damaged chunks return an error or some text. They never panic or read out of bounds.
#[test]
fn damaged_chunks_do_not_panic() {
    let mut rng = Rng(42);
    for (_, _, _, raw) in encoded_cases(12) {
        for cut in 0..raw.len().min(600) {
            let _ = decode_clp_strings(&raw[..cut]);
        }
        for _ in 0..300 {
            let mut bad = raw.clone();
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(bad.len());
                bad[at] = rng.next() as u8;
            }
            if let Ok(col) = ClpColumn::parse(&bad) {
                let proof = col.prove_rows(|piece| piece.contains('a'));
                (0..col.len()).for_each(|r| drop(proof.is_proven(r)));
            }
            let strings = decode_clp_strings(&bad);
            let mut bv = ByteViewColumn::new();
            assert_eq!(
                strings.is_ok(),
                decode_clp_byte_view_append(&bad, &mut bv).is_ok()
            );
        }
    }
}

fn reference_decode(raw: &[u8]) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    let mut pos = 0usize;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos >= raw.len() {
        return Err(StorageError::Corrupt {
            kind: "ClpZstd",
            detail: "missing dedup flag".into(),
        });
    }
    let has_dedup = raw[pos] != 0;
    pos += 1;
    let dedup_bm = if has_dedup {
        Some(read_presence(raw, &mut pos)?)
    } else {
        None
    };

    let n_tpls = read_varint_u32(raw, &mut pos)? as usize;
    if n_tpls > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "ClpZstd",
            detail: format!("template count {n_tpls} exceeds remaining bytes"),
        });
    }
    let mut tpl_dict: Vec<&[u8]> = Vec::with_capacity(n_tpls);
    let mut tpl_slot_counts: Vec<usize> = Vec::with_capacity(n_tpls);
    for _ in 0..n_tpls {
        let tlen = read_varint_u32(raw, &mut pos)? as usize;
        if pos.checked_add(tlen).is_none_or(|end| end > raw.len()) {
            return Err(StorageError::Corrupt {
                kind: "ClpZstd",
                detail: "truncated template".into(),
            });
        }
        tpl_dict.push(&raw[pos..pos + tlen]);
        pos += tlen;
        let sc = read_varint_u32(raw, &mut pos)? as usize;
        if sc > raw.len().saturating_sub(pos) {
            return Err(StorageError::Corrupt {
                kind: "ClpZstd",
                detail: format!("template slot count {sc} exceeds remaining bytes"),
            });
        }
        tpl_slot_counts.push(sc);
    }

    if pos >= raw.len() {
        return Err(StorageError::Corrupt {
            kind: "ClpZstd",
            detail: "missing tid width".into(),
        });
    }
    let tid_width = raw[pos];
    pos += 1;
    let mut row_tids = Vec::with_capacity(n);
    match tid_width {
        1 => {
            if pos + n > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "ClpZstd",
                    detail: "truncated u8 tids".into(),
                });
            }
            for &b in &raw[pos..pos + n] {
                row_tids.push(if b == u8::MAX { u16::MAX } else { b as u16 });
            }
            pos += n;
        }
        2 => {
            if pos + n * 2 > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "ClpZstd",
                    detail: "truncated u16 tids".into(),
                });
            }
            for i in 0..n {
                row_tids.push(u16::from_le_bytes(
                    raw[pos + i * 2..pos + i * 2 + 2].try_into().unwrap(),
                ));
            }
            pos += n * 2;
        }
        other => {
            return Err(StorageError::Corrupt {
                kind: "ClpZstd",
                detail: format!("unknown tid width {other}"),
            });
        }
    }

    let mut tpl_slots: Vec<Vec<Vec<String>>> = Vec::with_capacity(n_tpls);
    for &sc in &tpl_slot_counts {
        let mut slots = Vec::with_capacity(sc);
        for _ in 0..sc {
            slots.push(reference_slot(raw, &mut pos)?);
        }
        tpl_slots.push(slots);
    }

    let mut cursors = vec![0usize; n_tpls];
    let mut vals = Vec::with_capacity(n);
    let mut line_buf = Vec::with_capacity(256);

    for tid in row_tids {
        if tid == u16::MAX {
            vals.push(String::new());
            continue;
        }
        let t_idx = tid as usize;
        if t_idx >= n_tpls {
            return Err(StorageError::Corrupt {
                kind: "ClpZstd",
                detail: format!("tid {t_idx} out of range {n_tpls}"),
            });
        }
        let row_in_t = cursors[t_idx];
        cursors[t_idx] += 1;

        line_buf.clear();
        let tpl = tpl_dict[t_idx];
        let slots = &tpl_slots[t_idx];
        let mut slot_i = 0usize;
        let mut j = 0usize;
        while j < tpl.len() {
            let b = tpl[j];
            if b == CLP_VAR_MARKER {
                let s = slots
                    .get(slot_i)
                    .and_then(|col| col.get(row_in_t))
                    .ok_or_else(|| StorageError::Corrupt {
                        kind: "ClpZstd",
                        detail: "slot index out of bounds".into(),
                    })?;
                line_buf.extend_from_slice(s.as_bytes());
                slot_i += 1;
                j += 1;
            } else if b == CLP_ESC_MARKER {
                if j + 1 >= tpl.len() {
                    return Err(StorageError::Corrupt {
                        kind: "ClpZstd",
                        detail: "truncated escape".into(),
                    });
                }
                line_buf.push(tpl[j + 1]);
                j += 2;
            } else {
                line_buf.push(b);
                j += 1;
            }
        }
        let s = std::str::from_utf8(&line_buf)
            .map_err(|e| StorageError::Corrupt {
                kind: "ClpZstd",
                detail: format!("invalid UTF-8: {e}"),
            })?
            .to_string();
        vals.push(s);
    }

    Ok((
        ColumnData {
            presence,
            values: ColumnValues::String(vals),
            json_types: None,
        },
        dedup_bm,
    ))
}

fn reference_slot(buf: &[u8], pos: &mut usize) -> Result<Vec<String>> {
    let count = read_varint_u32(buf, pos)? as usize;
    if count > MAX_COLUMN_DECODE_ROWS {
        return Err(StorageError::Corrupt {
            kind: "ClpSlot",
            detail: format!("slot count {count} exceeds maximum {MAX_COLUMN_DECODE_ROWS}"),
        });
    }
    if *pos >= buf.len() {
        return Err(StorageError::Corrupt {
            kind: "ClpSlot",
            detail: "missing slot kind".into(),
        });
    }
    let kind = buf[*pos];
    *pos += 1;
    if count == 0 {
        return Ok(Vec::new());
    }
    match kind {
        CLP_SLOT_I64 => {
            let ints = read_auto_delta_i64(buf, pos, count)?;
            Ok(ints.into_iter().map(|v| v.to_string()).collect())
        }
        CLP_SLOT_HEX_INT => {
            if *pos >= buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: "missing hex_int width".into(),
                });
            }
            let width = (buf[*pos] as usize).min(64);
            *pos += 1;
            let ints = read_auto_delta_i64(buf, pos, count)?;
            Ok(ints
                .into_iter()
                .map(|v| format!("{:0width$x}", v as u64, width = width))
                .collect())
        }
        CLP_SLOT_IPV4 => {
            let need = count.checked_mul(4).and_then(|n| pos.checked_add(n));
            if need.is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: "truncated ipv4 slot".into(),
                });
            }
            let l0 = &buf[*pos..*pos + count];
            let l1 = &buf[*pos + count..*pos + 2 * count];
            let l2 = &buf[*pos + 2 * count..*pos + 3 * count];
            let l3 = &buf[*pos + 3 * count..*pos + 4 * count];
            *pos += count * 4;
            Ok((0..count)
                .map(|i| Ipv4Addr::new(l0[i], l1[i], l2[i], l3[i]).to_string())
                .collect())
        }
        CLP_SLOT_DICT => {
            if *pos >= buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: "missing dict width".into(),
                });
            }
            let width = buf[*pos];
            *pos += 1;
            let dlen = read_varint_u32(buf, pos)? as usize;
            if dlen > buf.len().saturating_sub(*pos) {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: format!("dict len {dlen} exceeds remaining bytes"),
                });
            }
            let mut dict = Vec::with_capacity(dlen);
            for _ in 0..dlen {
                let slen = read_varint_u32(buf, pos)? as usize;
                if pos.checked_add(slen).is_none_or(|end| end > buf.len()) {
                    return Err(StorageError::Corrupt {
                        kind: "ClpSlot",
                        detail: "truncated dict entry".into(),
                    });
                }
                let s = std::str::from_utf8(&buf[*pos..*pos + slen])
                    .map_err(|e| StorageError::Corrupt {
                        kind: "ClpSlot",
                        detail: format!("invalid UTF-8: {e}"),
                    })?
                    .to_string();
                *pos += slen;
                dict.push(s);
            }
            match width {
                1 => {
                    if pos.checked_add(count).is_none_or(|end| end > buf.len()) {
                        return Err(StorageError::Corrupt {
                            kind: "ClpSlot",
                            detail: "truncated u8 codes".into(),
                        });
                    }
                    let mut out = Vec::with_capacity(count);
                    for &c in &buf[*pos..*pos + count] {
                        let s = dict.get(c as usize).ok_or_else(|| StorageError::Corrupt {
                            kind: "ClpSlot",
                            detail: format!("u8 dict code {c} out of range {}", dict.len()),
                        })?;
                        out.push(s.clone());
                    }
                    *pos += count;
                    Ok(out)
                }
                2 => {
                    let need = count.checked_mul(2).and_then(|n| pos.checked_add(n));
                    if need.is_none_or(|end| end > buf.len()) {
                        return Err(StorageError::Corrupt {
                            kind: "ClpSlot",
                            detail: "truncated u16 codes".into(),
                        });
                    }
                    let lo = &buf[*pos..*pos + count];
                    let hi = &buf[*pos + count..*pos + 2 * count];
                    let mut out = Vec::with_capacity(count);
                    for i in 0..count {
                        let c = (lo[i] as usize) | ((hi[i] as usize) << 8);
                        let s = dict.get(c).ok_or_else(|| StorageError::Corrupt {
                            kind: "ClpSlot",
                            detail: format!("u16 dict code {c} out of range {}", dict.len()),
                        })?;
                        out.push(s.clone());
                    }
                    *pos += count * 2;
                    Ok(out)
                }
                other => Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: format!("unknown dict width {other}"),
                }),
            }
        }
        CLP_SLOT_HEX => {
            if pos.checked_add(count).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: "truncated hex lens".into(),
                });
            }
            let lens = &buf[*pos..*pos + count];
            *pos += count;
            let mut out = Vec::with_capacity(count);
            for &l in lens {
                let len = l as usize;
                if pos.checked_add(len).is_none_or(|end| end > buf.len()) {
                    return Err(StorageError::Corrupt {
                        kind: "ClpSlot",
                        detail: "truncated hex bytes".into(),
                    });
                }
                out.push(crate::storage::hex_encode(&buf[*pos..*pos + len]));
                *pos += len;
            }
            Ok(out)
        }
        CLP_SLOT_PLAIN => {
            if count > buf.len().saturating_sub(*pos) {
                return Err(StorageError::Corrupt {
                    kind: "ClpSlot",
                    detail: format!("plain slot count {count} exceeds remaining bytes"),
                });
            }
            let mut lens = Vec::with_capacity(count);
            for _ in 0..count {
                lens.push(read_varint_u32(buf, pos)? as usize);
            }
            let mut out = Vec::with_capacity(count);
            for l in lens {
                if pos.checked_add(l).is_none_or(|end| end > buf.len()) {
                    return Err(StorageError::Corrupt {
                        kind: "ClpSlot",
                        detail: "truncated plain bytes".into(),
                    });
                }
                let s = std::str::from_utf8(&buf[*pos..*pos + l])
                    .map_err(|e| StorageError::Corrupt {
                        kind: "ClpSlot",
                        detail: format!("invalid UTF-8: {e}"),
                    })?
                    .to_string();
                *pos += l;
                out.push(s);
            }
            Ok(out)
        }
        other => Err(StorageError::Corrupt {
            kind: "ClpSlot",
            detail: format!("unknown slot kind {other}"),
        }),
    }
}
