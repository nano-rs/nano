// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reader for the CLP text codec (`ColumnCodec::ClpZstd`: `raw_data`, `message`, URLs).
//!
//! The encoder (`writer.rs`) splits each line into a template (fixed text plus variable markers)
//! and typed variable slots. [`ClpColumn`] borrows both from the decompressed chunk, so a search
//! can test the fixed text and slot dictionaries once per stripe, and build only the lines that
//! are still undecided into one reused buffer (NAN-6179).

use super::dremel::{ColumnData, ColumnValues, PresenceBitmap};
use super::writer::{
    read_auto_delta_i64, read_presence, read_varint_u32, ByteViewColumn, CLP_ESC_MARKER,
    CLP_SLOT_DICT, CLP_SLOT_HEX, CLP_SLOT_HEX_INT, CLP_SLOT_I64, CLP_SLOT_IPV4, CLP_SLOT_PLAIN,
    CLP_VAR_MARKER, MAX_COLUMN_DECODE_ROWS,
};
use super::{Result, StorageError};
use std::io::Write;

fn corrupt(kind: &'static str, detail: impl Into<String>) -> StorageError {
    StorageError::Corrupt {
        kind,
        detail: detail.into(),
    }
}

/// Take `len` bytes at `*pos`, or fail as a truncated chunk.
fn take<'a>(buf: &'a [u8], pos: &mut usize, len: usize, what: &'static str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| corrupt("ClpZstd", format!("truncated {what}")))?;
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn utf8<'a>(bytes: &'a [u8]) -> Result<&'a str> {
    std::str::from_utf8(bytes).map_err(|e| corrupt("ClpZstd", format!("invalid UTF-8: {e}")))
}

/// Values of one variable position of a template, in the order its rows appear in the chunk.
enum ClpSlot<'a> {
    Int(Vec<i64>),
    HexInt {
        width: usize,
        vals: Vec<i64>,
    },
    /// Four byte lanes of `n` values each.
    Ipv4 {
        lanes: &'a [u8],
        n: usize,
    },
    Dict {
        entries: Vec<&'a str>,
        codes: Vec<u16>,
    },
    /// Packed hex: value `i` is `bytes[ends[i - 1]..ends[i]]`.
    Hex {
        ends: Vec<u32>,
        bytes: &'a [u8],
    },
    Plain(Vec<&'a str>),
}

impl<'a> ClpSlot<'a> {
    fn parse(buf: &'a [u8], pos: &mut usize) -> Result<Self> {
        let count = read_varint_u32(buf, pos)? as usize;
        if count > MAX_COLUMN_DECODE_ROWS {
            return Err(corrupt(
                "ClpSlot",
                format!("slot count {count} exceeds maximum {MAX_COLUMN_DECODE_ROWS}"),
            ));
        }
        let kind = take(buf, pos, 1, "slot kind")?[0];
        if count == 0 {
            return Ok(Self::Plain(Vec::new()));
        }
        // Every value of these kinds costs at least one byte (or one bit-packed lane), so bound
        // the count before allocating for it.
        if matches!(kind, CLP_SLOT_DICT | CLP_SLOT_HEX | CLP_SLOT_PLAIN)
            && count > buf.len().saturating_sub(*pos)
        {
            return Err(corrupt(
                "ClpSlot",
                format!("slot count {count} exceeds remaining bytes"),
            ));
        }
        match kind {
            CLP_SLOT_I64 => Ok(Self::Int(read_auto_delta_i64(buf, pos, count)?)),
            CLP_SLOT_HEX_INT => {
                let width = (take(buf, pos, 1, "hex_int width")?[0] as usize).min(64);
                Ok(Self::HexInt {
                    width,
                    vals: read_auto_delta_i64(buf, pos, count)?,
                })
            }
            CLP_SLOT_IPV4 => Ok(Self::Ipv4 {
                lanes: take(buf, pos, count.saturating_mul(4), "ipv4 slot")?,
                n: count,
            }),
            CLP_SLOT_DICT => {
                let width = take(buf, pos, 1, "dict width")?[0];
                let dlen = read_varint_u32(buf, pos)? as usize;
                if dlen > buf.len().saturating_sub(*pos) {
                    return Err(corrupt(
                        "ClpSlot",
                        format!("dict len {dlen} exceeds remaining bytes"),
                    ));
                }
                let mut entries = Vec::with_capacity(dlen);
                for _ in 0..dlen {
                    let len = read_varint_u32(buf, pos)? as usize;
                    entries.push(utf8(take(buf, pos, len, "dict entry")?)?);
                }
                let codes: Vec<u16> = match width {
                    1 => take(buf, pos, count, "u8 codes")?
                        .iter()
                        .map(|&c| c as u16)
                        .collect(),
                    2 => {
                        let lanes = take(buf, pos, count.saturating_mul(2), "u16 codes")?;
                        let (lo, hi) = lanes.split_at(count);
                        lo.iter()
                            .zip(hi)
                            .map(|(&l, &h)| u16::from_le_bytes([l, h]))
                            .collect()
                    }
                    other => return Err(corrupt("ClpSlot", format!("unknown dict width {other}"))),
                };
                if let Some(bad) = codes.iter().find(|&&c| c as usize >= entries.len()) {
                    return Err(corrupt(
                        "ClpSlot",
                        format!("dict code {bad} out of range {}", entries.len()),
                    ));
                }
                Ok(Self::Dict { entries, codes })
            }
            CLP_SLOT_HEX => {
                let mut ends = Vec::with_capacity(count);
                let mut total = 0u32;
                for &l in take(buf, pos, count, "hex lens")? {
                    // At most MAX_COLUMN_DECODE_ROWS * 255 bytes, which fits in u32.
                    total += l as u32;
                    ends.push(total);
                }
                let bytes = take(buf, pos, total as usize, "hex bytes")?;
                Ok(Self::Hex { ends, bytes })
            }
            CLP_SLOT_PLAIN => {
                let mut lens = Vec::with_capacity(count);
                for _ in 0..count {
                    lens.push(read_varint_u32(buf, pos)? as usize);
                }
                let mut vals = Vec::with_capacity(count);
                for len in lens {
                    vals.push(utf8(take(buf, pos, len, "plain bytes")?)?);
                }
                Ok(Self::Plain(vals))
            }
            other => Err(corrupt("ClpSlot", format!("unknown slot kind {other}"))),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Int(v) | Self::HexInt { vals: v, .. } => v.len(),
            Self::Ipv4 { n, .. } => *n,
            Self::Dict { codes, .. } => codes.len(),
            Self::Hex { ends, .. } => ends.len(),
            Self::Plain(v) => v.len(),
        }
    }

    /// Append value `i`. `i < self.len()` is checked once per template in [`ClpColumn::parse`].
    fn append(&self, i: usize, out: &mut Vec<u8>) {
        match self {
            Self::Int(v) => append_i64(v[i], out),
            Self::HexInt { width, vals } => {
                // Writing to a Vec cannot fail.
                let _ = write!(out, "{:0width$x}", vals[i] as u64, width = *width);
            }
            Self::Ipv4 { lanes, n } => {
                for lane in 0..4 {
                    if lane > 0 {
                        out.push(b'.');
                    }
                    append_i64(lanes[lane * n + i] as i64, out);
                }
            }
            Self::Dict { entries, codes } => {
                out.extend_from_slice(entries[codes[i] as usize].as_bytes())
            }
            Self::Hex { ends, bytes } => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let start = if i == 0 { 0 } else { ends[i - 1] as usize };
                for &b in &bytes[start..ends[i] as usize] {
                    out.push(HEX[(b >> 4) as usize]);
                    out.push(HEX[(b & 0x0F) as usize]);
                }
            }
            Self::Plain(v) => out.extend_from_slice(v[i].as_bytes()),
        }
    }
}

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

struct ClpTemplate<'a> {
    /// Fixed text with escapes removed. `literals[k]` precedes variable `k`; the last one ends
    /// the line, so there is always one more literal than there are variables.
    literals: Vec<String>,
    slots: Vec<ClpSlot<'a>>,
}

impl ClpTemplate<'_> {
    fn append_row(&self, row_in_template: usize, out: &mut Vec<u8>) {
        for (k, lit) in self.literals.iter().enumerate() {
            if k > 0 {
                self.slots[k - 1].append(row_in_template, out);
            }
            out.extend_from_slice(lit.as_bytes());
        }
    }
}

fn split_template(tpl: &[u8]) -> Result<Vec<String>> {
    let mut literals = Vec::new();
    let mut cur = Vec::new();
    let mut bytes = tpl.iter();
    while let Some(&b) = bytes.next() {
        match b {
            CLP_VAR_MARKER => literals.push(std::mem::take(&mut cur)),
            CLP_ESC_MARKER => cur.push(
                *bytes
                    .next()
                    .ok_or_else(|| corrupt("ClpZstd", "truncated escape"))?,
            ),
            _ => cur.push(b),
        }
    }
    literals.push(cur);
    literals
        .into_iter()
        .map(|l| {
            String::from_utf8(l).map_err(|e| corrupt("ClpZstd", format!("invalid UTF-8: {e}")))
        })
        .collect()
}

/// One decompressed CLP chunk, borrowed. Lines are built only when asked for.
pub(crate) struct ClpColumn<'a> {
    pub presence: PresenceBitmap,
    /// `message` rows equal to `raw_data`. They are stored empty here.
    pub dedup: Option<PresenceBitmap>,
    templates: Vec<ClpTemplate<'a>>,
    /// Template of each row, or `u16::MAX` for a row stored empty.
    row_tids: Vec<u16>,
    /// Position of each row among the rows of its template.
    row_in_template: Vec<u32>,
}

impl<'a> ClpColumn<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let mut pos = 0usize;
        let presence = read_presence(raw, &mut pos)?;
        let n = presence.len;
        let dedup = if take(raw, &mut pos, 1, "dedup flag")?[0] != 0 {
            Some(read_presence(raw, &mut pos)?)
        } else {
            None
        };

        let n_tpls = read_varint_u32(raw, &mut pos)? as usize;
        if n_tpls > raw.len().saturating_sub(pos) {
            return Err(corrupt(
                "ClpZstd",
                format!("template count {n_tpls} exceeds remaining bytes"),
            ));
        }
        let mut heads: Vec<(Vec<String>, usize)> = Vec::with_capacity(n_tpls);
        for _ in 0..n_tpls {
            let len = read_varint_u32(raw, &mut pos)? as usize;
            let literals = split_template(take(raw, &mut pos, len, "template")?)?;
            let slot_count = read_varint_u32(raw, &mut pos)? as usize;
            if slot_count > raw.len().saturating_sub(pos) {
                return Err(corrupt(
                    "ClpZstd",
                    format!("template slot count {slot_count} exceeds remaining bytes"),
                ));
            }
            heads.push((literals, slot_count));
        }

        let tid_width = take(raw, &mut pos, 1, "tid width")?[0];
        let row_tids: Vec<u16> = match tid_width {
            1 => take(raw, &mut pos, n, "u8 tids")?
                .iter()
                .map(|&b| if b == u8::MAX { u16::MAX } else { b as u16 })
                .collect(),
            2 => take(raw, &mut pos, n.saturating_mul(2), "u16 tids")?
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
            other => return Err(corrupt("ClpZstd", format!("unknown tid width {other}"))),
        };

        let mut templates = Vec::with_capacity(n_tpls);
        for (literals, slot_count) in heads {
            let slots = (0..slot_count)
                .map(|_| ClpSlot::parse(raw, &mut pos))
                .collect::<Result<Vec<_>>>()?;
            templates.push(ClpTemplate { literals, slots });
        }

        let mut counts = vec![0u32; n_tpls];
        let mut row_in_template = Vec::with_capacity(n);
        for &tid in &row_tids {
            if tid == u16::MAX {
                row_in_template.push(0);
                continue;
            }
            let seen = counts
                .get_mut(tid as usize)
                .ok_or_else(|| corrupt("ClpZstd", format!("tid {tid} out of range {n_tpls}")))?;
            row_in_template.push(*seen);
            *seen += 1;
        }
        // Check every index `append_row` and `prove_rows` will use once, here. Templates without
        // rows count too: `prove_rows` looks at all of them.
        for (t, &rows) in templates.iter().zip(&counts) {
            let vars = t.literals.len() - 1;
            if t.slots.len() < vars || t.slots[..vars].iter().any(|s| s.len() < rows as usize) {
                return Err(corrupt("ClpZstd", "slot index out of bounds"));
            }
        }

        Ok(Self {
            presence,
            dedup,
            templates,
            row_tids,
            row_in_template,
        })
    }

    pub fn len(&self) -> usize {
        self.row_tids.len()
    }

    /// Append the line of `row` (nothing for a row stored empty).
    pub fn append_row(&self, row: usize, out: &mut Vec<u8>) {
        let tid = self.row_tids[row];
        if tid != u16::MAX {
            self.templates[tid as usize].append_row(self.row_in_template[row] as usize, out);
        }
    }

    /// Rebuild `row` into `buf` and borrow it as text.
    pub fn row_str<'b>(&self, row: usize, buf: &'b mut Vec<u8>) -> Result<&'b str> {
        buf.clear();
        self.append_row(row, buf);
        utf8(buf)
    }

    /// Find rows that `part_matches` proves on one piece of the line alone: fixed template text,
    /// or a dictionary value. Only a hit means something. A row without one can still match across
    /// a boundary or inside another variable, so the caller has to test its full line.
    ///
    /// Sound only when a match on a piece implies a match on every line that contains it, as for
    /// "contains" with an ASCII needle on an ASCII piece.
    pub fn prove_rows(&self, part_matches: impl Fn(&str) -> bool) -> ClpProof<'_> {
        ClpProof {
            col: self,
            templates: self
                .templates
                .iter()
                .map(|t| {
                    if t.literals.iter().any(|l| part_matches(l)) {
                        return TemplateProof::AllRows;
                    }
                    let mut dicts = Vec::new();
                    for (i, slot) in t.slots[..t.literals.len() - 1].iter().enumerate() {
                        if let ClpSlot::Dict { entries, .. } = slot {
                            let hits: Vec<bool> = entries.iter().map(|e| part_matches(e)).collect();
                            if hits.iter().any(|&h| h) {
                                dicts.push((i, hits));
                            }
                        }
                    }
                    TemplateProof::Dicts(dicts)
                })
                .collect(),
        }
    }

    fn into_parts(self, values: Vec<String>) -> (ColumnData, Option<PresenceBitmap>) {
        (
            ColumnData {
                presence: self.presence,
                values: ColumnValues::String(values),
                json_types: None,
            },
            self.dedup,
        )
    }
}

enum TemplateProof {
    AllRows,
    /// `(slot index, hit per dictionary entry)` for slots with at least one hit.
    Dicts(Vec<(usize, Vec<bool>)>),
}

/// Result of [`ClpColumn::prove_rows`].
pub(crate) struct ClpProof<'c> {
    col: &'c ClpColumn<'c>,
    templates: Vec<TemplateProof>,
}

impl ClpProof<'_> {
    pub fn is_proven(&self, row: usize) -> bool {
        let tid = self.col.row_tids[row];
        if tid == u16::MAX {
            return false;
        }
        match &self.templates[tid as usize] {
            TemplateProof::AllRows => true,
            TemplateProof::Dicts(dicts) => {
                let at = self.col.row_in_template[row] as usize;
                dicts.iter().any(|(slot, hits)| {
                    matches!(
                        &self.col.templates[tid as usize].slots[*slot],
                        ClpSlot::Dict { codes, .. } if hits[codes[at] as usize]
                    )
                })
            }
        }
    }
}

fn owned_line(col: &ClpColumn<'_>, row: usize, buf: &mut Vec<u8>) -> Result<String> {
    Ok(col.row_str(row, buf)?.to_string())
}

/// Decode a whole chunk to owned strings.
pub(crate) fn decode_clp_strings(raw: &[u8]) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    let col = ClpColumn::parse(raw)?;
    let mut buf = Vec::with_capacity(256);
    let vals = (0..col.len())
        .map(|r| owned_line(&col, r, &mut buf))
        .collect::<Result<Vec<_>>>()?;
    Ok(col.into_parts(vals))
}

/// Like [`decode_clp_strings`], building only `rows`. Every other row is empty and must not be
/// read; presence and dedup bits stay complete.
pub(crate) fn decode_clp_selected_rows(
    raw: &[u8],
    rows: &[u32],
) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    let col = ClpColumn::parse(raw)?;
    let mut buf = Vec::with_capacity(256);
    let mut vals = vec![String::new(); col.len()];
    for &r in rows {
        if let Some(v) = vals.get_mut(r as usize) {
            *v = owned_line(&col, r as usize, &mut buf)?;
        }
    }
    Ok(col.into_parts(vals))
}

/// Append a whole chunk to `out`: one buffer for the text, one for the offsets.
pub(crate) fn decode_clp_byte_view_append(
    raw: &[u8],
    out: &mut ByteViewColumn,
) -> Result<(PresenceBitmap, Option<PresenceBitmap>)> {
    let col = ClpColumn::parse(raw)?;
    if out.offsets.is_empty() {
        out.offsets.push(0);
    }
    out.offsets.reserve(col.len());
    for r in 0..col.len() {
        col.append_row(r, &mut out.data);
        let end = u32::try_from(out.data.len())
            .map_err(|_| corrupt("ClpZstd", "decoded text exceeds 4 GiB"))?;
        out.offsets.push(end);
    }
    Ok((col.presence, col.dedup))
}

#[cfg(test)]
#[path = "clp_read_tests.rs"]
pub(crate) mod tests;
