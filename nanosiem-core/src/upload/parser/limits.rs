// SPDX-License-Identifier: AGPL-3.0-or-later

//! What one uploaded or fetched file may turn into in memory.
//!
//! The byte size of a file does not bound its parsed size: a two-byte cell or
//! an empty JSON array becomes a map entry of a hundred bytes or more. The
//! limits are far above any table the product can store (a lookup table holds
//! [`crate::lookup::MAX_LOOKUP_TABLE_ROWS`] rows and PostgreSQL 1,600
//! columns), so a real file never meets them.

use super::types::ParseError;

/// Longest raw text kept with one failed record. Above the preview's own
/// limit, so the preview can still tell that it shortened a line.
pub(super) const MAX_ERROR_RAW_BYTES: usize = 2 * crate::upload::service::MAX_PREVIEW_CELL_BYTES;
/// Most failed records kept with details; the rest are only counted.
pub(super) const MAX_RETAINED_ERRORS: usize = 1_000;

#[derive(Debug, Clone, Copy)]
pub(super) struct ParseLimits {
    pub records: usize,
    /// Cells of a CSV file, or JSON values at any depth, over the whole file.
    pub values: usize,
    /// Columns of one CSV row.
    pub columns: usize,
    /// Bytes of one JSON record.
    pub record_bytes: usize,
}

pub(super) const LIMITS: ParseLimits = ParseLimits {
    records: crate::lookup::MAX_LOOKUP_TABLE_ROWS as usize,
    values: 20_000_000,
    columns: 10_000,
    record_bytes: 16 * 1024 * 1024,
};

/// Running total for one file.
pub(super) struct Meter {
    limits: ParseLimits,
    records: usize,
    values: usize,
}

impl Meter {
    pub fn new(limits: ParseLimits) -> Self {
        Self { limits, records: 0, values: 0 }
    }

    fn charge(&mut self, values: usize) -> Result<(), ParseError> {
        self.records += 1;
        if self.records > self.limits.records {
            return Err(ParseError::TooLarge(format!(
                "more than {} records; split the file",
                self.limits.records
            )));
        }
        self.values = self.values.saturating_add(values);
        if self.values > self.limits.values {
            return Err(ParseError::TooLarge(format!(
                "more than {} values in total; split the file",
                self.limits.values
            )));
        }
        Ok(())
    }

    /// One CSV row. Each row's map holds its own copy of the column names, so
    /// a very long name costs more than one value.
    pub fn charge_row(&mut self, headers: &[String]) -> Result<(), ParseError> {
        self.charge(headers.iter().map(|h| 1 + h.len() / 64).sum())
    }

    /// One JSON record, checked while it is still text.
    pub fn charge_json(&mut self, raw: &str) -> Result<(), ParseError> {
        if raw.len() > self.limits.record_bytes {
            return Err(ParseError::TooLarge(format!(
                "record {} is larger than {} MiB",
                self.records + 1,
                self.limits.record_bytes / (1024 * 1024)
            )));
        }
        self.charge(json_value_count(raw))
    }
}

/// Upper bound on the JSON values in `raw`: every value but the first follows
/// a `[`, a `{` or a `,`.
fn json_value_count(raw: &str) -> usize {
    let mut count = 1;
    let mut in_string = false;
    let mut escaped = false;
    for b in raw.bytes() {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'[' | b'{' | b',' => count += 1,
                _ => {}
            }
        }
    }
    count
}

/// Refuse a CSV text with a row of more than `limits.columns` fields before
/// the csv reader indexes that row (it keeps an offset for every field).
pub(super) fn check_csv_columns(
    text: &str,
    delimiter: u8,
    limits: ParseLimits,
) -> Result<(), ParseError> {
    let mut fields = 1usize;
    let mut field_start = true;
    let mut in_quotes = false;
    let mut bytes = text.bytes().peekable();
    while let Some(b) = bytes.next() {
        if in_quotes {
            if b == b'"' && bytes.next_if_eq(&b'"').is_none() {
                in_quotes = false;
            }
        } else if b == delimiter {
            fields += 1;
            field_start = true;
            if fields > limits.columns {
                return Err(ParseError::TooLarge(format!(
                    "a row has more than {} columns; check the delimiter",
                    limits.columns
                )));
            }
        } else if b == b'\n' || b == b'\r' {
            fields = 1;
            field_start = true;
        } else {
            in_quotes = b == b'"' && field_start;
            field_start = false;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
