// SPDX-License-Identifier: AGPL-3.0-or-later

//! JSON array file parsing.
//!
//! Handles parsing of JSON files containing arrays of objects.

use serde::de::{DeserializeSeed, IgnoredAny, SeqAccess, Visitor};
use serde_json::value::RawValue;
use std::collections::HashMap;

use super::limits::{Meter, LIMITS};
use super::types::{ParseError, ParseResult, ParsedRecord, ParserConfig, RecordError};
use super::FileParser;

/// Hard upper bound on retained per-element `RecordError` entries so a JSON array
/// containing millions of non-object elements cannot exhaust memory.
const MAX_JSON_PARSE_ERRORS: usize = 1_000;

impl FileParser {
    /// Parse complete JSON array content (strict: rejects malformed or unclosed JSON).
    pub(super) fn parse_json(
        &self,
        text: &str,
        config: &ParserConfig,
    ) -> Result<ParseResult, ParseError> {
        self.parse_json_prefix(text, config, false)
    }

    /// Parse JSON array content, optionally tolerating trailing EOF truncation
    /// when `was_truncated` is `true` (e.g. a streaming preview capped at 4 MiB)
    /// and at least one complete array element was deserialized.
    ///
    /// When `was_truncated` is `false`, malformed or unclosed JSON always returns
    /// an error. Even when `was_truncated` is `true`, non-EOF syntax errors
    /// (such as invalid tokens, missing commas, trailing commas, or trailing
    /// garbage after `]`) still return an error.
    pub fn parse_json_prefix(
        &self,
        text: &str,
        config: &ParserConfig,
        was_truncated: bool,
    ) -> Result<ParseResult, ParseError> {
        if was_truncated {
            let (result, _, _) = Self::parse_truncated_json_array_inner(text, config)?;
            return Ok(result);
        }

        let mut result = ParseResult::new();

        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(ParseError::EmptyFile);
        }

        // Parse as complete JSON array, one element at a time.
        let mut failure = None;
        let mut deserializer = serde_json::Deserializer::from_str(trimmed);
        let parsed = ArrayReader { result: &mut result, config, failure: &mut failure }
            .deserialize(&mut deserializer)
            .and_then(|()| deserializer.end());
        match (parsed, failure) {
            // A failure that ended the read early; anything else that ends it
            // early is a syntax error, which wins over a rejected element.
            (Err(_), Some(error @ (ParseError::TooLarge(_) | ParseError::InvalidJson(_)))) => {
                return Err(error)
            }
            (Err(error), _) => return Err(error.into()),
            (Ok(()), Some(error)) => return Err(error),
            (Ok(()), None) => {}
        }

        if result.records.is_empty() && result.errors.is_empty() && result.failed == 0 {
            return Err(ParseError::NoValidRecords);
        }

        Ok(result)
    }

    /// Return `true` when a truncated byte prefix begins with a JSON array (`[`)
    /// and contains at least one complete JSON object element at the start.
    ///
    /// Used by preview auto-detection when a large JSON array file was truncated
    /// before its closing `]`.
    pub fn is_truncated_json_array_prefix(content: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(content) else {
            return false;
        };
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if !trimmed.starts_with('[') {
            return false;
        }
        let cfg = ParserConfig::json().with_max_records(1);
        matches!(
            Self::parse_truncated_json_array_inner(trimmed, &cfg),
            Ok((res, _, _)) if !res.records.is_empty()
        )
    }

    /// Extract a valid closed UTF-8 JSON array prefix containing up to
    /// `max_records` complete elements from a truncated JSON array byte buffer.
    ///
    /// Returns `(closed_utf8_json_bytes, elements_in_prefix, raw_prefix_bytes_consumed)`
    /// where `raw_prefix_bytes_consumed` is the byte span in `content` covered by
    /// those complete elements so preview callers can extrapolate `total_rows_estimate`
    /// from the full `total_file_bytes`.
    pub fn slice_truncated_json_array_prefix(
        &self,
        content: &[u8],
        config: &ParserConfig,
        max_records: usize,
    ) -> Result<(Vec<u8>, usize, usize), ParseError> {
        let text = self.decode_content(content, &config.encoding)?;
        let preview_cfg = ParserConfig {
            max_records: Some(max_records),
            ..config.clone()
        };
        let (_, last_complete_end, elements_seen) =
            Self::parse_truncated_json_array_inner(&text, &preview_cfg)?;

        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let leading_ws = text.len().saturating_sub(trimmed.len());
        let decoded_span = leading_ws.saturating_add(last_complete_end);
        let raw_span = if text.is_empty() {
            0
        } else {
            let scaled = (decoded_span as u128)
                .saturating_mul(content.len() as u128)
                / (text.len() as u128);
            usize::try_from(scaled).unwrap_or(content.len()).max(1)
        };

        let mut closed = Vec::with_capacity(last_complete_end.saturating_add(1));
        closed.extend_from_slice(&trimmed.as_bytes()[..last_complete_end]);
        closed.push(b']');

        Ok((closed, elements_seen, raw_span))
    }

    /// Add one array element, still text, to `result`.
    fn push_json_element(
        result: &mut ParseResult,
        meter: &mut Meter,
        raw: &str,
        line_number: usize,
        config: &ParserConfig,
    ) -> Result<(), ParseError> {
        match raw.starts_with('{') {
            true => {
                meter.charge_json(raw)?;
                let fields: HashMap<String, serde_json::Value> = serde_json::from_str(raw)?;
                result.add_record(ParsedRecord::new(fields, line_number));
                Ok(())
            }
            false => {
                if config.skip_invalid {
                    let max_errors = config
                        .max_records
                        .map_or(MAX_JSON_PARSE_ERRORS, |m| m.clamp(1, MAX_JSON_PARSE_ERRORS));
                    if result.errors.len() < max_errors {
                        result.add_error(RecordError::new(
                            line_number,
                            "Expected JSON object, got other type",
                        ));
                    } else {
                        result.failed += 1;
                    }
                    Ok(())
                } else {
                    Err(ParseError::InvalidFormat(format!(
                        "Element {} is not a JSON object",
                        line_number
                    )))
                }
            }
        }
    }

    /// Stream-deserialize elements from a truncated JSON array prefix one-by-one.
    /// Returns `(parse_result, last_complete_end_in_trimmed, elements_seen)`.
    fn parse_truncated_json_array_inner(
        text: &str,
        config: &ParserConfig,
    ) -> Result<(ParseResult, usize, usize), ParseError> {
        let mut result = ParseResult::new();

        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if trimmed.is_empty() {
            return Err(ParseError::EmptyFile);
        }

        if !trimmed.starts_with('[') {
            let _: Vec<IgnoredAny> = serde_json::from_str(trimmed)?;
            return Err(ParseError::InvalidFormat(
                "Expected JSON array starting with '['".to_string(),
            ));
        }

        if config.max_records == Some(0) {
            return Err(ParseError::NoValidRecords);
        }

        let start_ptr = trimmed.as_ptr() as usize;
        let mut rest = trimmed[1..].trim_start();

        if let Some(after_close) = rest.strip_prefix(']') {
            if !after_close.trim().is_empty() {
                let _: Vec<IgnoredAny> = serde_json::from_str(trimmed)?;
            }
            return Err(ParseError::NoValidRecords);
        }

        let mut meter = Meter::new(LIMITS);
        let mut elements_seen: usize = 0;
        let mut last_complete_end: usize = 1;

        loop {
            rest = rest.trim_start();
            if rest.is_empty() {
                if elements_seen > 0 {
                    break;
                }
                let _: Vec<IgnoredAny> = serde_json::from_str(trimmed)?;
                return Err(ParseError::NoValidRecords);
            }

            let mut stream =
                serde_json::Deserializer::from_str(rest).into_iter::<&RawValue>();
            let (value, elem_end_in_trimmed, rest_after_elem) = match stream.next() {
                Some(Ok(val)) => {
                    let consumed = stream.byte_offset();
                    let after = &rest[consumed..];
                    let end_off = (after.as_ptr() as usize).saturating_sub(start_ptr);
                    (val.get(), end_off, after)
                }
                Some(Err(err)) => {
                    if err.is_eof() && elements_seen > 0 {
                        break;
                    }
                    return Err(ParseError::InvalidJson(err));
                }
                None => {
                    if elements_seen > 0 {
                        break;
                    }
                    let _: Vec<IgnoredAny> = serde_json::from_str(trimmed)?;
                    return Err(ParseError::NoValidRecords);
                }
            };

            // A primitive value touching the exact truncation boundary (e.g. a number
            // cut mid-digits) may be incomplete; drop that trailing element when we
            // already parsed at least one complete element before it.
            let after_ws = rest_after_elem.trim_start();
            let is_primitive_at_eof = after_ws.is_empty()
                && !value.starts_with(['{', '[', '"']);
            if is_primitive_at_eof && elements_seen > 0 {
                break;
            }

            elements_seen += 1;
            last_complete_end = elem_end_in_trimmed;
            let line_number = elements_seen;
            Self::push_json_element(&mut result, &mut meter, value, line_number, config)?;

            if let Some(after_comma) = after_ws.strip_prefix(',') {
                rest = after_comma;
                if let Some(max) = config.max_records {
                    if result.successful >= max || elements_seen >= max {
                        break;
                    }
                }
            } else if let Some(after_close) = after_ws.strip_prefix(']') {
                if !after_close.trim().is_empty() {
                    let _: Vec<IgnoredAny> = serde_json::from_str(trimmed)?;
                }
                break;
            } else if after_ws.is_empty() {
                // Cleanly truncated right after a complete element before `,` or `]`.
                break;
            } else {
                return Err(ParseError::InvalidFormat(format!(
                    "Expected ',' or ']' after element {}",
                    line_number
                )));
            }
        }

        result.total_lines = elements_seen;

        if result.records.is_empty() && result.errors.is_empty() && result.failed == 0 {
            return Err(ParseError::NoValidRecords);
        }

        Ok((result, last_complete_end, elements_seen))
    }
}

/// Reads a JSON array one element at a time, so only the elements that are
/// kept are ever unpacked.
struct ArrayReader<'a> {
    result: &'a mut ParseResult,
    config: &'a ParserConfig,
    /// Why the file is refused, when that is not a syntax error.
    failure: &'a mut Option<ParseError>,
}

impl<'de> DeserializeSeed<'de> for ArrayReader<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ArrayReader<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut meter = Meter::new(LIMITS);
        loop {
            // Bound total elements scanned as well as valid records, so arrays
            // of millions of non-objects cannot do unbounded work. The rest is
            // still read, for its syntax and to count it.
            let index = self.result.total_lines;
            let enough = self
                .config
                .max_records
                .is_some_and(|max| self.result.successful >= max || index >= max);
            if enough || self.failure.is_some() {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok(());
                }
                self.result.total_lines += 1;
                continue;
            }
            let Some(raw) = seq.next_element::<&RawValue>()? else {
                return Ok(());
            };
            self.result.total_lines += 1;
            if let Err(error) = FileParser::push_json_element(
                self.result,
                &mut meter,
                raw.get(),
                index + 1,
                self.config,
            ) {
                let stop = !matches!(error, ParseError::InvalidFormat(_));
                *self.failure = Some(error);
                if stop {
                    return Err(serde::de::Error::custom("stopped"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_json_array_prefix_streams_first_n_elements_cleanly() {
        let parser = FileParser::new();

        // Build a large JSON array and truncate mid-object (simulating 4 MiB prefix cap).
        let mut full = String::from("[");
        for i in 0..250 {
            if i > 0 {
                full.push(',');
            }
            full.push_str(&format!(
                r#"{{"id":{},"host":"srv-{:04}","payload":"{}"}}"#,
                i,
                i,
                "x".repeat(64)
            ));
        }
        full.push(']');

        // Cut mid-string well before the end (contains > 20 complete objects, ends mid-object).
        let cut = 3_000;
        let truncated = &full[..cut];
        assert!(
            !truncated.trim_end().ends_with(']'),
            "fixture must be cut mid-array"
        );
        assert!(FileParser::is_truncated_json_array_prefix(
            truncated.as_bytes()
        ));

        let config = ParserConfig::json().with_max_records(10);
        let parsed = parser.parse_json_prefix(truncated, &config, true).unwrap();
        assert_eq!(parsed.records.len(), 10);
        assert_eq!(parsed.successful, 10);
        assert_eq!(parsed.failed, 0);
        assert_eq!(parsed.records[0].get_i64("id"), Some(0));
        assert_eq!(parsed.records[9].get_i64("id"), Some(9));

        // Slicing produces a valid closed JSON array and accurate byte span for extrapolation.
        let (closed, count, raw_span) = parser
            .slice_truncated_json_array_prefix(truncated.as_bytes(), &ParserConfig::json(), 10)
            .unwrap();
        assert_eq!(count, 10);
        assert!(raw_span > 0 && raw_span < truncated.len());
        let reparsed = parser.parse(&closed, &ParserConfig::json()).unwrap();
        assert_eq!(reparsed.records.len(), 10);
        assert_eq!(reparsed.records[9].get_str("host"), Some("srv-0009"));

        // Extrapolated total row estimate using full file size matches 250 closely.
        let estimated = (count as u128 * full.len() as u128 / raw_span as u128) as usize;
        assert!(
            (235..=265).contains(&estimated),
            "expected estimate near 250, got {estimated}"
        );
    }

    #[test]
    fn truncated_json_array_handles_cut_after_comma_and_after_closing_brace() {
        let parser = FileParser::new();
        let cfg = ParserConfig::json().with_max_records(10);

        let after_comma = r#"[{"id":1},{"id":2},"#;
        let r1 = parser.parse_json_prefix(after_comma, &cfg, true).unwrap();
        assert_eq!(r1.records.len(), 2);

        let after_brace = r#"[{"id":1},{"id":2}"#;
        let r2 = parser.parse_json_prefix(after_brace, &cfg, true).unwrap();
        assert_eq!(r2.records.len(), 2);

        let (closed, count, _) = parser
            .slice_truncated_json_array_prefix(after_comma.as_bytes(), &ParserConfig::json(), 10)
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(closed, br#"[{"id":1},{"id":2}]"#);
    }

    #[test]
    fn non_truncated_malformed_json_still_returns_error() {
        let parser = FileParser::new();
        let cfg = ParserConfig::json().with_max_records(10);

        // Unclosed array MUST fail when was_truncated == false (both parse_json_prefix and parse/preview).
        let unclosed = r#"[{"id":1},{"id":2"#;
        assert!(parser.parse_json_prefix(unclosed, &cfg, false).is_err());
        assert!(parser.parse(unclosed.as_bytes(), &cfg).is_err());
        assert!(parser
            .preview(unclosed.as_bytes(), &ParserConfig::json(), 10)
            .is_err());

        // Genuine syntax errors fail even when was_truncated == true.
        let syntax_err = r#"[{"id":1},{"id":@bad},{"id":3"#;
        assert!(parser.parse_json_prefix(syntax_err, &cfg, true).is_err());

        let trailing_comma = r#"[{"id":1},]"#;
        assert!(parser
            .parse_json_prefix(trailing_comma, &cfg, true)
            .is_err());

        let missing_comma = r#"[{"id":1}{"id":2}]"#;
        assert!(parser.parse_json_prefix(missing_comma, &cfg, true).is_err());

        // Zero complete elements before EOF also fails even when was_truncated == true.
        let zero_complete = r#"[{"blob":"unterminated"#;
        assert!(parser.parse_json_prefix(zero_complete, &cfg, true).is_err());

        // Non-JSON CSV starting with `[` is not misidentified as a truncated JSON array.
        assert!(!FileParser::is_truncated_json_array_prefix(
            b"[header],col2\na,b\n"
        ));
        assert!(!FileParser::is_truncated_json_array_prefix(
            b"[1],col2\na,b\n"
        ));
    }

    #[test]
    fn non_object_json_array_bounds_elements_scanned_and_retained_errors() {
        let parser = FileParser::new();

        // Build a truncated array of 5,000 non-object integers.
        let mut many_ints = String::from("[");
        for i in 0..5_000 {
            if i > 0 {
                many_ints.push(',');
            }
            many_ints.push_str(&i.to_string());
        }
        let truncated_ints = format!("{many_ints},");
        let closed_ints = format!("{many_ints}]");

        // 1. With max_records = Some(25), BOTH truncated and full parsers stop at 25 elements!
        let bounded_cfg = ParserConfig::json().with_max_records(25);
        let r_trunc = parser
            .parse_json_prefix(&truncated_ints, &bounded_cfg, true)
            .unwrap();
        assert_eq!(r_trunc.total_lines, 25);
        assert_eq!(r_trunc.failed, 25);
        assert!(r_trunc.errors.len() <= 25);
        assert!(r_trunc.records.is_empty());

        let r_full_bounded = parser
            .parse_json_prefix(&closed_ints, &bounded_cfg, false)
            .unwrap();
        assert_eq!(r_full_bounded.failed, 25);
        assert!(r_full_bounded.errors.len() <= 25);

        // 2. Without max_records, retained parse errors are capped at MAX_JSON_PARSE_ERRORS (1,000)
        //    while `failed` still accurately counts all 5,000 invalid elements.
        let unbounded_cfg = ParserConfig::json();
        let r_unbounded = parser
            .parse_json_prefix(&truncated_ints, &unbounded_cfg, true)
            .unwrap();
        assert_eq!(r_unbounded.total_lines, 5_000);
        assert_eq!(r_unbounded.failed, 5_000);
        assert_eq!(r_unbounded.errors.len(), MAX_JSON_PARSE_ERRORS);

        // 3. `is_truncated_json_array_prefix` exits in O(1) on huge non-object arrays.
        assert!(!FileParser::is_truncated_json_array_prefix(
            truncated_ints.as_bytes()
        ));
    }
}
