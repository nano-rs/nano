// SPDX-License-Identifier: AGPL-3.0-or-later

use super::super::{FileParser, ParseError, ParserConfig};
use super::*;

fn too_large<T: std::fmt::Debug>(result: Result<T, ParseError>, what: &str) {
    match result {
        Err(ParseError::TooLarge(message)) => assert!(message.contains(what), "{message}"),
        other => panic!("expected TooLarge({what}), got {other:?}"),
    }
}

const SMALL: ParseLimits = ParseLimits { records: 3, values: 10, columns: 4, record_bytes: 64 };

#[test]
fn meter_counts_records_values_and_record_size() {
    let mut meter = Meter::new(SMALL);
    for _ in 0..3 {
        meter.charge_json("{}").unwrap();
    }
    too_large(meter.charge_json("{}"), "more than 3 records");

    too_large(Meter::new(SMALL).charge_json("[[],[],[],[],[],[],[]]"), "more than 10 values");
    too_large(Meter::new(SMALL).charge_json(&format!("\"{}\"", "x".repeat(64))), "record 1 is larger");
    // Punctuation inside a string is not a value.
    Meter::new(SMALL).charge_json(r#"{"a":",,,,,[[[[{{{\",,,,"}"#).unwrap();

    let long_name = vec!["n".repeat(640)];
    too_large(Meter::new(SMALL).charge_row(&long_name), "more than 10 values");
    Meter::new(SMALL).charge_row(&["a".to_string(), "b".to_string()]).unwrap();
}

#[test]
fn csv_column_check_follows_csv_quoting() {
    let ok = |text: &str| check_csv_columns(text, b',', SMALL).unwrap();
    ok("a,b,c,d\n1,2,3,4\r\n");
    ok("a,\"x,,,,,,,,\"\"y,,,,,,\n,,,,,,\",c\n");
    ok("a;b;c;d;e;f\n");
    too_large(check_csv_columns("a,b,c,d,e\n", b',', SMALL), "more than 4 columns");
    // A quote inside an unquoted field is plain text, as in the csv reader.
    too_large(check_csv_columns("a\"b,c,d,e,f\n", b',', SMALL), "more than 4 columns");
    // One record over several lines, through a quoted newline.
    too_large(check_csv_columns("\"\n\",b,\"\n\",d,e\n", b',', SMALL), "more than 4 columns");
}

/// Small bodies that would unpack to several GB are refused, with a message.
#[test]
fn files_that_unpack_far_beyond_their_size_are_refused() {
    let parser = FileParser::new();
    let row = ",".repeat(8_000_000);
    too_large(parser.parse(row.as_bytes(), &ParserConfig::csv()), "columns");

    // 48 MB of empty arrays: 24 million values of 32 bytes and up.
    let line = format!("{{\"a\":[{}[]]}}\n", "[],".repeat(2_600_000));
    let ndjson = line.repeat(8);
    drop(line);
    too_large(parser.parse(ndjson.as_bytes(), &ParserConfig::ndjson()), "values in total");
    let json = format!("[{}]", ndjson.trim_end().replace('\n', ","));
    drop(ndjson);
    too_large(parser.parse(json.as_bytes(), &ParserConfig::json()), "values in total");
    drop(json);

    let many = "{}\n".repeat(LIMITS.records + 1);
    too_large(parser.parse(many.as_bytes(), &ParserConfig::ndjson()), "records");
    let many = format!("[{}{{}}]", "{},".repeat(LIMITS.records));
    too_large(parser.parse(many.as_bytes(), &ParserConfig::json()), "records");

    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(LIMITS.record_bytes));
    too_large(parser.parse(big.as_bytes(), &ParserConfig::ndjson()), "larger than 16 MiB");
}

/// The largest table the product can store still loads, in every format.
#[test]
fn a_full_size_lookup_table_still_loads() {
    let parser = FileParser::new();
    let mut csv = String::from("ip,score,label\n");
    for i in 0..LIMITS.records {
        csv.push_str(&format!("10.{}.{}.{},{i},bad\n", i >> 16, (i >> 8) & 255, i & 255));
    }
    let parsed = parser.parse(csv.as_bytes(), &ParserConfig::csv()).unwrap();
    assert_eq!((parsed.successful, parsed.failed), (LIMITS.records, 0));
    drop(parsed);

    let ndjson = "{\"ip\":\"10.0.0.1\",\"score\":7}\n".repeat(LIMITS.records);
    let parsed = parser.parse(ndjson.as_bytes(), &ParserConfig::ndjson()).unwrap();
    assert_eq!((parsed.successful, parsed.total_lines), (LIMITS.records, LIMITS.records));
}

#[test]
fn failed_records_are_counted_but_only_some_are_kept() {
    let parser = FileParser::new();
    let bad = format!("{}\n", "é".repeat(5_000)).repeat(3_000);
    let parsed = parser.parse(bad.as_bytes(), &ParserConfig::ndjson()).unwrap();
    assert_eq!((parsed.failed, parsed.total_lines), (3_000, 3_000));
    assert_eq!(parsed.errors.len(), MAX_RETAINED_ERRORS);
    assert!(parsed.errors[0].raw.as_ref().unwrap().len() <= MAX_ERROR_RAW_BYTES);

    let csv = format!("a,b\n{}", "1\n".repeat(3_000));
    let parsed = parser.parse(csv.as_bytes(), &ParserConfig::csv()).unwrap();
    assert_eq!((parsed.failed, parsed.errors.len()), (3_000, MAX_RETAINED_ERRORS));
}

#[test]
fn streamed_json_array_keeps_the_strict_rules() {
    let parser = FileParser::new();
    let cfg = ParserConfig::json();
    let parse = |text: &str, cfg: &ParserConfig| parser.parse(text.as_bytes(), cfg);

    let mixed = parse(r#"[ {"a":{"b":[1,2]}} , 5, "x", [1], null, {"a":"é\n"} ]"#, &cfg).unwrap();
    assert_eq!((mixed.total_lines, mixed.successful, mixed.failed), (6, 2, 4));
    assert_eq!(mixed.records[0].fields["a"], serde_json::json!({"b": [1, 2]}));
    assert_eq!(mixed.records[1].line_number, 6);
    assert_eq!(mixed.errors[0].line_number, 2);

    // The record limit stops the work, not the syntax check or the count.
    let limited = parse(r#"[{"a":1},{"a":2},{"a":3}]"#, &cfg.clone().with_max_records(1)).unwrap();
    assert_eq!((limited.total_lines, limited.successful), (3, 1));
    for bad in [r#"[{"a":1},{"a":2"#, r#"[{"a":1},]"#, r#"[{"a":1}] x"#, r#"{"a":1}"#, "[1 2]"] {
        let result = parse(bad, &cfg.clone().with_max_records(1));
        assert!(matches!(result, Err(ParseError::InvalidJson(_))), "{bad}: {result:?}");
    }
    assert!(matches!(parse("[]", &cfg), Err(ParseError::NoValidRecords)));

    let strict = cfg.with_skip_invalid(false);
    assert!(matches!(parse(r#"[{"a":1},5]"#, &strict), Err(ParseError::InvalidFormat(_))));
    assert!(matches!(parse(r#"[{"a":1},5,"#, &strict), Err(ParseError::InvalidJson(_))));

    // Deep nesting is an error, not a crash.
    let deep = format!("[{{\"a\":{}{}}}]", "[".repeat(100_000), "]".repeat(100_000));
    assert!(matches!(parse(&deep, &ParserConfig::json()), Err(ParseError::InvalidJson(_))));
}
