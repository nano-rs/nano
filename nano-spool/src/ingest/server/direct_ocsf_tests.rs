// SPDX-License-Identifier: AGPL-3.0-or-later

//! Body splitting, event validation and token policy. The HTTP behavior is in
//! `tests/direct_ocsf.rs`.

use super::*;
use serde_json::json;

fn split(body: &str) -> Result<Vec<&str>, SplitError> {
    split_events(body.as_bytes(), 3)
        .map(|events| events.into_iter().map(|e| std::str::from_utf8(e).unwrap()).collect())
}

#[test]
fn splits_lines_and_arrays() {
    assert_eq!(split("").unwrap(), Vec::<&str>::new());
    assert_eq!(split("\u{FEFF}{\"a\":1}\r\n\n {\"b\":2} \n").unwrap(), ["{\"a\":1}", "{\"b\":2}"]);
    assert_eq!(split(" [ ] ").unwrap(), Vec::<&str>::new());
    assert_eq!(split("[{\"a\":\"],[\"} ,\n 7,\"x\"]\n").unwrap(), ["{\"a\":\"],[\"}", "7", "\"x\""]);
    for bad in ["[", "[1", "[1,]", "[1 2]", "[1]{}", "[,]", "[{]"] {
        assert_eq!(split(bad), Err(SplitError::InvalidArray), "{bad}");
    }
    assert_eq!(split("1\n2\n3\n4"), Err(SplitError::TooMany));
    assert_eq!(split("[1,2,3,4]"), Err(SplitError::TooMany));
}

#[test]
fn checks_structure() {
    let check = |v: JsonValue| parse_event(v.to_string().as_bytes(), 0).map(|e| e.class_uid);
    let now = 1_795_000_000_000i64;
    for time in [json!(now), json!(now / 1000), json!(1_795_000_000.25), json!("2026-11-18T10:00:00.123456Z"), json!("2026-11-18T10:00:00+02:00")] {
        assert_eq!(check(json!({"class_uid": 1007, "time": time})), Ok(1007), "{time}");
    }
    for time in [json!(null), json!(0), json!(-5), json!("2026-11-18 10:00:00"), json!("1795000000"), json!({}), json!(u64::MAX), json!(1e300), json!(5), json!(946_684_799), json!(5_000_000_000i64), json!(now * 1_000), json!(now * 1_000_000), json!("1970-01-20T00:00:00Z")] {
        assert_eq!(check(json!({"class_uid": 1007, "time": time})), Err(Reject::InvalidTime), "{time}");
    }
    assert_eq!(check(json!({"class_uid": 1007})), Err(Reject::InvalidTime));
    // 4294969300 is 2^32 + 2004: it must not wrap around to a Detection Finding.
    for class in [json!(null), json!(0), json!(-1), json!("1007"), json!(1007.5), json!(4_294_969_300u64), json!(999), json!(1000), json!(1100), json!(9001), json!(101_001), json!(200_000), json!(301_001)] {
        assert_eq!(check(json!({"class_uid": class, "time": now})), Err(Reject::InvalidClassUid), "{class}");
    }
    assert_eq!(check(json!([1])), Err(Reject::NotAnObject));
    assert_eq!(parse_event(b"{\"a\":\"\xff\"}", 0).unwrap_err(), Reject::InvalidJson);
    assert_eq!(parse_event(b"{\"class_uid\":1}", 5).unwrap_err(), Reject::TooLarge);
}

/// No class of the published schema may be refused (OCSF 1.9 and 1.10, core and Windows).
#[test]
fn every_published_class_is_accepted() {
    let real = [1001..=1012, 2001..=2008, 3001..=3008, 4001..=4015, 5001..=5023, 5040..=5040, 6001..=6008, 7001..=7004, 8001..=8002]
        .into_iter()
        .flatten()
        .chain([201_001, 201_002, 201_003, 201_004, 205_004, 205_005, 205_019]);
    for class_uid in real {
        assert!(is_ocsf_class(class_uid), "{class_uid}");
    }
}

#[test]
fn fractional_seconds_keep_their_milliseconds() {
    let registry = ParserRegistry::new();
    let raw = json!({"class_uid": 1007, "time": 1_795_000_000.25}).to_string();
    let event = parse_event(raw.as_bytes(), 0).unwrap();
    let rec = registry.accept_direct_ocsf("t", "s".into(), 1007, event.payload, &raw, 1_795_000_001_000, 0);
    assert_eq!(rec.event_time_ms, 1_795_000_000_250);
    assert_eq!(rec.payload["time"], json!(1_795_000_000_250i64));
}

#[test]
fn reserved_names_move_under_unmapped() {
    let raw = json!({"class_uid": 1007, "time": 1_795_000_000, "tenant_id": "t", "Source_Type": "s", "unmapped": "keep"}).to_string();
    let payload = parse_event(raw.as_bytes(), 0).unwrap().payload;
    assert_eq!(
        payload,
        json!({"class_uid": 1007, "time": 1_795_000_000, "unmapped": {"_raw_unmapped": "keep", "tenant_id": "t", "Source_Type": "s"}})
    );
}

#[test]
fn pushed_token_descriptors_fail_closed() {
    let parse = |extra: &str| {
        let hash = "a".repeat(64);
        serde_json::from_str::<DynamicIngestToken>(&format!(
            r#"{{"id":"t","token_hash":"{hash}","enabled":true{extra}}}"#
        ))
    };
    // An older API, or a token file persisted before this field existed.
    let old = parse("").unwrap();
    assert_eq!(IngestTokenPolicy::resolve(&old), Ok(IngestTokenPolicy::default()));
    let direct = parse(r#","ingest_mode":"direct_ocsf","skip_pipelines":false"#).unwrap();
    let policy = IngestTokenPolicy::resolve(&direct).unwrap();
    assert!(policy.skip_enrichment && !policy.skip_pipelines);
    assert!(parse(r#","ingest_mode":"other""#).is_err());

    let store = DynamicIngestTokenStore::new();
    let standard_skip = parse(r#","skip_enrichment":true"#).unwrap();
    assert!(store.replace_tokens(vec![standard_skip]).is_err());
    // One hash cannot carry two policies.
    assert!(store.replace_tokens(vec![old, direct]).is_err());
}

#[test]
fn the_direct_door_is_not_an_otlp_route() {
    assert!(is_otlp_path("/v1/logs") && is_otlp_path("/otlp/v1/logs"));
    assert!(!is_otlp_path(PATH) && !is_otlp_path("/ingest"));
}
