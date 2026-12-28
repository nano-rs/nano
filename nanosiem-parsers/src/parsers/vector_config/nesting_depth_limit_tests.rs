// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5431: values nested past Vector's disk-buffer encoding limit are stored
//! as JSON text instead of being discarded after ingest acknowledged them.
//! Runs the shipped VRL on the VRL runtime.

use serde_json::{json, Value};

use super::parser_config::OCSF_PREPARE_VRL;
use super::{VectorConfigManager, MAX_STORED_NESTING_DEPTH, NESTING_DEPTH_LIMIT_TEST_VRL};

fn compile(program: &str) -> vrl::compiler::Program {
    vrl::compiler::compile(program, &vrl::stdlib::all())
        .unwrap_or_else(|d| {
            panic!("VRL compiles:\n{}", vrl::diagnostic::Formatter::new(program, d))
        })
        .program
}

fn run(program: &str, event: Value) -> Value {
    let compiled = compile(program);
    let mut target = vrl::compiler::TargetValue {
        value: vrl::value::Value::from(event),
        metadata: vrl::value::Value::from(json!({ "source_type": "acme" })),
        secrets: vrl::value::Secrets::new(),
    };
    vrl::compiler::runtime::Runtime::new(vrl::compiler::state::RuntimeState::default())
        .resolve(&mut target, &compiled, &vrl::compiler::TimeZone::Local)
        .unwrap_or_else(|e| panic!("VRL runtime: {e:?}"));
    target.value.try_into().expect("event json")
}

/// Container depth: a scalar is 0, `{}` is 1, `{"a": {}}` is 2.
fn depth(v: &Value) -> usize {
    match v {
        Value::Object(m) => 1 + m.values().map(depth).max().unwrap_or(0),
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn nested_objects(levels: usize) -> Value {
    let mut v = json!({ "leaf": levels });
    for _ in 0..levels {
        v = json!({ "k": v });
    }
    v
}

fn limit(value: Value) -> Value {
    let program = format!(
        "nano_test_value = .value\n{NESTING_DEPTH_LIMIT_TEST_VRL}. = {{ \"value\": nano_test_value }}\n"
    );
    run(&program, json!({ "value": value }))["value"].clone()
}

#[test]
fn the_level_count_matches_the_documented_limit() {
    assert_eq!(
        NESTING_DEPTH_LIMIT_TEST_VRL.matches("nano_depth_frontier = nano_depth_next").count(),
        MAX_STORED_NESTING_DEPTH
    );
    assert!(NESTING_DEPTH_LIMIT_TEST_VRL.contains(&format!("{{{}}}", MAX_STORED_NESTING_DEPTH + 1)));
    assert!(!NESTING_DEPTH_LIMIT_TEST_VRL.contains('$'), "pipeline files are env-interpolated");
    // NAN-6180: three collapse passes, so an over-limit value keeps this many brackets.
    let passes = NESTING_DEPTH_LIMIT_TEST_VRL.matches(r"r'\{\}|\[\]'").count();
    assert_eq!(passes, 3);
    let least = 2 * (MAX_STORED_NESTING_DEPTH + 1 - passes);
    assert!(NESTING_DEPTH_LIMIT_TEST_VRL.contains(&format!("length(nano_depth_shape) >= {least}\n")));
}

/// The limit as it was before the NAN-6180 gate: the walk ran for every event
/// with 25 opening brackets. Stored output must not depend on the gate.
fn ungated() -> String {
    let start = NESTING_DEPTH_LIMIT_TEST_VRL.find("if nano_depth_walk {\n    nano_depth_shape").expect("the second gate");
    let end = start + NESTING_DEPTH_LIMIT_TEST_VRL[start..].find("if nano_depth_walk {\n    nano_depth_frontier").expect("the walk");
    format!("{}{}", &NESTING_DEPTH_LIMIT_TEST_VRL[..start], &NESTING_DEPTH_LIMIT_TEST_VRL[end..])
}

/// A random container `depth` levels deep, with wide, shallow siblings and
/// strings and keys full of brackets, quotes and backslashes.
fn random_tree(depth: usize, seed: &mut u64) -> Value {
    let mut next = |n: u64| {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (*seed >> 33) % n
    };
    const TEXT: [&str; 8] = ["", "}}}}", "[[[[{{{{", "\"", "\\", "\\\"{", "a]\n\t[b", "\u{0}é}\u{2028}\"\\"];
    let (array, siblings, pick) = (next(2) == 0, next(4), next(8) as usize);
    let sibling = |i: u64| match (i + pick as u64) % 4 {
        0 => json!(TEXT[pick]),
        1 => json!({}),
        2 => json!([[], { TEXT[pick]: [TEXT[(pick + 3) % 8]] }]),
        _ => json!(i),
    };
    let child = (depth > 1).then(|| random_tree(depth - 1, seed));
    if array {
        Value::Array((0..siblings).map(sibling).chain(child).collect())
    } else {
        let keyed = (0..siblings).map(|i| (format!("{i}{}", TEXT[pick]), sibling(i)));
        Value::Object(keyed.chain(child.map(|c| (TEXT[(pick + 1) % 8].to_string(), c))).collect())
    }
}

#[test]
fn the_gate_never_changes_what_is_stored() {
    let program = |limit: &str| compile(&format!("nano_test_value = .value\n{limit}. = {{ \"value\": nano_test_value }}\n"));
    let (gated, reference) = (program(NESTING_DEPTH_LIMIT_TEST_VRL), program(&ungated()));
    let store = |program: &vrl::compiler::Program, value: &Value| -> String {
        let mut target = vrl::compiler::TargetValue {
            value: vrl::value::Value::from(json!({ "value": value })),
            metadata: vrl::value::Value::from(json!({})),
            secrets: vrl::value::Secrets::new(),
        };
        vrl::compiler::runtime::Runtime::new(vrl::compiler::state::RuntimeState::default())
            .resolve(&mut target, program, &vrl::compiler::TimeZone::Local)
            .unwrap_or_else(|e| panic!("VRL runtime: {e:?}"));
        serde_json::to_string(&target.value).expect("json")
    };
    let mut seed = 6180;
    let (mut kept, mut limited) = (0, 0);
    let mut check = |value: Value| {
        // Containers inside the event object, as the storage boundary sees them.
        let value = json!({ "v": value });
        let out = store(&gated, &value);
        assert_eq!(out, store(&reference, &value), "depth {}: {value}", depth(&value));
        let marked = out.contains("nano_nesting_truncated");
        assert_eq!(marked, depth(&value) > MAX_STORED_NESTING_DEPTH, "depth {}: {value}", depth(&value));
        if marked { limited += 1 } else { kept += 1 }
    };
    for levels in [1, 2, 21, 22, 23, 24, 25, 26, 27, 40] {
        for _ in 0..40 {
            check(random_tree(levels, &mut seed));
        }
    }
    // Exactly at and around the limit, with nothing else in the event: the
    // fewest brackets an over-limit value can have.
    for levels in [23, 24, 25, 26] {
        let (mut objects, mut arrays) = (json!({}), json!([]));
        for _ in 1..levels - 1 {
            objects = json!({ "k": objects });
            arrays = json!([arrays]);
        }
        check(objects);
        check(arrays);
    }
    // Wide, not deep; and brackets that are only text.
    check(json!((0..500).map(|i| json!({ "a": { "b": [i, {}] } })).collect::<Vec<_>>()));
    check(json!({ "raw": "{[".repeat(400), "json": serde_json::to_string(&nested_objects(60)).unwrap() }));
    assert!(kept > 100 && limited > 100, "{kept} kept, {limited} limited");
}

#[test]
fn values_within_the_limit_are_untouched() {
    for levels in [0, 5, 20, MAX_STORED_NESTING_DEPTH - 1] {
        let v = nested_objects(levels);
        assert_eq!(limit(v.clone()), v, "{levels} levels");
    }
    // Wide, not deep: many containers pass the bracket gate but stay as-is.
    let wide = json!({ "items": (0..60).map(|i| json!({ "i": i, "tags": [i] })).collect::<Vec<_>>() });
    assert_eq!(limit(wide.clone()), wide);
}

#[test]
fn deeper_values_are_kept_as_json_text_at_the_limit() {
    for levels in [MAX_STORED_NESTING_DEPTH, 30, 60, 125] {
        let original = nested_objects(levels);
        let out = limit(original.clone());
        assert!(depth(&out) <= MAX_STORED_NESTING_DEPTH, "{levels}: depth {}", depth(&out));
        assert_eq!(out["nano_nesting_truncated"], true);
        // Walk down to the stored text and check it is the original subtree.
        let mut cursor = &out;
        let mut expected = &original;
        for _ in 0..MAX_STORED_NESTING_DEPTH - 1 {
            cursor = &cursor["k"];
            expected = &expected["k"];
        }
        let text = cursor["k"].as_str().expect("the deep subtree is stored as text");
        assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), &expected["k"]);
    }
}

#[test]
fn nesting_through_arrays_is_limited_too() {
    let mut arrays = json!([1]);
    for _ in 0..40 {
        arrays = json!([arrays]);
    }
    let mut mixed = json!({ "x": 1 });
    for _ in 0..40 {
        mixed = json!([{ "a": mixed }]);
    }
    for v in [arrays, mixed] {
        let out = limit(json!({ "v": v, "flat": [{ "a": 1 }, { "b": [1, 2] }] }));
        assert!(depth(&out) <= MAX_STORED_NESTING_DEPTH, "depth {}", depth(&out));
        assert_eq!(out["flat"], json!([{ "a": 1 }, { "b": [1, 2] }]), "shallow siblings are kept");
    }
}

#[test]
fn the_ocsf_row_fits_and_marks_the_event() {
    let deep = json!({ "class_uid": 0, "time": 0, "unmapped": { "extra": nested_objects(120) } });
    let row = run(OCSF_PREPARE_VRL, deep);
    assert!(depth(&row["event"]) <= MAX_STORED_NESTING_DEPTH, "depth {}", depth(&row["event"]));
    assert_eq!(row["event"]["unmapped"]["nano_nesting_truncated"], true);

    let shallow = json!({ "class_uid": 0, "time": 0, "unmapped": { "extra": nested_objects(10) } });
    let row = run(OCSF_PREPARE_VRL, shallow);
    assert_eq!(row["event"]["unmapped"]["extra"], nested_objects(10));
    assert!(row["event"]["unmapped"].get("nano_nesting_truncated").is_none());
}

/// The generic OCSF lane and the UDM `clickhouse_mapping` carry the limit and
/// still compile (Vector refuses a config with any VRL diagnostic).
#[test]
fn every_storage_boundary_carries_the_limit_and_compiles() {
    let full = VectorConfigManager::pipeline_config_content_for(true);
    for (transform, var) in [
        ("generic_ocsf_prepare", "ocsf_event"),
        ("clickhouse_mapping", "ext_existing"),
    ] {
        let substituted = regex::Regex::new(r"\$\{[A-Z0-9_]+:-([^}]*)\}")
            .unwrap()
            .replace_all(&full, "$1")
            .into_owned();
        let table: toml::Table = substituted.parse().expect("config parses");
        let source = table["transforms"][transform]["source"]
            .as_str()
            .unwrap_or_else(|| panic!("{transform} has a VRL source"));
        assert!(
            source.contains(&format!("nano_depth_value = get({var}, nano_depth_path)")),
            "{transform} lost the nesting limit"
        );
        compile(source);
    }
}
