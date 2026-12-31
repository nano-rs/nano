// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6314 (f083): what a save or a publish compiles goes through the real
//! `nanosiem-api --parser-test-worker` first, which refuses a program that needs too much memory.

use nanosiem_parsers::parser_repository::parse_parser_yaml;
use nanosiem_parsers::parsers::{
    pipe::{
        preview::PipePreviewRequest,
        sandbox::{preview_with_executable, WORKER_ARGUMENT},
        Plan, Step,
    },
    test_sandbox::{register_worker_executable, CompileCheck},
    vrl_safety::{check_condition_isolated, check_program_isolated, MAX_CONDITION_BYTES},
    worker_process::peak_memory_bytes,
    VrlValidator,
};
use serde_json::json;
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;

fn with_worker() {
    register_worker_executable(Path::new(env!("CARGO_BIN_EXE_nanosiem-api")).to_path_buf());
}

fn step(kind: &str, config: serde_json::Value) -> Step {
    Step {
        id: format!("step_{kind}"),
        name: kind.into(),
        kind: kind.into(),
        enabled: true,
        condition: None,
        config: config.as_object().unwrap().clone(),
    }
}

fn plan(steps: Vec<Step>) -> Plan {
    Plan { version: 2, revision: 1, steps }
}

async fn check(check: CompileCheck) -> Result<(), String> {
    VrlValidator::new().check_compiles(vec![check]).await.unwrap().map_err(|refusal| refusal.reason)
}

/// `count` regular expressions of about 2 MiB each once compiled.
fn regexes(count: usize) -> impl Iterator<Item = String> {
    (0..count).map(|i| format!("match(string!(.message), r'(a{{100}}){{{}}}')", 100 + i % 7))
}

#[tokio::test]
async fn regex_bombs_are_refused_and_this_process_stays_small() {
    with_worker();
    check(CompileCheck::PlanProgram(".ok = true".into())).await.unwrap();
    let before = peak_memory_bytes().unwrap();

    let program: String = regexes(120).enumerate().map(|(i, m)| format!(".a{i} = {m}\n")).collect();
    let stored = plan(vec![step("vrl", json!({ "code": program }))]).stored().unwrap();
    // The plan of review round 2: 28 KiB of text.
    let flat: String = (0..600).map(|i| format!(".m{i} = match(string!(.message), r'a{{40000}}')\n")).collect();
    let flat = plan(vec![step("vrl", json!({ "code": flat }))]).stored().unwrap();
    for bomb in [
        CompileCheck::Plan(flat),
        CompileCheck::Plan(stored),
        CompileCheck::PlanProgram(program.clone()),
        CompileCheck::Program(program.clone()),
    ] {
        let refused = check(bomb).await.unwrap_err();
        assert!(refused.contains("of memory to compile") || refused.contains("stopped"), "{refused}");
    }
    let refused = check(CompileCheck::Program(program.clone())).await.unwrap_err();
    assert!(refused.contains("shorter repeats") && refused.contains("keeps running"), "{refused}");
    assert!(!VrlValidator::new().validate_vrl_bounded(&program).await.unwrap().valid);
    let refused = check_program_isolated("extension_vrl", &program).await.unwrap().unwrap_err();
    assert!(refused.starts_with("extension_vrl: "), "{refused}");

    // A preview compiles it too, and whatever becomes of it, not in this process.
    let request = PipePreviewRequest {
        parser_vrl: Some(program),
        extension_vrl: None,
        events: vec![json!({ "message": "x" })],
        inputs: None,
    };
    let worker = Path::new(env!("CARGO_BIN_EXE_nanosiem-api"));
    let _ = preview_with_executable(&request, Uuid::new_v4(), worker, &[WORKER_ARGUMENT]).await;

    let mut condition = String::from("false");
    for one in regexes(120).map(|m| format!(" || {m}")) {
        if condition.len() + one.len() <= MAX_CONDITION_BYTES {
            condition.push_str(&one);
        }
    }
    let refused = check_condition_isolated("sampling_exclude_condition", &condition).await.unwrap();
    assert!(refused.is_err());

    let grown = (peak_memory_bytes().unwrap() - before) / (1024 * 1024);
    assert!(grown < 48, "this process grew by {grown} MiB");
}

#[tokio::test]
async fn ordinary_mistakes_keep_their_message() {
    with_worker();
    let refused = check(CompileCheck::PlanProgram(".a = no_such_function(1)".into())).await.unwrap_err();
    assert!(refused.contains("no_such_function"), "{refused}");
    let writes = plan(vec![step("vrl", json!({ "code": "%nano_credential_id = 1" }))]).stored().unwrap();
    let refused = check(CompileCheck::Plan(writes)).await.unwrap_err();
    assert!(refused.contains("cannot write or delete event metadata"), "{refused}");
    let refused = check_condition_isolated("c", ".a = 1").await.unwrap().unwrap_err();
    assert!(refused.starts_with("c: "), "{refused}");
    check_condition_isolated("c", ".severity_id == 1").await.unwrap().unwrap();
}

/// Every step the editor offers that nano runs without Vector, and every parser in
/// `deploy/parsers-ocsf`. Prints what the worker adds to a save or a publish.
#[tokio::test]
async fn every_shipped_parser_and_pipe_step_still_compiles() {
    with_worker();
    let steps = vec![
        step("parse", json!({ "format": "json" })),
        step("rename", json!({ "field": "a", "target": "b" })),
        step("remove", json!({ "field": "c" })),
        step("set", json!({ "field": "d", "value": "e" })),
        step("redact", json!({ "fields": ["f"] })),
        step("mask", json!({ "fields": ["g"], "operation": "partial" })),
        step("fields", json!({ "operation": "rename", "field": "k", "target": "l" })),
        step("filter", json!({ "predicate": ".h == 1", "action": "drop" })),
        step("sample", json!({ "ratio": 10, "groupBy": "i" })),
        step("vrl", json!({ "code": ".j = upcase(string!(.message))" })),
    ];
    let steps = plan(steps);
    check(CompileCheck::Plan(steps.stored().unwrap())).await.unwrap();
    check(CompileCheck::PlanProgram(steps.program().unwrap())).await.unwrap();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../deploy/parsers-ocsf");
    let mut times = Vec::new();
    for dir in std::fs::read_dir(root).unwrap().map(|entry| entry.unwrap().path()) {
        let Ok(yaml) = std::fs::read_to_string(dir.join("parser.yaml")) else { continue };
        let Some(vrl) = parse_parser_yaml(&yaml).unwrap().parser_vrl.filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        let started = Instant::now();
        check(CompileCheck::PlanProgram(vrl)).await.unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        times.push((started.elapsed(), dir.file_name().unwrap().to_string_lossy().into_owned()));
    }
    times.sort();
    assert!(times.len() > 50, "{}", times.len());
    println!("median {:?}, largest {:?}", times[times.len() / 2], times[times.len() - 1]);
}
