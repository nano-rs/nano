// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6314 (f083): submitted VRL runs in a resource-limited worker process, here the real
//! `ocsf-forge` executable.

use ocsf_forge::verifier::{compile_vrl_checked, compile_vrl_safe, execute_vrl_on_sample, CompileError};
use ocsf_forge::vrl_sandbox::{check_installable, check_published, register_worker_executable};
use serde_json::json;
use std::time::{Duration, Instant};

fn with_worker() {
    register_worker_executable(env!("CARGO_BIN_EXE_ocsf-forge").into());
}

#[test]
fn a_submitted_program_gives_the_same_result_for_every_sample() {
    with_worker();
    let program = compile_vrl_safe(
        r#". = {"n": length(string!(.message)), "f": 0.1 + 0.2, "text": .message, "at": t'2026-01-02T03:04:05Z'}"#,
    )
    .unwrap();
    for sample in ["", "one", "line\nbreak \u{0}\u{fffd}é", &"x".repeat(200_000)] {
        let out = execute_vrl_on_sample(&program, sample).unwrap();
        assert_eq!(
            out,
            json!({"n": sample.len(), "f": 0.1 + 0.2, "text": sample, "at": "2026-01-02T03:04:05Z"})
        );
    }
}

#[test]
fn a_runtime_error_does_not_end_the_session() {
    with_worker();
    let program = compile_vrl_safe(". = parse_json!(string!(.message))").unwrap();
    let error = execute_vrl_on_sample(&program, "not json").unwrap_err();
    assert!(error.contains("parse_json"), "{error}");
    assert_eq!(execute_vrl_on_sample(&program, r#"{"a":1}"#).unwrap(), json!({"a": 1}));
    assert_eq!(program.stopped(), None, "the program's own error is a result");
}

#[test]
fn a_slow_program_is_stopped_and_the_process_survives() {
    with_worker();
    let program = compile_vrl_safe(
        "n = 0\nxs = split(string!(.message), \"\")\nfor_each(xs) -> |_i, _a| { for_each(xs) -> |_j, _b| { n = n + 1 } }\n.n = n",
    )
    .unwrap();
    let started = Instant::now();
    let error = execute_vrl_on_sample(&program, &"x".repeat(100_000)).unwrap_err();
    assert!(error.contains("time limit"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    assert_eq!(program.stopped(), Some(error), "a comparison must see that a sample has no result");
}

/// `count` regular expressions of about 2 MiB each once compiled, in a few hundred bytes to a few
/// kilobytes of source without any nesting.
fn regex_bomb(count: usize) -> String {
    (0..count).map(|i| format!(".a{i} = match(string!(.message), r'(a{{100}}){{{}}}')\n", 100 + i % 7)).collect()
}

#[test]
fn compile_errors_come_back_from_the_worker() {
    with_worker();
    let rejected = compile_vrl_checked(".a = no_such_function(1)").err().unwrap();
    assert!(
        matches!(&rejected, CompileError::Rejected(why) if why.contains("no_such_function")),
        "{rejected:?}"
    );
    let blocked = compile_vrl_checked(".a = 1\nabort").err().unwrap();
    assert!(matches!(&blocked, CompileError::Rejected(why) if why.contains("abort")), "{blocked:?}");
}

/// What a worker accepts may still be too expensive for the process that ingests live events.
#[test]
fn a_program_that_needs_much_memory_is_checked_but_not_installed() {
    with_worker();
    let small = compile_vrl_safe(&regex_bomb(2)).unwrap();
    assert!(small.into_program().is_ok());
    let large = compile_vrl_safe(&regex_bomb(120)).unwrap();
    assert_eq!(execute_vrl_on_sample(&large, "a").unwrap()["a1"], false);
    let refused = large.into_program().err().unwrap();
    assert!(refused.contains("of memory to compile"), "{refused}");
}

/// The ingest node asks this before it compiles a pipeline itself. Unlike a parser that a caller
/// submits, a pipeline may use `abort`.
#[test]
fn a_pipeline_is_measured_before_it_is_installed() {
    with_worker();
    assert_eq!(check_installable(".a = 1\nif .b == 1 { abort }"), Ok(()));
    let invalid = check_installable(".a = no_such_function(1)").unwrap_err();
    assert!(matches!(&invalid, CompileError::Rejected(why) if why.contains("no_such_function")), "{invalid:?}");
    let large = check_installable(&regex_bomb(120)).unwrap_err();
    assert!(matches!(&large, CompileError::Rejected(why) if why.contains("of memory to compile")), "{large:?}");
    assert_eq!(check_published(&regex_bomb(120)), Ok(()), "it ran before this limit existed");
    assert!(check_published(".a = no_such_function(1)").is_err());
}

/// The attack of review round 1: about 40 KiB of flat regex literals. Only Linux enforces the
/// memory bound; the service itself must not grow on any system, so it never compiles them.
#[cfg(target_os = "linux")]
#[test]
fn a_regex_bomb_kills_the_worker_only() {
    with_worker();
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap().to_string();
        line.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap() / 1024
    };
    let before = peak();
    let error = compile_vrl_checked(&regex_bomb(900)).err().unwrap();
    assert!(matches!(&error, CompileError::NotChecked(why) if why.contains("limit")), "{error:?}");
    assert!(peak() - before < 64, "the parent grew by {} MiB", peak() - before);
}

/// Four calls grow ten bytes to 10^16. Only Linux enforces the memory bound.
#[cfg(target_os = "linux")]
#[test]
fn a_memory_bomb_kills_the_worker_only_and_is_not_retried() {
    with_worker();
    let program = compile_vrl_safe(
        "s = \"xxxxxxxxxx\"\ns = replace(s, \"x\", s)\ns = replace(s, \"x\", s)\ns = replace(s, \"x\", s)\ns = replace(s, \"x\", s)\n.n = length(s)",
    )
    .unwrap();
    let started = Instant::now();
    let error = execute_vrl_on_sample(&program, "a").unwrap_err();
    assert!(error.contains("memory or CPU limit"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    let again = Instant::now();
    for _ in 0..500 {
        assert_eq!(execute_vrl_on_sample(&program, "a").unwrap_err(), error);
    }
    assert!(again.elapsed() < Duration::from_secs(1), "a dead session starts no new worker");
    let healthy = compile_vrl_safe(".ok = true").unwrap();
    assert_eq!(execute_vrl_on_sample(&healthy, "a").unwrap()["ok"], true);
}

/// More jobs than worker slots, each comparing two programs, all finish.
#[test]
fn concurrent_jobs_with_two_programs_each_do_not_deadlock() {
    with_worker();
    let jobs: Vec<_> = (0..6)
        .map(|job| {
            std::thread::spawn(move || {
                let left = compile_vrl_safe(&format!(".left = {job}")).unwrap();
                let right = compile_vrl_safe(&format!(".right = {job}")).unwrap();
                for _ in 0..3 {
                    assert_eq!(execute_vrl_on_sample(&left, "a").unwrap()["left"], job);
                    assert_eq!(execute_vrl_on_sample(&right, "a").unwrap()["right"], job);
                }
            })
        })
        .collect();
    for job in jobs {
        job.join().unwrap();
    }
}

/// On Linux a worker dies with the *thread* that started it, so that must not be the job's thread.
#[test]
fn a_program_outlives_the_thread_that_compiled_it() {
    with_worker();
    let program = std::thread::spawn(|| compile_vrl_safe(".n = 1").unwrap()).join().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(execute_vrl_on_sample(&program, "x").unwrap(), json!({"message": "x", "n": 1}));
}

/// Not a test of its own: the process that the next test kills.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "helper of a_worker_dies_with_its_service"]
fn helper_that_holds_a_worker() {
    if std::env::var_os("HOLD_A_WORKER").is_none() {
        return;
    }
    with_worker();
    let _program = compile_vrl_safe(".n = 1").unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[cfg(target_os = "linux")]
#[test]
fn a_worker_dies_with_its_service() {
    // The state is the first field after the name in parentheses, the parent the second.
    let stat = |pid: &str| -> Option<(String, u32)> {
        let line = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let mut fields = line.rsplit_once(") ")?.1.split(' ');
        Some((fields.next()?.to_string(), fields.next()?.parse().ok()?))
    };
    let mut service = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_that_holds_a_worker", "--ignored"])
        .env("HOLD_A_WORKER", "1")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let worker = loop {
        let child = std::fs::read_dir("/proc").unwrap().flatten().find_map(|entry| {
            let pid = entry.file_name().into_string().ok()?;
            (stat(&pid)?.1 == service.id()).then_some(pid)
        });
        match child {
            Some(pid) => break pid,
            None => assert!(started.elapsed() < Duration::from_secs(30), "no worker started"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Let it finish exec and the compile, then kill only the service.
    std::thread::sleep(Duration::from_millis(500));
    assert!(stat(&worker).is_some_and(|(state, _)| state != "Z"), "the worker must be running");
    service.kill().unwrap();
    service.wait().unwrap();
    let started = Instant::now();
    while stat(&worker).is_some_and(|(state, _)| state != "Z") {
        assert!(started.elapsed() < Duration::from_secs(5), "the worker outlived its service");
        std::thread::sleep(Duration::from_millis(20));
    }
}
