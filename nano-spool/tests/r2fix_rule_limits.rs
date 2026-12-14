// SPDX-License-Identifier: AGPL-3.0-or-later

//! R2 review P2-13: every shipped detection / benchmark query must fit the nPL limits added in
//! the F1/F3 fix (256 KiB, 64 pipe stages, 64 operators per expression). Other parse errors
//! (legacy syntax, unsupported commands) are not this test's concern; only limit errors fail it.

use nano_spool::query::parse_npl;
use std::path::Path;

fn collect_queries(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                if matches!(k.as_str(), "query" | "npl" | "npl_query" | "search") {
                    if let Some(s) = x.as_str() {
                        out.push(s.to_string());
                        continue;
                    }
                }
                collect_queries(x, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_queries(x, out)),
        _ => {}
    }
}

#[test]
fn r2fix_shipped_queries_fit_npl_limits() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    if !root.join("benchmarks").is_dir() && !root.join("nanosiem-core").join("Cargo.toml").is_file() {
        // Standalone nano-rs/spool mirror checkout (no parent monorepo benchmarks/).
        return;
    }
    let mut total = 0usize;
    let mut over = Vec::new();
    for rel in [
        "benchmarks/public/detections/rules.json",
        "benchmarks/results/soc_ir_corpus.json",
        "benchmarks/results/soc_ir_corpus_udm.json",
    ] {
        let Ok(raw) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let mut qs = Vec::new();
        collect_queries(&v, &mut qs);
        for q in qs {
            total += 1;
            if let Err(e) = parse_npl(&q) {
                let msg = e.to_string();
                if msg.contains("the maximum is") {
                    over.push(format!("{rel}: {msg}: {}", q.chars().take(120).collect::<String>()));
                }
            }
        }
    }
    println!("checked {total} shipped queries; {} over the nPL limits", over.len());
    for o in &over {
        println!("OVER {o}");
    }
    assert!(total > 0, "no shipped queries found");
    assert!(over.is_empty(), "{} shipped queries exceed the nPL limits", over.len());
}
