// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6180: a cold render checks parsers on several threads and compiles
//! each one once. Neither may change a verdict, its order or its strictness.

use super::super::source_router_parity_tests::parser;
use super::*;
use crate::parsers::vrl_verdict_memo::{verdict, PARSER_COMPILE};

/// Whether the deploy guard's compile verdict for `text` is already known.
fn known(text: &str) -> bool {
    let mut ran = false;
    let _ = verdict(PARSER_COMPILE, text, || {
        ran = true;
        Err("probe".into())
    });
    !ran
}

#[test]
fn results_keep_the_order_of_the_items() {
    let items: Vec<u64> = (0..200).collect();
    let slow_first = |i: &u64| {
        std::thread::sleep(std::time::Duration::from_micros((200 - i) * 5));
        i * 2
    };
    assert_eq!(in_order(&items, slow_first), items.iter().map(|i| i * 2).collect::<Vec<_>>());
    assert!(in_order(&[] as &[u64], |i| *i).is_empty());
}

#[test]
fn the_workers_give_every_parser_its_own_verdict() {
    let manager = VectorConfigManager::new("/nonexistent");
    let mut set: Vec<Parser> = (0..24).map(|i| parser(&format!("p{i}"), "http", &[])).collect();
    for (i, p) in set.iter_mut().enumerate() {
        p.parser_vrl = match i % 4 {
            0 => format!(".n = {i}\n.b = get_env_var!(\"HOME\")"),
            1 => format!(".n = {i}\n.b = "),
            _ => format!(".n = {i}"),
        };
    }
    let one_by_one: Vec<_> = set.iter().map(|p| manager.render_safe_parser(p).0).collect();
    let together = manager.render_safe_parsers(&set);
    for (i, (a, b)) in one_by_one.iter().zip(&together).enumerate() {
        assert_eq!((a.id, &a.parser_vrl, a.enabled), (b.id, &b.parser_vrl, b.enabled), "{i}");
        assert_eq!(b.parser_vrl == set[i].parser_vrl, i % 4 > 1, "{i}: {}", b.parser_vrl);
    }
}

#[test]
fn the_deploy_guard_reuses_the_compile_of_the_text_it_reads_back() {
    let vrl = ".nan_6180_shared = 1\r\n.b = \"x\"";
    let mut p = parser("shared", "http", &[]);
    p.parser_vrl = vrl.into();
    let (safe, notes) = crate::parsers::vrl_safety::quarantine(&p);
    assert!(notes.is_empty(), "{notes:?}");
    let config = VectorConfigManager::new("/nonexistent").generate_parser_config(&safe);
    let doc: toml::Value = toml::from_str(&config).unwrap();
    let rendered = doc["transforms"]["shared_parse"]["source"].as_str().unwrap();
    assert!(known(rendered), "the guard would compile this again: {rendered:?}");
}

/// A verdict is shared only between identical compiles: a refused program, a
/// metadata read-only compile and another function set leave nothing behind.
#[tokio::test]
async fn no_other_compile_vouches_for_a_parser() {
    use crate::parsers::validator::VrlValidator;
    use crate::parsers::vrl_functions::VrlRegistry;

    let refused = ".nan_6180_refused = get_env_var!(\"HOME\")\n";
    assert!(!VrlValidator::new().validate_vrl(refused).await.unwrap().valid);
    assert!(!known(refused));

    let plan = ".nan_6180_read_only = 1\n";
    assert!(crate::parsers::vrl_guard::compile_metadata_read_only(plan, &VrlRegistry::Parser.functions()).is_ok());
    assert!(!known(plan));

    let almost = ".nan_6180_almost = 1\n";
    assert!(VrlValidator::new().validate_vrl(almost).await.unwrap().valid);
    assert!(known(almost));
    assert!(!known(".nan_6180_almost = 1"), "one byte apart is another program");
}
