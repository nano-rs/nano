// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6170: `nanosiem-query` is the open-core Layer 0 query engine crate,
//! verified via BOTH `cargo metadata --no-deps --locked --offline` (declared
//! inactive/optional/target-specific deps) AND `cargo metadata --locked --offline
//! --all-features` (`resolve.nodes` + `workspace_members`, closing `[patch.crates-io]`
//! and non-workspace intermediary blind spots), plus an independent source-level
//! open-core hygiene scan.
//!
//! Strict layer ordering (lower layers may never depend on or reach higher ones,
//! even through dev/build/target/renamed/optional/patched/external dependencies):
//!
//! `nanosiem-query` (0) -> `nanosiem-core` (1) -> `nanosiem-behavior` (2) ->
//! `nanosiem-rules` (3) / `nanosiem-cases` (3) / `nanosiem-parsers` (3,
//! siblings; `parsers` isolated from `behavior`) -> `nanosiem-hunts` (4) /
//! `nanosiem-soar` (4, mutually isolated siblings) -> `nanosiem-api-lib` (5) ->
//! `nanosiem-enterprise` (6) -> `nanosiem-search` (7) -> `nanosiem-api` (8)
//!
//! Invariants enforced:
//! - `nanosiem-query` has ZERO workspace crate dependencies (normal or build;
//!   in dev-dependencies only `nanosiem-query` itself to activate `test-support`).
//! - `nanosiem-query` declares NO `enterprise` feature and never reaches any
//!   closed crate (`nanosiem-enterprise`, `nanosiem-cases`, `nanosiem-hunts`, `nano-mssp`).
//! - `nanosiem-query/src/**/*.rs` and `nanosiem-query/build.rs` carry AGPL SPDX
//!   headers, ZERO `LicenseRef-NanoSIEM-Enterprise` declarations, and ZERO
//!   `feature = "enterprise"` cfg/cfg_attr/cfg! gates.
//! - `nanosiem-core` may reach only `nanosiem-query` and `nano-budget` (plus
//!   self + `nanosiem-test-db` in dev-dependencies).
//! - `nanosiem-rules`, `nanosiem-cases`, and `nanosiem-parsers` remain
//!   independent sibling domain crates above `nanosiem-core`.
//! - `nano-mssp` is strictly isolated (no other workspace crate may reach it).
//!
//! Works identically in the full private repository and the stripped open-core
//! mirror.

mod common;

use std::path::{Path, PathBuf};

use common::{
    layer_rank, load_workspace, reach, Kind, Workspace, API, API_LIB, BEHAVIOR, CASES, CLOSED,
    CONNECTOR, CORE, HUNTS, LAYER4_SIBLINGS, LAYER5_SIBLINGS, MELOD, MSSP, OCSF_FORGE, PARSERS,
    QUERY, RISK, RULES, SEARCH, SIBLINGS, SOAR,
};

/// Exact Cargo feature allow-list for open-core `nanosiem-query`. Any other
/// feature name (`enterprise`, `proprietary`, `commercial`, etc.) is rejected
/// in both `Cargo.toml` and `#[cfg]` / `#[cfg_attr]` / `cfg!` source gates.
const ALLOWED_QUERY_MANIFEST_FEATURES: [&str; 3] = ["default", "clickhouse", "test-support"];
const ALLOWED_QUERY_SOURCE_FEATURES: [&str; 2] = ["clickhouse", "test-support"];

fn violations(ws: &Workspace) -> Vec<String> {
    let mut found = Vec::new();

    if let Some(cycle) = &ws.resolved_cycle {
        found.push(format!("resolved cycle violation: {cycle}"));
    }

    // 1. `nanosiem-query` is a pure open-core Layer 0 leaf crate: zero workspace
    //    dependencies (only self dev-dependency for `test-support`) and only
    //    explicitly allow-listed open-core Cargo features.
    if let Some(q) = ws.get(QUERY) {
        for feat in q.features.keys() {
            if !ALLOWED_QUERY_MANIFEST_FEATURES.contains(&feat.as_str()) {
                found.push(format!(
                    "{QUERY} must not declare disallowed feature `{feat}`"
                ));
            }
        }
        for dep in &q.deps {
            if dep.kind != Kind::Dev {
                found.push(format!("{QUERY} depends on {}", dep.package));
            }
        }
    }

    // 2. Exact allow-lists for the lower layers (direct + transitive, declared + resolved).
    for (name, dev, allowed) in [
        (QUERY, false, &[][..]),
        (QUERY, true, &[QUERY]),
        (CORE, false, &["nano-budget", QUERY]),
        // Core's tests depend on core and query to turn on `test-support`.
        (CORE, true, &["nano-budget", QUERY, CORE, "nanosiem-test-db"]),
        (BEHAVIOR, false, &["nano-budget", QUERY, CORE]),
        (BEHAVIOR, true, &["nano-budget", QUERY, CORE, "nanosiem-test-db"]),
        (RULES, false, &["nano-budget", QUERY, CORE, BEHAVIOR]),
        (RULES, true, &["nano-budget", QUERY, CORE, BEHAVIOR, "nanosiem-test-db"]),
        (CASES, false, &["nano-budget", QUERY, CORE, BEHAVIOR]),
        (CASES, true, &["nano-budget", QUERY, CORE, BEHAVIOR, "nanosiem-test-db"]),
        (PARSERS, false, &["nano-budget", QUERY, CORE]),
        (PARSERS, true, &["nano-budget", QUERY, CORE, "nanosiem-test-db"]),
        (HUNTS, false, &["nano-budget", QUERY, CORE, BEHAVIOR, RULES]),
        (HUNTS, true, &["nano-budget", QUERY, CORE, BEHAVIOR, RULES, "nanosiem-test-db"]),
        (SOAR, false, &["nano-budget", QUERY, CORE, BEHAVIOR, CASES, CONNECTOR]),
        (SOAR, true, &["nano-budget", QUERY, CORE, BEHAVIOR, CASES, CONNECTOR, "nanosiem-test-db"]),
        (RISK, false, &["nano-budget", QUERY, CORE, BEHAVIOR, RULES]),
        (RISK, true, &["nano-budget", QUERY, CORE, BEHAVIOR, RULES, "nanosiem-test-db"]),
        (
            MELOD,
            false,
            &[
                "nano-budget",
                QUERY,
                CORE,
                BEHAVIOR,
                RULES,
                PARSERS,
                CASES,
                HUNTS,
                SOAR,
                RISK,
                CONNECTOR,
                OCSF_FORGE,
            ],
        ),
        (
            MELOD,
            true,
            &[
                "nano-budget",
                QUERY,
                CORE,
                BEHAVIOR,
                RULES,
                PARSERS,
                CASES,
                HUNTS,
                SOAR,
                RISK,
                CONNECTOR,
                OCSF_FORGE,
                "nanosiem-test-db",
            ],
        ),
    ] {
        if !ws.contains_key(name) {
            continue;
        }
        for dep in reach(ws, name, dev) {
            if !allowed.contains(&dep.as_str()) {
                let what = if dev { "tests reach" } else { "reaches" };
                found.push(format!("{name} {what} {dep}"));
            }
        }
    }

    // 3. Strict layer ordering, sibling independence, closed-crate isolation from
    //    `nanosiem-query`, and `nano-mssp` isolation across all workspace crates.
    for name in ws.keys() {
        for (dev, label) in [(false, "build"), (true, "test")] {
            for dep in reach(ws, name, dev) {
                if name == QUERY && CLOSED.contains(&dep.as_str()) {
                    found.push(format!(
                        "open-core violation: {QUERY} ({label}) reaches closed crate {dep}"
                    ));
                }
                if dep == MSSP && name != MSSP {
                    found.push(format!("layer violation: {name} ({label}) reaches {MSSP}"));
                }
                if SIBLINGS.contains(&name.as_str())
                    && SIBLINGS.contains(&dep.as_str())
                    && name != &dep
                {
                    found.push(format!(
                        "sibling violation: {name} ({label}) reaches sibling domain crate {dep}"
                    ));
                }
                if (name == PARSERS && dep == BEHAVIOR) || (name == BEHAVIOR && dep == PARSERS) {
                    found.push(format!(
                        "layer violation: {name} ({label}) reaches isolated domain crate {dep}"
                    ));
                }
                if (name == HUNTS && (dep == CASES || dep == PARSERS))
                    || ((name == CASES || name == PARSERS) && dep == HUNTS)
                {
                    found.push(format!(
                        "layer violation: {name} ({label}) reaches isolated domain crate {dep}"
                    ));
                }
                if (name == SOAR && (dep == RULES || dep == PARSERS))
                    || ((name == RULES || name == PARSERS) && dep == SOAR)
                {
                    found.push(format!(
                        "layer violation: {name} ({label}) reaches isolated domain crate {dep}"
                    ));
                }
                if (name == RISK && (dep == CASES || dep == PARSERS))
                    || ((name == CASES || name == PARSERS) && dep == RISK)
                {
                    found.push(format!(
                        "layer violation: {name} ({label}) reaches isolated domain crate {dep}"
                    ));
                }
                if LAYER4_SIBLINGS.contains(&name.as_str())
                    && LAYER4_SIBLINGS.contains(&dep.as_str())
                    && name != &dep
                {
                    found.push(format!(
                        "sibling violation: {name} ({label}) reaches sibling domain crate {dep}"
                    ));
                }
                if LAYER5_SIBLINGS.contains(&name.as_str())
                    && LAYER5_SIBLINGS.contains(&dep.as_str())
                    && name != &dep
                {
                    found.push(format!(
                        "sibling violation: {name} ({label}) reaches sibling domain crate {dep}"
                    ));
                }
                if let (Some(src_rank), Some(dst_rank)) = (layer_rank(name), layer_rank(&dep)) {
                    if dst_rank > src_rank {
                        found.push(format!(
                            "layer violation: {name} (layer {src_rank}, {label}) reaches {dep} (layer {dst_rank})"
                        ));
                    }
                }
            }
        }
    }

    found
}

#[test]
fn query_is_a_cycle_free_open_core_layer_0_leaf() {
    let ws = load_workspace(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."), true);
    for name in [QUERY, CORE, BEHAVIOR, RULES, PARSERS, API_LIB, SEARCH, API] {
        assert!(
            ws.contains_key(name),
            "{name} is not a workspace crate: update this test"
        );
    }
    assert_eq!(
        violations(&ws),
        Vec::<String>::new(),
        "\nnanosiem-query is Layer 0 (pure open-core leaf): it must have zero workspace \
         dependencies, no `enterprise` feature, and never reach nanosiem-core or any higher \
         or closed crate."
    );
}

// ============================================================================
// Source-level open-core hygiene scan for `nanosiem-query`
// ============================================================================

const AGPL_SPDX: &str = "// SPDX-License-Identifier: AGPL-3.0-or-later";
const ENTERPRISE_SPDX: &str = "LicenseRef-NanoSIEM-Enterprise";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

/// Comment- and literal-aware Rust tokenizer for scanning `cfg` / `cfg_attr` / `cfg!` gates.
fn tokenize_rust(src: &str) -> Vec<(Tok, usize)> {
    let b = src.as_bytes();
    let len = b.len();
    let mut i = 0;
    let mut line = 1usize;
    let mut out = Vec::new();
    while i < len {
        match b[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_ascii_whitespace() => i += 1,
            b'/' if i + 1 < len && b[i + 1] == b'/' => {
                i += 2;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                let mut depth = 1usize;
                i += 2;
                while i < len && depth > 0 {
                    if b[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && i + 1 < len && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'r' | b'b' | b'c' => {
                let raw_prefix = if b[i] == b'r' {
                    Some(1)
                } else if i + 1 < len && b[i + 1] == b'r' {
                    Some(2)
                } else {
                    None
                };
                if let Some(plen) = raw_prefix {
                    let mut j = i + plen;
                    let mut hashes = 0usize;
                    while j < len && b[j] == b'#' {
                        hashes += 1;
                        j += 1;
                    }
                    if j < len && b[j] == b'"' {
                        let start_line = line;
                        j += 1;
                        let content_start = j;
                        while j < len {
                            if b[j] == b'\n' {
                                line += 1;
                            }
                            if b[j] == b'"' {
                                let mut k = j + 1;
                                let mut seen = 0;
                                while seen < hashes && k < len && b[k] == b'#' {
                                    seen += 1;
                                    k += 1;
                                }
                                if seen == hashes {
                                    out.push((
                                        Tok::Str(src[content_start..j].to_string()),
                                        start_line,
                                    ));
                                    i = k;
                                    break;
                                }
                            }
                            j += 1;
                        }
                        if i < j {
                            i = len;
                        }
                        continue;
                    }
                }
                if (b[i] == b'b' || b[i] == b'c') && i + 1 < len && b[i + 1] == b'"' {
                    let start_line = line;
                    i += 2;
                    let s = read_quoted(src, &mut i, &mut line);
                    out.push((Tok::Str(s), start_line));
                    continue;
                }
                if b[i] == b'b' && i + 1 < len && b[i + 1] == b'\'' {
                    i += 2;
                    skip_char(b, &mut i, &mut line);
                    continue;
                }
                // Regular identifier starting with r/b/c
                let start = i;
                i += 1;
                while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push((Tok::Ident(src[start..i].to_string()), line));
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let s = read_quoted(src, &mut i, &mut line);
                out.push((Tok::Str(s), start_line));
            }
            b'\'' => {
                if i + 1 < len && b[i + 1] == b'\\' {
                    i += 1;
                    skip_char(b, &mut i, &mut line);
                } else if let Some(ch) = src[i + 1..].chars().next() {
                    let after = i + 1 + ch.len_utf8();
                    if after < len && b[after] == b'\'' {
                        if ch == '\n' {
                            line += 1;
                        }
                        i = after + 1;
                        continue;
                    }
                    out.push((Tok::Punct('\''), line));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push((Tok::Ident(src[start..i].to_string()), line));
            }
            c => {
                out.push((Tok::Punct(c as char), line));
                i += 1;
            }
        }
    }
    out
}

fn read_quoted(src: &str, i: &mut usize, line: &mut usize) -> String {
    let b = src.as_bytes();
    let mut s = String::new();
    while *i < b.len() {
        if b[*i] == b'\\' {
            *i += 1;
            if *i < b.len() {
                if b[*i] == b'\n' {
                    *line += 1;
                }
                s.push(b[*i] as char);
                *i += 1;
            }
        } else if b[*i] == b'"' {
            *i += 1;
            break;
        } else {
            if b[*i] == b'\n' {
                *line += 1;
            }
            s.push(b[*i] as char);
            *i += 1;
        }
    }
    s
}

fn skip_char(b: &[u8], i: &mut usize, line: &mut usize) {
    while *i < b.len() {
        if b[*i] == b'\\' {
            *i += 2;
        } else if b[*i] == b'\'' {
            *i += 1;
            break;
        } else {
            if b[*i] == b'\n' {
                *line += 1;
            }
            *i += 1;
        }
    }
}

fn slice_disallowed_features(slice: &[(Tok, usize)]) -> Vec<(String, usize)> {
    let mut bad = Vec::new();
    for w in slice.windows(3) {
        if let (Tok::Ident(k), Tok::Punct('='), Tok::Str(v)) = (&w[0].0, &w[1].0, &w[2].0) {
            if k == "feature" && !ALLOWED_QUERY_SOURCE_FEATURES.contains(&v.as_str()) {
                bad.push((v.clone(), w[0].1));
            }
        }
    }
    bad
}

fn check_open_core_source(rel: &str, src: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let first_line = src.lines().next().unwrap_or("");
    if first_line != AGPL_SPDX {
        issues.push(format!("{rel}:1: missing canonical AGPL header `{AGPL_SPDX}`"));
    }
    if src.contains(ENTERPRISE_SPDX) {
        issues.push(format!("{rel}: contains proprietary SPDX marker `{ENTERPRISE_SPDX}`"));
    }

    let toks = tokenize_rust(src);
    let mut i = 0;
    while i < toks.len() {
        // Attributes: #[cfg(...)] / #![cfg(...)] / #[cfg_attr(...)]
        if toks[i].0 == Tok::Punct('#') {
            let mut j = i + 1;
            if matches!(toks.get(j), Some((Tok::Punct('!'), _))) {
                j += 1;
            }
            if matches!(toks.get(j), Some((Tok::Punct('['), _))) {
                let mut depth = 1usize;
                let start = j + 1;
                j += 1;
                while j < toks.len() && depth > 0 {
                    match toks[j].0 {
                        Tok::Punct('[') => depth += 1,
                        Tok::Punct(']') => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let inner = &toks[start..j.saturating_sub(1)];
                if matches!(
                    inner.first(),
                    Some((Tok::Ident(a), _)) if a == "cfg" || a == "cfg_attr"
                ) {
                    for (feat, line) in slice_disallowed_features(inner) {
                        issues.push(format!(
                            "{rel}:{line}: `nanosiem-query` must not contain disallowed `feature = \"{feat}\"` cfg gate"
                        ));
                    }
                }
                i = j;
                continue;
            }
        }
        // Macro invocation: cfg!(...), cfg![...], cfg!{...}
        if matches!(&toks[i].0, Tok::Ident(id) if id == "cfg")
            && matches!(toks.get(i + 1), Some((Tok::Punct('!'), _)))
        {
            let delim = match toks.get(i + 2) {
                Some((Tok::Punct('('), _)) => Some(('(', ')')),
                Some((Tok::Punct('['), _)) => Some(('[', ']')),
                Some((Tok::Punct('{'), _)) => Some(('{', '}')),
                _ => None,
            };
            if let Some((open, close)) = delim {
                let mut depth = 1usize;
                let start = i + 3;
                let mut j = start;
                while j < toks.len() && depth > 0 {
                    match toks[j].0 {
                        Tok::Punct(c) if c == open => depth += 1,
                        Tok::Punct(c) if c == close => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let inner = &toks[start..j.saturating_sub(1)];
                for (feat, line) in slice_disallowed_features(inner) {
                    issues.push(format!(
                        "{rel}:{line}: `nanosiem-query` must not contain disallowed `cfg!(feature = \"{feat}\")`"
                    ));
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    issues
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn query_sources_carry_zero_enterprise_gates_or_proprietary_spdx() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![crate_dir.join("build.rs")];
    collect_rs(&crate_dir.join("src"), &mut files);
    files.sort();
    assert!(
        files.len() > 100,
        "expected >100 .rs files under nanosiem-query/src, found {}",
        files.len()
    );

    let mut problems = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(crate_dir)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        let src = std::fs::read_to_string(file).expect("read query source");
        problems.extend(check_open_core_source(&rel, &src));
    }
    assert!(
        problems.is_empty(),
        "open-core hygiene violation(s) in nanosiem-query:\n{}",
        problems.join("\n")
    );

    // Negative fixtures proving the scanner catches every forbidden form while
    // permitting allow-listed features (`clickhouse`, `test-support`) and prose.
    assert!(
        check_open_core_source(
            "ok.rs",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\n\
             // mentions feature = \"enterprise\" in comment\n\
             #[cfg(feature = \"clickhouse\")]\n\
             const MSG: &str = \"#[cfg(feature = \\\"enterprise\\\")]\";\n"
        )
        .is_empty()
    );
    assert!(!check_open_core_source("missing_spdx.rs", "pub fn x() {}\n").is_empty());
    let ent_spdx_fixture = format!("// SPDX-License-Identifier: {ENTERPRISE_SPDX}\npub fn x() {{}}\n");
    assert!(!check_open_core_source("ent_spdx.rs", &ent_spdx_fixture).is_empty());
    assert!(!check_open_core_source(
        "outer_cfg.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n#[cfg(all(unix, feature = \"enterprise\"))]\nmod secret;\n"
    )
    .is_empty());
    assert!(!check_open_core_source(
        "alternate_feature_cfg.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n#[cfg(feature = \"proprietary\")]\nmod secret;\n"
    )
    .is_empty());
    // Assemble `#![cfg(...)]` at runtime so `tools/check-mirror-enterprise-strip.py`'s
    // regex scanner for inner crate-level enterprise cfg gates does not strip this open test.
    let inner_cfg_fixture = format!(
        "{AGPL_SPDX}\n#{bang}[cfg(feature = \"enterprise\")]\n",
        bang = "!"
    );
    assert!(!check_open_core_source("inner_cfg.rs", &inner_cfg_fixture).is_empty());
    assert!(!check_open_core_source(
        "cfg_attr.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n#[cfg_attr(feature = \"enterprise\", allow(dead_code))]\npub fn f() {}\n"
    )
    .is_empty());
    assert!(!check_open_core_source(
        "cfg_macro.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\npub fn f() -> bool { cfg!(feature = \"enterprise\") }\n"
    )
    .is_empty());
    assert!(!check_open_core_source(
        "cfg_macro_brackets.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\npub fn f() -> bool { cfg![feature = \"enterprise\"] }\n"
    )
    .is_empty());
    assert!(!check_open_core_source(
        "cfg_macro_braces.rs",
        "// SPDX-License-Identifier: AGPL-3.0-or-later\npub fn f() -> bool { cfg! { feature = \"proprietary\" } }\n"
    )
    .is_empty());
}

// ============================================================================
// Synthetic workspace fixtures (declared + resolved, including patches &
// external non-workspace intermediaries)
// ============================================================================

const FIXTURE: [(&str, &str); 19] = [
    ("nano-budget", ""),
    ("nanosiem-test-db", ""),
    ("nano-spool", ""),
    (OCSF_FORGE, ""),
    (
        QUERY,
        "[dev-dependencies]\nnanosiem-query = { path = \".\" }\n",
    ),
    (
        CORE,
        "[dependencies]\nnano-budget = { path = \"../nano-budget\" }\n\
         nanosiem-query = { path = \"../nanosiem-query\" }\n",
    ),
    (
        BEHAVIOR,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n",
    ),
    (
        CONNECTOR,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n",
    ),
    (
        RULES,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         [dev-dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-test-db = { path = \"../nanosiem-test-db\" }\n",
    ),
    (
        CASES,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n",
    ),
    (
        PARSERS,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n",
    ),
    (
        HUNTS,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n",
    ),
    (
        SOAR,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-cases = { path = \"../nanosiem-cases\" }\n\
         nano-connector = { path = \"../nano-connector\" }\n",
    ),
    (
        RISK,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n",
    ),
    (
        MELOD,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n\
         nanosiem-parsers = { path = \"../nanosiem-parsers\" }\n\
         nanosiem-cases = { path = \"../nanosiem-cases\" }\n\
         nanosiem-hunts = { path = \"../nanosiem-hunts\" }\n\
         nanosiem-soar = { path = \"../nanosiem-soar\" }\n\
         nanosiem-risk = { path = \"../nanosiem-risk\" }\n\
         nano-connector = { path = \"../nano-connector\" }\n\
         ocsf-forge = { path = \"../ocsf-forge\" }\n",
    ),
    (
        API_LIB,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n\
         nanosiem-parsers = { path = \"../nanosiem-parsers\" }\n",
    ),
    (
        SEARCH,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n\
         nanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
    ),
    (
        API,
        "[dependencies]\nnanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n\
         nanosiem-search = { path = \"../nanosiem-search\" }\n",
    ),
    ("widgets", ""),
];

fn load_fixture_ext(
    case: &str,
    krate: &str,
    append: &str,
    root_append: &str,
    external_crates: &[(&str, &str)],
) -> Workspace {
    let root: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("query_dependency_direction")
        .join(case);
    let _ = std::fs::remove_dir_all(&root);
    let members: Vec<&str> = FIXTURE.iter().map(|(name, _)| *name).collect();
    let exclude_line = if external_crates.is_empty() {
        String::new()
    } else {
        let ext_names: Vec<&str> = external_crates.iter().map(|(name, _)| *name).collect();
        format!("exclude = {ext_names:?}\n")
    };
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\nresolver = \"2\"\nmembers = {members:?}\n{exclude_line}\
             [workspace.dependencies]\n\
             shared = {{ package = \"nanosiem-api-lib\", path = \"nanosiem-api-lib\" }}\n{root_append}"
        ),
    )
    .unwrap();
    for (name, body) in FIXTURE {
        let mut body = body.to_string();
        if name == krate {
            body.push_str(append);
        }
        std::fs::create_dir_all(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("lib.rs"), "").unwrap();
        let head = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\n[lib]\npath = \"lib.rs\"\n"
        );
        std::fs::write(root.join(name).join("Cargo.toml"), head + &body).unwrap();
    }
    for (ext_name, ext_body) in external_crates {
        std::fs::create_dir_all(root.join(ext_name)).unwrap();
        std::fs::write(root.join(ext_name).join("lib.rs"), "").unwrap();
        // Own `[workspace]` header + root `exclude` makes Cargo treat this as a
        // true external package outside the root workspace (absent from `--no-deps`).
        let head = format!(
            "[workspace]\n[package]\nname = \"{ext_name}\"\nversion = \"0.0.0\"\n[lib]\npath = \"lib.rs\"\n"
        );
        std::fs::write(root.join(ext_name).join("Cargo.toml"), head + ext_body).unwrap();
    }
    load_workspace(&root, false)
}

fn check_fixture_ext(
    case: &str,
    krate: &str,
    append: &str,
    root_append: &str,
    external_crates: &[(&str, &str)],
) -> Vec<String> {
    violations(&load_fixture_ext(case, krate, append, root_append, external_crates))
}

fn check_fixture(case: &str, krate: &str, append: &str) -> Vec<String> {
    check_fixture_ext(case, krate, append, "", &[])
}

#[test]
fn renamed_build_target_dev_enterprise_patched_external_and_cycle_escapes_are_caught() {
    assert_eq!(check_fixture("clean", QUERY, ""), Vec::<String>::new());

    for (case, krate, append, expected) in [
        (
            "query-enterprise-feature",
            QUERY,
            "[features]\nenterprise = []\n",
            "nanosiem-query must not declare disallowed feature `enterprise`",
        ),
        (
            "query-alternate-proprietary-feature",
            QUERY,
            "[features]\nproprietary = []\n",
            "nanosiem-query must not declare disallowed feature `proprietary`",
        ),
        (
            "query-to-core-cycle-optional",
            QUERY,
            "[dependencies.c]\npackage = \"nanosiem-core\"\npath = \"../nanosiem-core\"\noptional = true\n",
            "nanosiem-query depends on nanosiem-core",
        ),
        (
            "query-to-core-dev-dep",
            QUERY,
            "[dev-dependencies.c]\npackage = \"nanosiem-core\"\npath = \"../nanosiem-core\"\n",
            "layer violation: nanosiem-query (layer 0, test) reaches nanosiem-core (layer 1)",
        ),
        (
            "query-to-cases-closed",
            QUERY,
            "[dependencies.cs]\npackage = \"nanosiem-cases\"\npath = \"../nanosiem-cases\"\noptional = true\n",
            "open-core violation: nanosiem-query (build) reaches closed crate nanosiem-cases",
        ),
        (
            "query-to-soar-closed",
            QUERY,
            "[dependencies.sr]\npackage = \"nanosiem-soar\"\npath = \"../nanosiem-soar\"\noptional = true\n",
            "open-core violation: nanosiem-query (build) reaches closed crate nanosiem-soar",
        ),
        (
            "query-to-risk-closed",
            QUERY,
            "[dependencies.rk]\npackage = \"nanosiem-risk\"\npath = \"../nanosiem-risk\"\noptional = true\n",
            "open-core violation: nanosiem-query (build) reaches closed crate nanosiem-risk",
        ),
        (
            "query-to-melod-closed",
            QUERY,
            "[dependencies.ml]\npackage = \"nanosiem-melod\"\npath = \"../nanosiem-melod\"\noptional = true\n",
            "open-core violation: nanosiem-query (build) reaches closed crate nanosiem-melod",
        ),
        (
            "api-lib-to-melod-sibling",
            API_LIB,
            "[dependencies.nanosiem-melod]\npath = \"../nanosiem-melod\"\n",
            "sibling violation: nanosiem-api-lib (build) reaches sibling domain crate nanosiem-melod",
        ),
        (
            "melod-to-api-lib-sibling",
            MELOD,
            "[dependencies.nanosiem-api-lib]\npath = \"../nanosiem-api-lib\"\n",
            "sibling violation: nanosiem-melod (build) reaches sibling domain crate nanosiem-api-lib",
        ),
        (
            "query-workspace-inherited-alias",
            QUERY,
            "[dependencies.shared]\nworkspace = true\n",
            "nanosiem-query depends on nanosiem-api-lib",
        ),
        (
            "query-build-dep",
            QUERY,
            "[build-dependencies]\nnano-spool = { path = \"../nano-spool\" }\n",
            "nanosiem-query depends on nano-spool",
        ),
        (
            "query-target-dep",
            QUERY,
            "[target.'cfg(windows)'.dependencies]\nwidgets = { path = \"../widgets\" }\n",
            "nanosiem-query depends on widgets",
        ),
        (
            "core-to-rules-direct",
            CORE,
            "[dependencies.r]\npackage = \"nanosiem-rules\"\npath = \"../nanosiem-rules\"\noptional = true\n",
            "nanosiem-core reaches nanosiem-rules",
        ),
        (
            "core-to-parsers-direct",
            CORE,
            "[dependencies.p]\npackage = \"nanosiem-parsers\"\npath = \"../nanosiem-parsers\"\noptional = true\n",
            "nanosiem-core reaches nanosiem-parsers",
        ),
        (
            "core-to-behavior-direct",
            CORE,
            "[dependencies.b]\npackage = \"nanosiem-behavior\"\npath = \"../nanosiem-behavior\"\noptional = true\n",
            "nanosiem-core reaches nanosiem-behavior",
        ),
        (
            "query-to-behavior-upward",
            QUERY,
            "[dependencies.b]\npackage = \"nanosiem-behavior\"\npath = \"../nanosiem-behavior\"\noptional = true\n",
            "layer violation: nanosiem-query (layer 0, build) reaches nanosiem-behavior (layer 2)",
        ),
        (
            "query-to-parsers-upward",
            QUERY,
            "[dependencies.p]\npackage = \"nanosiem-parsers\"\npath = \"../nanosiem-parsers\"\noptional = true\n",
            "layer violation: nanosiem-query (layer 0, build) reaches nanosiem-parsers (layer 3)",
        ),
        (
            "parsers-to-behavior-isolated",
            PARSERS,
            "[dependencies.nanosiem-behavior]\npath = \"../nanosiem-behavior\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-behavior",
        ),
        (
            "parsers-to-rules-sibling",
            PARSERS,
            "[dependencies.nanosiem-rules]\npath = \"../nanosiem-rules\"\n",
            "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-rules",
        ),
        (
            "layer-api-lib-to-search",
            API_LIB,
            "[dependencies.nanosiem-search]\npath = \"../nanosiem-search\"\n",
            "layer violation: nanosiem-api-lib (layer 5, build) reaches nanosiem-search (layer 7)",
        ),
    ] {
        let found = check_fixture(case, krate, append);
        assert!(
            found.iter().any(|v| v == expected),
            "{case}: expected {expected:?}, got {found:#?}"
        );
    }

    // Resolved-graph blind-spot 1: `[patch.crates-io]` registry dep resolved to a workspace crate.
    // (`--no-deps` alone sees `source: "registry+..."` and drops it; `resolve.nodes` catches it.)
    let patched = check_fixture_ext(
        "query-patched-registry-dep",
        QUERY,
        "[dependencies]\nnano-spool = \"0.0.0\"\n",
        "[patch.crates-io]\nnano-spool = { path = \"nano-spool\" }\n",
        &[],
    );
    assert!(
        patched.iter().any(|v| v == "nanosiem-query reaches nano-spool"),
        "patched registry dep was not caught: {patched:#?}"
    );

    // Resolved-graph blind-spot 1b: `[patch.crates-io]` workspace cycle (`query -> [patch] -> core -> query`).
    let patched_cycle = check_fixture_ext(
        "query-patched-cycle-to-core",
        QUERY,
        "[dependencies]\nnanosiem-core = \"0.0.0\"\n",
        "[patch.crates-io]\nnanosiem-core = { path = \"nanosiem-core\" }\n",
        &[],
    );
    assert!(
        patched_cycle
            .iter()
            .any(|v| v.starts_with("resolved cycle violation:")),
        "patched cycle to nanosiem-core was not caught: {patched_cycle:#?}"
    );

    // Resolved-graph blind-spot 2: external non-workspace intermediary reaching a workspace crate.
    // (`--no-deps` has no entry for `ext-bridge`, so `ext-bridge -> nano-spool` is invisible without `resolve.nodes`.)
    let ext_ws = load_fixture_ext(
        "query-via-external-intermediary",
        QUERY,
        "[dependencies]\next-bridge = { path = \"../ext-bridge\" }\n",
        "",
        &[(
            "ext-bridge",
            "[dependencies]\nnano-spool = { path = \"../nano-spool\" }\n",
        )],
    );
    assert!(
        !ext_ws.contains_key("ext-bridge"),
        "ext-bridge must NOT be a workspace member in --no-deps"
    );
    let external = violations(&ext_ws);
    assert!(
        external.iter().any(|v| v == "nanosiem-query reaches nano-spool"),
        "external non-workspace intermediary was not caught: {external:#?}"
    );

    // Resolved-graph blind-spot 2b: external non-workspace intermediary forming a cycle (`query -> ext-bridge -> core -> query`).
    let ext_cycle = check_fixture_ext(
        "query-via-external-cycle-to-core",
        QUERY,
        "[dependencies]\next-bridge = { path = \"../ext-bridge\" }\n",
        "",
        &[(
            "ext-bridge",
            "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n",
        )],
    );
    assert!(
        ext_cycle
            .iter()
            .any(|v| v.starts_with("resolved cycle violation:")),
        "external intermediary cycle to nanosiem-core was not caught: {ext_cycle:#?}"
    );
}
