// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6171: the crate layers point one way, `nanosiem-parsers` stays strictly
//! open-core above `nanosiem-core`, and sibling layer-3 crates never cross-depend.
//!
//! Strict layer ordering (lower layers may never depend on or reach higher ones,
//! even through dev/build/target/optional/renamed/patched/non-workspace
//! intermediary dependencies):
//!
//! `nanosiem-query` (0) -> `nanosiem-core` (1) -> `nanosiem-behavior` (2) ->
//! `nanosiem-rules` (3) / `nanosiem-cases` (3) / `nanosiem-parsers` (3,
//! siblings; `parsers` isolated from `behavior`) -> `nanosiem-hunts` (4) /
//! `nanosiem-soar` (4, mutually isolated siblings) -> `nanosiem-api-lib` (5) ->
//! `nanosiem-enterprise` (6) -> `nanosiem-search` (7) -> `nanosiem-api` (8)
//!
//! `nanosiem-parsers`, `nanosiem-rules`, and `nanosiem-cases` are independent
//! sibling domain layers: `nanosiem-parsers` may depend ONLY on `nanosiem-core`
//! (plus `nanosiem-test-db` in dev-dependencies, reaching `nanosiem-query` and
//! `nano-budget` transitively through `nanosiem-core`), must declare NO
//! `enterprise` feature and never activate `nanosiem-core/enterprise` (directly
//! or indirectly), and must never reach `nanosiem-behavior`, `nanosiem-rules`,
//! `nanosiem-cases`, `nanosiem-hunts`, `nanosiem-soar`, `nanosiem-enterprise`,
//! `nanosiem-api-lib`, `nanosiem-search`, `nanosiem-api`, `nano-spool`, or
//! `nano-mssp`.
//!
//! The guard enforces THREE independent views directly from Cargo (never by
//! grepping manifest text):
//! 1. Declared edges via `cargo metadata --no-deps --locked --offline` (catches
//!    disabled optional, target-specific, build, dev, renamed, and
//!    workspace-inherited deps) via the shared loader in
//!    `nanosiem-query/tests/common/mod.rs`.
//! 2. Resolved Cargo package-ID graph via `cargo metadata --locked --offline
//!    --all-features` (`resolve.nodes` + `workspace_members`, closing
//!    `[patch.crates-io]` and non-workspace path/registry intermediary blind spots).
//! 3. Isolated `nanosiem-parsers` production feature graph via
//!    `cargo tree -p nanosiem-parsers -e normal,build --all-features` (proves
//!    Cargo itself never activates `nanosiem-core/enterprise` or any sibling or
//!    upward workspace crate even through indirect feature forwarding or
//!    non-workspace intermediaries, independent of workspace-wide enterprise
//!    feature unification).
//!
//! Works in both the full repository and the stripped open-core mirror.

#[path = "../../nanosiem-query/tests/common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{
    layer_rank, load_workspace, reach, Kind, Workspace, API, API_LIB, BEHAVIOR, CASES, CLOSED,
    CONNECTOR, CORE, ENTERPRISE_CRATE, HUNTS, LAYER4_SIBLINGS, LAYER5_SIBLINGS, MELOD, MSSP,
    OCSF_FORGE, PARSERS, QUERY, RISK, RULES, SEARCH, SIBLINGS, SOAR,
};

fn graph_violations(ws: &Workspace) -> Vec<String> {
    let mut found = Vec::new();

    if let Some(cycle) = &ws.resolved_cycle {
        found.push(format!("resolved cycle violation: {cycle}"));
    }

    // 1. Exact allow-lists for the lower domain layers (direct + transitive,
    //    both declared and resolved). `nanosiem-cases` and `nanosiem-hunts` are
    //    checked whenever present (skipped only in the stripped open-core mirror).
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

    if let Some(parsers) = ws.get(PARSERS) {
        for dep in &parsers.deps {
            if dep.kind != Kind::Dev && dep.package != CORE {
                found.push(format!("{PARSERS} depends on {}", dep.package));
            }
            if dep.features.iter().any(|f| f == "enterprise") {
                found.push(format!(
                    "{PARSERS} enables enterprise feature on {}",
                    dep.package
                ));
            }
        }
        if parsers.features.contains_key("enterprise") {
            found.push(format!("{PARSERS} must not declare an `enterprise` feature"));
        }
        for (feat, entries) in &parsers.features {
            if entries.iter().any(|e| e.contains("enterprise")) {
                found.push(format!(
                    "{PARSERS} feature `{feat}` must not enable enterprise features"
                ));
            }
        }
    }

    // 2. Open-core isolation for `nanosiem-parsers`, sibling independence
    //    (`rules`, `cases`, `parsers` never reach each other), `hunts`
    //    isolation from `cases` and `parsers`, `nano-mssp` isolation, and
    //    strict 8-layer ordering across all workspace crates present.
    for name in ws.keys() {
        for (dev, label) in [(false, "build"), (true, "test")] {
            for dep in reach(ws, name, dev) {
                if name == PARSERS && CLOSED.contains(&dep.as_str()) {
                    found.push(format!(
                        "open-core violation: {PARSERS} ({label}) reaches closed crate {dep}"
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

/// Verify `nanosiem-parsers`'s ISOLATED production (`normal,build`) Cargo
/// feature graph via `cargo tree` — independent of workspace-wide enterprise
/// feature unification — proving `nanosiem-parsers` never activates
/// `nanosiem-core/enterprise` or pulls in any sibling/upward workspace crate
/// (even through indirect feature forwarding or non-workspace intermediaries).
fn run_parsers_cargo_tree(root: &Path, locked: bool, target: &str) -> String {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args([
        "tree",
        "--offline",
        "--target",
        target,
        "-p",
        PARSERS,
        "-e",
        "normal,build",
        "--all-features",
        "--prefix",
        "none",
        "-f",
        "{p}|{f}",
    ]);
    if locked {
        cmd.arg("--locked");
    }
    cmd.arg("--manifest-path").arg(root.join("Cargo.toml"));
    let out = cmd.output().expect("run cargo tree for nanosiem-parsers");
    assert!(
        out.status.success(),
        "cargo tree --target {target} -p {PARSERS} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn isolated_parsers_feature_violations(
    root: &Path,
    workspace_names: &BTreeSet<String>,
    locked: bool,
) -> Vec<String> {
    let mut found = Vec::new();
    let allowed_ws: BTreeSet<&str> = [PARSERS, CORE, QUERY, "nano-budget"].into_iter().collect();

    // Structural prohibitions run across `--target all` so non-host target deps
    // cannot leak forbidden crates or enterprise features.
    let all_stdout = run_parsers_cargo_tree(root, locked, "all");
    for raw in all_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (pkg_part, feat_part) = line.split_once('|').unwrap_or((line, ""));
        let pkg_name = pkg_part.split_whitespace().next().unwrap_or("");
        if pkg_name.is_empty() {
            continue;
        }
        let features: BTreeSet<&str> = feat_part
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .collect();

        if workspace_names.contains(pkg_name) && !allowed_ws.contains(pkg_name) {
            found.push(format!(
                "isolated {PARSERS} production graph reaches forbidden workspace crate {pkg_name}"
            ));
        }
        if pkg_name == CORE && features.contains("enterprise") {
            found.push(format!(
                "isolated {PARSERS} production graph enables {CORE}/enterprise"
            ));
        }
        if pkg_name == QUERY && features.contains("enterprise") {
            found.push(format!(
                "isolated {PARSERS} production graph enables {QUERY}/enterprise"
            ));
        }
        if pkg_name == PARSERS && features.contains("enterprise") {
            found.push(format!(
                "isolated {PARSERS} production graph enables {PARSERS}/enterprise"
            ));
        }
    }

    // Positive required-dependency checks run explicitly on `--target host-tuple`
    // so neither non-host target tables nor `CARGO_BUILD_TARGET` overrides can
    // mask missing host dependencies.
    let host_stdout = run_parsers_cargo_tree(root, locked, "host-tuple");
    let mut seen_core = false;
    let mut seen_query = false;
    for raw in host_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (pkg_part, _) = line.split_once('|').unwrap_or((line, ""));
        let pkg_name = pkg_part.split_whitespace().next().unwrap_or("");
        if pkg_name == CORE {
            seen_core = true;
        }
        if pkg_name == QUERY {
            seen_query = true;
        }
    }
    if !seen_core {
        found.push(format!(
            "isolated {PARSERS} production graph did not resolve {CORE}"
        ));
    }
    if !seen_query {
        found.push(format!(
            "isolated {PARSERS} production graph did not resolve {QUERY}"
        ));
    }

    found
}

fn violations(root: &Path, ws: &Workspace, locked: bool) -> Vec<String> {
    let mut found = graph_violations(ws);
    if ws.resolved_cycle.is_none() && ws.contains_key(PARSERS) {
        let ws_names: BTreeSet<String> = ws.keys().cloned().collect();
        found.extend(isolated_parsers_feature_violations(root, &ws_names, locked));
    }
    found
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target" || n == ".git") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn parsers_and_core_keep_their_layer_boundaries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let ws = load_workspace(&root, true);
    for name in [QUERY, CORE, BEHAVIOR, RULES, PARSERS, API_LIB, SEARCH, API] {
        assert!(
            ws.contains_key(name),
            "{name} is not a workspace crate: update this test"
        );
    }
    assert_eq!(
        violations(&root, &ws, true),
        Vec::<String>::new(),
        "\nnanosiem-parsers is strictly open-core (Layer 3) and may depend only on nanosiem-core \
         (reaching nanosiem-query and nano-budget transitively, plus nanosiem-test-db in \
         dev-dependencies). Never reach nanosiem-behavior, nanosiem-rules, nanosiem-cases, \
         nanosiem-hunts, nanosiem-soar, nanosiem-enterprise, nanosiem-api-lib, nanosiem-search, \
         nanosiem-api, nano-spool, or nano-mssp, and never activate nanosiem-core/enterprise."
    );
}

/// Strip Rust line (`//`) and nested block (`/* ... */`) comments while
/// preserving string literals (`"..."`, `b"..."`, `c"..."`), raw strings
/// (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), char literals, and every
/// newline so reported line numbers stay exact. This guarantees URLs like
/// `"https://example.org"` never truncate subsequent code on the same line.
fn strip_rust_comments(src: &str) -> String {
    let b = src.as_bytes();
    let len = b.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // Line comment `// ...`
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'/' {
            i += 2;
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            out.push(' ');
            while i < len && depth > 0 {
                if b[i] == b'\n' {
                    out.push('\n');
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
            continue;
        }
        let at_token_start = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if at_token_start && matches!(b[i], b'r' | b'b' | b'c') {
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
                    let start = i;
                    j += 1;
                    while j < len {
                        if b[j] == b'"' {
                            let mut k = j + 1;
                            let mut seen = 0usize;
                            while seen < hashes && k < len && b[k] == b'#' {
                                seen += 1;
                                k += 1;
                            }
                            if seen == hashes {
                                out.push_str(&src[start..k]);
                                i = k;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if i == start {
                        out.push_str(&src[start..]);
                        i = len;
                    }
                    continue;
                }
            }
        }
        // Normal / byte / C string literal: `"..."`, `b"..."`, `c"..."`
        let str_quote = if b[i] == b'"' {
            Some(i)
        } else if at_token_start && matches!(b[i], b'b' | b'c') && i + 1 < len && b[i + 1] == b'"'
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = str_quote {
            let start = i;
            let mut j = q + 1;
            while j < len {
                if b[j] == b'\\' {
                    j += 1;
                    if j < len {
                        j += src[j..].chars().next().map_or(0, char::len_utf8);
                    }
                } else if b[j] == b'"' {
                    j += 1;
                    break;
                } else {
                    j += src[j..].chars().next().map_or(1, char::len_utf8);
                }
            }
            out.push_str(&src[start..j]);
            i = j;
            continue;
        }
        // Character / byte-character literal (must NOT consume lifetimes like `'a`).
        let char_quote = if b[i] == b'\'' {
            Some(i)
        } else if at_token_start && b[i] == b'b' && i + 1 < len && b[i + 1] == b'\'' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote {
            let mut j = q + 1;
            let end = if j < len && b[j] == b'\\' {
                // Skip the backslash AND the escaped character (handles `'\''` and `'\\'`).
                j += 1;
                if j < len {
                    j += src[j..].chars().next().map_or(0, char::len_utf8);
                }
                while j < len && b[j] != b'\'' && b[j] != b'\n' {
                    j += src[j..].chars().next().map_or(1, char::len_utf8);
                }
                (j < len && b[j] == b'\'').then_some(j + 1)
            } else if j < len {
                let ch = src[j..].chars().next().unwrap();
                let after = j + ch.len_utf8();
                (after < len && b[after] == b'\'').then_some(after + 1)
            } else {
                None
            };
            if let Some(end_idx) = end {
                out.push_str(&src[i..end_idx]);
                i = end_idx;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scan_parsers_source_text(rel: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if text
        .lines()
        .take(5)
        .any(|l| l.contains("LicenseRef-NanoSIEM-Enterprise"))
    {
        problems.push(format!("{rel}: carries enterprise SPDX header"));
    }
    if !text
        .lines()
        .take(5)
        .any(|l| l.contains("SPDX-License-Identifier: AGPL-3.0-or-later"))
    {
        problems.push(format!("{rel}: missing AGPL-3.0-or-later SPDX header"));
    }
    const FORBIDDEN_CRATES: [&str; 10] = [
        "nanosiem_enterprise",
        "nanosiem_cases",
        "nanosiem_hunts",
        "nanosiem_soar",
        "nanosiem_risk",
        "nanosiem_melod",
        "nanosiem_rules",
        "nanosiem_behavior",
        "nano_mssp",
        "nano_spool",
    ];
    let stripped = strip_rust_comments(text);
    for (idx, code) in stripped.lines().enumerate() {
        if code.trim().is_empty() {
            continue;
        }
        if code.contains("feature = \"enterprise\"") {
            problems.push(format!(
                "{rel}:{}: enterprise feature gate in open-core crate",
                idx + 1
            ));
        }
        for crate_ident in FORBIDDEN_CRATES {
            let prefix = format!("{crate_ident}::");
            let raw_prefix = format!("r#{crate_ident}::");
            let mut matched = code.contains(&prefix) || code.contains(&raw_prefix);
            if !matched {
                // Also catch bare `use nanosiem_risk;`, `use nanosiem_risk as r;`,
                // `extern crate nanosiem_risk;`, or `r#nanosiem_risk` imports.
                let tokens: Vec<&str> = code
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '#'))
                    .filter(|t| !t.is_empty())
                    .map(|t| t.strip_prefix("r#").unwrap_or(t))
                    .collect();
                if tokens.contains(&crate_ident)
                    && (tokens.contains(&"use") || tokens.contains(&"extern"))
                {
                    matched = true;
                }
            }
            if matched {
                problems.push(format!(
                    "{rel}:{}: forbidden crate reference `{prefix}`",
                    idx + 1
                ));
            }
        }
    }
    problems
}

#[test]
fn parsers_sources_are_strictly_open_core_and_sibling_free() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut files);
    collect_rs_files(&manifest_dir.join("tests"), &mut files);
    assert!(
        files.len() > 50,
        "expected >50 Rust files in nanosiem-parsers, got {}",
        files.len()
    );

    let mut problems = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(manifest_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "tests/dependency_direction.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read source");
        problems.extend(scan_parsers_source_text(&rel, &text));
    }
    assert!(
        problems.is_empty(),
        "open-core / sibling boundary violations in nanosiem-parsers:\n{}",
        problems.join("\n")
    );
}

#[test]
fn parsers_source_guard_catches_enterprise_and_risk_references() {
    // Clean open-core file (including line & nested block comments mentioning
    // nanosiem_risk::ok(), plus lifetimes `'a`) passes without false positives.
    assert_eq!(
        scan_parsers_source_text(
            "src/clean.rs",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\n\
             // nanosiem_risk::ok()\n\
             /* outer /* inner */ nanosiem_risk::ok() */\n\
             pub fn ok<'a>(s: &'a str) -> &'a str { let _ = \"https://example.org\"; s }\n",
        ),
        Vec::<String>::new()
    );

    for (case, body, expected) in [
        (
            "escaped-char-and-quote-literals-before-url-and-risk-call",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn example() { let _ = '\\''; let _ = '\"'; let _ = \"https://example.org\"; nanosiem_risk::forbidden(); }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "url-string-literal-before-risk-call-on-same-line",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn example() { let _ = \"https://example.org\"; nanosiem_risk::forbidden(); }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "raw-string-with-slashes-before-risk-call",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn example() { let _ = r#\"https://example.org /* not comment\"#; nanosiem_risk::forbidden(); }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "block-comment-closed-before-risk-call",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn example() { /* /* nested */ comment */ nanosiem_risk::forbidden(); }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "qualified-risk-path",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nuse nanosiem_risk::RiskRepository;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "raw-ident-risk-path",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn f() { let _ = r#nanosiem_risk::RiskAnalyticsError::Forbidden; }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "bare-use-risk-alias",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nuse nanosiem_risk as risk;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "extern-crate-risk",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nextern crate nanosiem_risk;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_risk::`",
        ),
        (
            "qualified-behavior-path",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nuse nanosiem_behavior::BEHAVIOR_BASELINE_VERSION;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_behavior::`",
        ),
        (
            "qualified-melod-path",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nuse nanosiem_melod::melod::MelodError;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_melod::`",
        ),
        (
            "raw-ident-melod-path",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nfn f() { let _ = r#nanosiem_melod::agentlane::AgentLaneError::Disabled; }\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_melod::`",
        ),
        (
            "bare-use-melod-alias",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nuse nanosiem_melod as melod_crate;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_melod::`",
        ),
        (
            "extern-crate-melod",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\nextern crate nanosiem_melod;\n",
            "src/bad.rs:2: forbidden crate reference `nanosiem_melod::`",
        ),
        (
            "enterprise-cfg",
            "// SPDX-License-Identifier: AGPL-3.0-or-later\n#[cfg(feature = \"enterprise\")]\nfn f() {}\n",
            "src/bad.rs:2: enterprise feature gate in open-core crate",
        ),
        (
            "enterprise-spdx",
            "// SPDX-License-Identifier: LicenseRef-NanoSIEM-Enterprise\npub fn f() {}\n",
            "src/bad.rs: carries enterprise SPDX header",
        ),
    ] {
        let found = scan_parsers_source_text("src/bad.rs", body);
        assert!(
            found.iter().any(|v| v == expected),
            "{case}: expected {expected:?}, got {found:#?}"
        );
    }
}

const FIXTURE: [(&str, &str); 20] = [
    ("nano-budget", ""),
    ("nanosiem-test-db", ""),
    ("nano-spool", ""),
    (OCSF_FORGE, ""),
    (MSSP, ""),
    (QUERY, ""),
    (
        CORE,
        "[features]\ndefault = []\nenterprise = []\n\
         [dependencies]\nnano-budget = { path = \"../nano-budget\" }\n\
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
        "[features]\ndefault = []\nenterprise = [\"nanosiem-core/enterprise\"]\n\
         [dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n",
    ),
    (
        CASES,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n",
    ),
    (
        PARSERS,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         [dev-dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-test-db = { path = \"../nanosiem-test-db\" }\n",
    ),
    (
        HUNTS,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\", features = [\"enterprise\"] }\n",
    ),
    (
        SOAR,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-cases = { path = \"../nanosiem-cases\" }\n\
         nano-connector = { path = \"../nano-connector\" }\n",
    ),
    (
        RISK,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\", features = [\"enterprise\"] }\n",
    ),
    (
        MELOD,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\", features = [\"enterprise\"] }\n\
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
        ENTERPRISE_CRATE,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\", features = [\"enterprise\"] }\n\
         nanosiem-behavior = { path = \"../nanosiem-behavior\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\", features = [\"enterprise\"] }\n\
         nanosiem-cases = { path = \"../nanosiem-cases\" }\n\
         nanosiem-hunts = { path = \"../nanosiem-hunts\" }\n\
         nanosiem-soar = { path = \"../nanosiem-soar\" }\n\
         nanosiem-risk = { path = \"../nanosiem-risk\" }\n\
         nanosiem-melod = { path = \"../nanosiem-melod\" }\n\
         nanosiem-parsers = { path = \"../nanosiem-parsers\" }\n\
         nanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
    ),
    (
        SEARCH,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n\
         nanosiem-rules = { path = \"../nanosiem-rules\" }\n\
         nanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
    ),
    ("widgets", ""),
];

fn write_fixture_ext(
    case: &str,
    krate: &str,
    replace_from: &str,
    replace_to: &str,
    root_append: &str,
    external_crates: &[(&str, &str)],
) -> PathBuf {
    let root: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("parsers_dependency_direction")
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
            if replace_from.is_empty() {
                body.push_str(replace_to);
            } else {
                assert!(
                    body.contains(replace_from),
                    "{case}: `{replace_from}` not found in {name}"
                );
                body = body.replace(replace_from, replace_to);
            }
        }
        std::fs::create_dir_all(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("lib.rs"), "").unwrap();
        let head = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\n[lib]\npath = \"lib.rs\"\n"
        );
        std::fs::write(root.join(name).join("Cargo.toml"), head + &body).unwrap();
    }
    // Non-workspace path crates carry their own `[workspace]` header and are
    // excluded from the root workspace so `--no-deps` omits them while resolved
    // `resolve.nodes` + isolated `cargo tree` catch them.
    for (ext_name, ext_body) in external_crates {
        let dir = root.join(ext_name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lib.rs"), "").unwrap();
        let head = format!(
            "[workspace]\n[package]\nname = \"{ext_name}\"\nversion = \"0.0.0\"\n[lib]\npath = \"lib.rs\"\n"
        );
        std::fs::write(dir.join("Cargo.toml"), head + ext_body).unwrap();
    }
    root
}

fn check_fixture_ext(
    case: &str,
    krate: &str,
    replace_from: &str,
    replace_to: &str,
    root_append: &str,
    external_crates: &[(&str, &str)],
) -> Vec<String> {
    let root = write_fixture_ext(
        case,
        krate,
        replace_from,
        replace_to,
        root_append,
        external_crates,
    );
    let ws = load_workspace(&root, false);
    violations(&root, &ws, false)
}

fn check_fixture(case: &str, krate: &str, append: &str) -> Vec<String> {
    check_fixture_ext(case, krate, "", append, "", &[])
}

#[test]
fn renamed_build_target_sibling_enterprise_patched_and_transitive_escapes_are_caught() {
    assert_eq!(check_fixture("clean", PARSERS, ""), Vec::<String>::new());

    for (case, krate, append, expected) in [
        (
            "renamed-spool",
            PARSERS,
            "[dependencies.storage]\npackage = \"nano-spool\"\npath = \"../nano-spool\"\n",
            "nanosiem-parsers depends on nano-spool",
        ),
        (
            "renamed-rules-alias-acyclic",
            PARSERS,
            "[dependencies.rule_alias]\npackage = \"nanosiem-rules\"\npath = \"../nanosiem-rules\"\n",
            "isolated nanosiem-parsers production graph reaches forbidden workspace crate nanosiem-rules",
        ),
        (
            "workspace-inherited-alias",
            PARSERS,
            "[dependencies.shared]\nworkspace = true\n",
            "nanosiem-parsers depends on nanosiem-api-lib",
        ),
        (
            "build-dep",
            PARSERS,
            "[build-dependencies]\nnanosiem-search = { path = \"../nanosiem-search\" }\n",
            "nanosiem-parsers depends on nanosiem-search",
        ),
        (
            "target-dep",
            PARSERS,
            "[target.'cfg(windows)'.dependencies]\nnanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
            "nanosiem-parsers depends on nanosiem-api-lib",
        ),
        (
            "optional-sibling-rules",
            PARSERS,
            "[dependencies.r]\npackage = \"nanosiem-rules\"\npath = \"../nanosiem-rules\"\noptional = true\n",
            "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-rules",
        ),
        (
            "optional-sibling-cases",
            PARSERS,
            "[dependencies.c]\npackage = \"nanosiem-cases\"\npath = \"../nanosiem-cases\"\noptional = true\n",
            "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-cases",
        ),
        (
            "rules-to-parsers-sibling",
            RULES,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-parsers",
        ),
        (
            "cases-to-parsers-sibling",
            CASES,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "sibling violation: nanosiem-cases (build) reaches sibling domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-hunts",
            PARSERS,
            "[dependencies.h]\npackage = \"nanosiem-hunts\"\npath = \"../nanosiem-hunts\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-hunts",
        ),
        (
            "hunts-to-parsers",
            HUNTS,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-hunts (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-soar",
            PARSERS,
            "[dependencies.sr]\npackage = \"nanosiem-soar\"\npath = \"../nanosiem-soar\"\n",
            "open-core violation: nanosiem-parsers (build) reaches closed crate nanosiem-soar",
        ),
        (
            "soar-to-parsers",
            SOAR,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-soar (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-risk",
            PARSERS,
            "[dependencies.rk]\npackage = \"nanosiem-risk\"\npath = \"../nanosiem-risk\"\n",
            "open-core violation: nanosiem-parsers (build) reaches closed crate nanosiem-risk",
        ),
        (
            "risk-to-parsers",
            RISK,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-risk (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-melod",
            PARSERS,
            "[dependencies.ml]\npackage = \"nanosiem-melod\"\npath = \"../nanosiem-melod\"\noptional = true\n",
            "open-core violation: nanosiem-parsers (build) reaches closed crate nanosiem-melod",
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
            "parsers-enterprise-feature",
            PARSERS,
            "[features]\nenterprise = [\"nanosiem-core/enterprise\"]\n",
            "nanosiem-parsers must not declare an `enterprise` feature",
        ),
        (
            "parsers-to-enterprise-dep",
            PARSERS,
            "[dependencies.ent]\npackage = \"nanosiem-enterprise\"\npath = \"../nanosiem-enterprise\"\noptional = true\n",
            "nanosiem-parsers depends on nanosiem-enterprise",
        ),
        (
            "dev-dep-renamed",
            PARSERS,
            "[dev-dependencies.s]\npackage = \"nano-spool\"\npath = \"../nano-spool\"\n",
            "nanosiem-parsers tests reach nano-spool",
        ),
        (
            "unprefixed-crate",
            PARSERS,
            "[dependencies.widgets]\npath = \"../widgets\"\n",
            "nanosiem-parsers depends on widgets",
        ),
        (
            "mssp-isolation",
            PARSERS,
            "[dependencies.m]\npackage = \"nano-mssp\"\npath = \"../nano-mssp\"\n",
            "layer violation: nanosiem-parsers (build) reaches nano-mssp",
        ),
        (
            "transitive-through-core",
            CORE,
            "[dependencies.widgets]\npath = \"../widgets\"\n",
            "nanosiem-parsers reaches widgets",
        ),
        (
            "transitive-through-test-db",
            "nanosiem-test-db",
            "[dependencies]\nnanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
            "nanosiem-parsers tests reach nanosiem-api-lib",
        ),
        (
            "core-to-parsers-direct",
            CORE,
            "[dependencies.p]\npackage = \"nanosiem-parsers\"\npath = \"../nanosiem-parsers\"\noptional = true\n",
            "nanosiem-core reaches nanosiem-parsers",
        ),
        (
            "core-to-parsers-through-budget",
            "nano-budget",
            "[dependencies]\nnanosiem-parsers = { path = \"../nanosiem-parsers\" }\n",
            "nanosiem-core reaches nanosiem-parsers",
        ),
        (
            "query-to-core-cycle",
            QUERY,
            "[dependencies.nanosiem-core]\npath = \"../nanosiem-core\"\n",
            "layer violation: nanosiem-query (layer 0, build) reaches nanosiem-core (layer 1)",
        ),
        (
            "parsers-to-behavior",
            PARSERS,
            "[dependencies.nanosiem-behavior]\npath = \"../nanosiem-behavior\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-behavior",
        ),
        (
            "behavior-to-parsers",
            BEHAVIOR,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-behavior (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "query-to-parsers-upward",
            QUERY,
            "[dependencies.p]\npackage = \"nanosiem-parsers\"\npath = \"../nanosiem-parsers\"\noptional = true\n",
            "layer violation: nanosiem-query (layer 0, build) reaches nanosiem-parsers (layer 3)",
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

    // Aliased `nanosiem-core` dependency enabling `enterprise` (replaces direct dep
    // so Cargo accepts the manifest and resolves the aliased feature activation).
    let found = check_fixture_ext(
        "parsers-aliased-core-enterprise",
        PARSERS,
        "nanosiem-core = { path = \"../nanosiem-core\" }\n",
        "core_alias = { package = \"nanosiem-core\", path = \"../nanosiem-core\", features = [\"enterprise\"] }\n",
        "",
        &[],
    );
    assert!(
        found
            .iter()
            .any(|v| v == "isolated nanosiem-parsers production graph enables nanosiem-core/enterprise"),
        "aliased core enterprise activation must be caught by isolated cargo tree: {found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|v| v == "nanosiem-parsers enables enterprise feature on nanosiem-core"),
        "aliased core enterprise activation must be caught by declared metadata: {found:#?}"
    );

    // Resolved-graph blind-spot 1: `[patch.crates-io]` registry dep resolved to sibling `nanosiem-rules`.
    let patched = check_fixture_ext(
        "parsers-patched-registry-rules",
        PARSERS,
        "",
        "[dependencies.nanosiem-rules]\nversion = \"0.0.0\"\n",
        "[patch.crates-io]\nnanosiem-rules = { path = \"nanosiem-rules\" }\n",
        &[],
    );
    assert!(
        patched
            .iter()
            .any(|v| v == "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-rules"),
        "patched sibling dep was not caught: {patched:#?}"
    );
    assert!(
        patched
            .iter()
            .any(|v| v == "isolated nanosiem-parsers production graph reaches forbidden workspace crate nanosiem-rules"),
        "patched sibling dep was not caught by isolated cargo tree: {patched:#?}"
    );

    // Resolved-graph blind-spot 1b: `[patch.crates-io]` cycle (`core -> [patch] -> parsers -> core`).
    let patched_cycle = check_fixture_ext(
        "parsers-patched-cycle-from-core",
        CORE,
        "",
        "[dependencies.nanosiem-parsers]\nversion = \"0.0.0\"\n",
        "[patch.crates-io]\nnanosiem-parsers = { path = \"nanosiem-parsers\" }\n",
        &[],
    );
    assert!(
        patched_cycle
            .iter()
            .any(|v| v.starts_with("resolved cycle violation:")),
        "patched core->parsers cycle was not caught: {patched_cycle:#?}"
    );

    // Resolved-graph blind-spot 2: non-workspace intermediary reaching a forbidden sibling crate
    // (invisible to `--no-deps` alone, caught by resolved `resolve.nodes` + isolated `cargo tree`).
    let ext_root = write_fixture_ext(
        "non-workspace-intermediary-to-rules",
        PARSERS,
        "",
        "[dependencies.bridge]\npackage = \"ext-bridge\"\npath = \"../ext-bridge\"\n",
        "",
        &[(
            "ext-bridge",
            "[dependencies]\nnanosiem-rules = { path = \"../nanosiem-rules\" }\n",
        )],
    );
    let ext_ws = load_workspace(&ext_root, false);
    assert!(
        !ext_ws.contains_key("ext-bridge"),
        "ext-bridge must NOT be a workspace member in --no-deps"
    );
    let found = violations(&ext_root, &ext_ws, false);
    assert!(
        found
            .iter()
            .any(|v| v == "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-rules"),
        "non-workspace intermediary to sibling must be caught in resolved graph: {found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|v| v == "isolated nanosiem-parsers production graph reaches forbidden workspace crate nanosiem-rules"),
        "non-workspace intermediary to sibling must be caught in isolated cargo tree: {found:#?}"
    );

    // Resolved-graph blind-spot 3: indirect feature activation via a non-workspace intermediary:
    // `nanosiem-parsers` declares a harmless-looking feature `extra = ["ext-feat/ent"]` (no
    // "enterprise" spelling in parsers' manifest!), and `ext-feat`'s `ent` activates
    // `nanosiem-core/enterprise`.
    let feat_root = write_fixture_ext(
        "indirect-feature-activation-via-intermediary",
        PARSERS,
        "",
        "[features]\nextra = [\"ext-feat/ent\"]\n\
         [dependencies.ext-feat]\npath = \"../ext-feat\"\n",
        "",
        &[(
            "ext-feat",
            "[features]\ndefault = []\nent = [\"core_dep/enterprise\"]\n\
             [dependencies.core_dep]\npackage = \"nanosiem-core\"\npath = \"../nanosiem-core\"\n",
        )],
    );
    let feat_ws = load_workspace(&feat_root, false);
    assert!(
        !feat_ws.contains_key("ext-feat"),
        "ext-feat must NOT be a workspace member in --no-deps"
    );
    let found = violations(&feat_root, &feat_ws, false);
    assert!(
        found
            .iter()
            .any(|v| v == "isolated nanosiem-parsers production graph enables nanosiem-core/enterprise"),
        "indirect feature activation of nanosiem-core/enterprise must be caught: {found:#?}"
    );
}
