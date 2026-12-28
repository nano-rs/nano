// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6142: the crate layers point one way, verified via BOTH declared
//! `cargo metadata --no-deps --offline` AND Cargo's full resolved dependency
//! graph (`cargo metadata --offline --all-features` `resolve.nodes` + package
//! IDs + isolated `cargo tree` feature selections).
//!
//! Strict layer ordering (lower layers may never depend on or reach higher ones,
//! even through dev/build/target/renamed/optional/`[patch]` dependencies):
//!
//! `nanosiem-query` (0) -> `nanosiem-core` (1) -> `nanosiem-behavior` (2) ->
//! `nanosiem-rules` (3) / `nanosiem-cases` (3) / `nanosiem-parsers` (3, siblings) ->
//! `nanosiem-hunts` (4) / `nanosiem-soar` (4, mutually isolated siblings) ->
//! `nanosiem-api-lib` (5) -> `nanosiem-enterprise` (6) ->
//! `nanosiem-search` (7) -> `nanosiem-api` (8)
//!
//! Works identically in both the full repository and the stripped open-core mirror.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const QUERY: &str = "nanosiem-query";
const CORE: &str = "nanosiem-core";
const BEHAVIOR: &str = "nanosiem-behavior";
const RULES: &str = "nanosiem-rules";
const CASES: &str = "nanosiem-cases";
const PARSERS: &str = "nanosiem-parsers";
const HUNTS: &str = "nanosiem-hunts";
const SOAR: &str = "nanosiem-soar";
const RISK: &str = "nanosiem-risk";
const MELOD: &str = "nanosiem-melod";
const CONNECTOR: &str = "nano-connector";
const OCSF_FORGE: &str = "ocsf-forge";
const API_LIB: &str = "nanosiem-api-lib";
const ENTERPRISE: &str = "nanosiem-enterprise";
const SEARCH: &str = "nanosiem-search";
const API: &str = "nanosiem-api";
const MSSP: &str = "nano-mssp";
const ENTERPRISE_FEATURE: &str = "enterprise";

const SIBLINGS: [&str; 3] = [RULES, CASES, PARSERS];
const LAYER4_SIBLINGS: [&str; 3] = [HUNTS, SOAR, RISK];
const LAYER5_SIBLINGS: [&str; 2] = [API_LIB, MELOD];
const CLOSED: [&str; 7] = [CASES, HUNTS, SOAR, RISK, MELOD, ENTERPRISE, MSSP];

/// Permitted strict layer ordering (lower rank may NEVER reach higher rank).
fn layer_rank(name: &str) -> Option<u8> {
    match name {
        QUERY => Some(0),
        CORE => Some(1),
        BEHAVIOR => Some(2),
        RULES | CASES | PARSERS => Some(3),
        HUNTS | SOAR | RISK => Some(4),
        API_LIB | MELOD => Some(5),
        ENTERPRISE => Some(6),
        SEARCH => Some(7),
        API => Some(8),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Normal,
    Build,
    Dev,
}

struct Dep {
    /// The package's real name, whatever alias the manifest declares.
    package: String,
    kind: Kind,
}

struct Crate {
    deps: Vec<Dep>,
    features: BTreeSet<String>,
}

struct ResolvedPkg {
    name: String,
    is_workspace_member: bool,
    deps: Vec<(String, Kind)>,
}

struct Workspace {
    root: PathBuf,
    locked: bool,
    crates: BTreeMap<String, Crate>,
    resolved: BTreeMap<String, ResolvedPkg>,
    member_ids: BTreeMap<String, String>,
    dir_to_member_id: BTreeMap<PathBuf, String>,
    resolve_cycle_error: Option<String>,
}

fn strings(value: &Value) -> impl Iterator<Item = String> + '_ {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from)
}

fn parse_dep_kind(kind: Option<&str>) -> Kind {
    match kind {
        None => Kind::Normal,
        Some("build") => Kind::Build,
        Some("dev") => Kind::Dev,
        Some(other) => panic!("unknown dependency kind {other}"),
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn load(root: &Path, locked: bool) -> Workspace {
    let manifest_path = root.join("Cargo.toml");

    // 1. Declared metadata (`--no-deps`) covers dormant optional, target-specific,
    //    build, dev, renamed, and workspace-inherited dependencies.
    let mut nd_cmd = Command::new(env!("CARGO"));
    nd_cmd
        .current_dir(root)
        .args(["metadata", "--no-deps", "--offline", "--format-version", "1", "--manifest-path"])
        .arg(&manifest_path);
    if locked {
        nd_cmd.arg("--locked");
    }
    let nd_out = nd_cmd.output().expect("run cargo metadata --no-deps");
    assert!(
        nd_out.status.success(),
        "cargo metadata --no-deps: {}",
        String::from_utf8_lossy(&nd_out.stderr)
    );
    let nd_meta: Value = serde_json::from_slice(&nd_out.stdout).expect("no-deps metadata JSON");

    let mut crates = BTreeMap::new();
    for package in nd_meta["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("package name").to_string();
        let deps = package["dependencies"]
            .as_array()
            .expect("dependencies")
            .iter()
            .filter(|dep| dep["source"].is_null())
            .map(|dep| Dep {
                package: dep["name"].as_str().expect("dependency name").to_string(),
                kind: parse_dep_kind(dep["kind"].as_str()),
            })
            .collect();
        let features = package["features"]
            .as_object()
            .expect("features")
            .keys()
            .cloned()
            .collect();
        crates.insert(name, Crate { deps, features });
    }

    // 2. Full resolved metadata (`--all-features`, WITHOUT `--no-deps`): uses
    //    Cargo's actual `resolve.nodes` package IDs and `dep_kinds`, catching
    //    both default AND optional-feature-gated `[patch.crates-io]` redirects
    //    from non-null registry/git sources to local workspace crates.
    let mut full_cmd = Command::new(env!("CARGO"));
    full_cmd
        .current_dir(root)
        .args(["metadata", "--offline", "--all-features", "--format-version", "1", "--manifest-path"])
        .arg(&manifest_path);
    if locked {
        full_cmd.arg("--locked");
    }
    let full_out = full_cmd.output().expect("run cargo metadata (resolved --all-features)");
    let mut resolved = BTreeMap::new();
    let mut member_ids = BTreeMap::new();
    let mut dir_to_member_id = BTreeMap::new();
    let mut resolve_cycle_error = None;

    if !full_out.status.success() {
        let stderr = String::from_utf8_lossy(&full_out.stderr).into_owned();
        if !locked && stderr.contains("cyclic package dependency") {
            resolve_cycle_error = Some(stderr);
        } else {
            panic!(
                "cargo metadata --offline --all-features failed: {stderr}\n\
                 hint: if your local Cargo cache is cold for --all-features, run `cargo fetch --locked` first"
            );
        }
    } else {
        let full_meta: Value =
            serde_json::from_slice(&full_out.stdout).expect("resolved metadata JSON");

        let ws_member_set: BTreeSet<String> = strings(&full_meta["workspace_members"]).collect();
        for package in full_meta["packages"].as_array().expect("resolved packages") {
            let id = package["id"].as_str().expect("id").to_string();
            let name = package["name"].as_str().expect("name").to_string();
            let mpath = PathBuf::from(package["manifest_path"].as_str().expect("manifest_path"));
            let manifest_dir = normalize_path(mpath.parent().expect("manifest parent dir"));
            let is_workspace_member = ws_member_set.contains(&id);
            if is_workspace_member {
                member_ids.insert(name.clone(), id.clone());
                dir_to_member_id.insert(manifest_dir, id.clone());
            }
            resolved.insert(id, ResolvedPkg { name, is_workspace_member, deps: Vec::new() });
        }

        if let Some(nodes) = full_meta["resolve"]["nodes"].as_array() {
            for node in nodes {
                let id = node["id"].as_str().expect("node id");
                let Some(pkg) = resolved.get_mut(id) else { continue };
                for dep in node["deps"].as_array().into_iter().flatten() {
                    let dep_id = dep["pkg"].as_str().expect("dep pkg id").to_string();
                    let dep_kinds = dep["dep_kinds"].as_array();
                    if let Some(kinds) = dep_kinds.filter(|k| !k.is_empty()) {
                        for dk in kinds {
                            let kind = parse_dep_kind(dk["kind"].as_str());
                            pkg.deps.push((dep_id.clone(), kind));
                        }
                    } else {
                        pkg.deps.push((dep_id, Kind::Normal));
                    }
                }
            }
        }
    }

    Workspace {
        root: root.to_path_buf(),
        locked,
        crates,
        resolved,
        member_ids,
        dir_to_member_id,
        resolve_cycle_error,
    }
}

fn declared_reach(ws: &Workspace, name: &str, dev: bool) -> BTreeSet<String> {
    let direct = |krate: &str, dev_only: bool| {
        ws.crates
            .get(krate)
            .into_iter()
            .flat_map(|c| &c.deps)
            .filter(move |d| (d.kind == Kind::Dev) == dev_only)
            .map(|d| d.package.clone())
    };
    let mut seen = BTreeSet::new();
    let mut todo: Vec<String> = direct(name, dev).collect();
    while let Some(next) = todo.pop() {
        if seen.insert(next.clone()) {
            todo.extend(direct(&next, false));
        }
    }
    seen
}

fn resolved_reach_workspace_members(ws: &Workspace, name: &str, dev: bool) -> BTreeSet<String> {
    let Some(root_id) = ws.member_ids.get(name) else {
        return BTreeSet::new();
    };
    let mut visited_ids = BTreeSet::new();
    let mut reached_members = BTreeSet::new();
    let mut todo: Vec<String> = ws
        .resolved
        .get(root_id)
        .into_iter()
        .flat_map(|p| &p.deps)
        .filter(|(_, k)| (*k == Kind::Dev) == dev)
        .map(|(id, _)| id.clone())
        .collect();

    while let Some(next_id) = todo.pop() {
        if !visited_ids.insert(next_id.clone()) {
            continue;
        }
        if let Some(pkg) = ws.resolved.get(&next_id) {
            if pkg.is_workspace_member {
                reached_members.insert(pkg.name.clone());
            }
            for (child_id, kind) in &pkg.deps {
                if *kind != Kind::Dev {
                    todo.push(child_id.clone());
                }
            }
        }
    }
    reached_members
}

fn cargo_tree_isolated(
    ws: &Workspace,
    root: &str,
    no_default_features: bool,
    features: &[&str],
    include_dev: bool,
    all_targets: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    cargo_tree_isolated_with_env(
        ws,
        root,
        no_default_features,
        features,
        include_dev,
        all_targets,
        &[],
    )
}

fn cargo_tree_isolated_with_env(
    ws: &Workspace,
    root: &str,
    no_default_features: bool,
    features: &[&str],
    include_dev: bool,
    all_targets: bool,
    extra_env: &[(&str, &str)],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(&ws.root)
        .args([
            "tree",
            "--offline",
            "--target",
            if all_targets { "all" } else { "host-tuple" },
            "--manifest-path",
        ])
        .arg(ws.root.join("Cargo.toml"))
        .args([
            "-p",
            root,
            "-e",
            if include_dev { "all" } else { "normal,build" },
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ]);
    if ws.locked {
        cmd.arg("--locked");
    }
    if no_default_features {
        cmd.arg("--no-default-features");
    }
    if !features.is_empty() {
        cmd.arg("--features").arg(features.join(","));
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree -p {root} (no_default={no_default_features}, features={features:?}, dev={include_dev}, all_targets={all_targets}): {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut result: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pkg_part, feat_part)) = trimmed.split_once('|') else {
            continue;
        };
        let feat_clean = feat_part.trim().trim_end_matches("(*)").trim();
        let pkg_clean = pkg_part.trim().replace(" (proc-macro)", "");
        let Some(open) = pkg_clean.rfind('(') else { continue };
        let Some(close) = pkg_clean.rfind(')') else { continue };
        if close <= open {
            continue;
        }
        let canon = normalize_path(Path::new(pkg_clean[open + 1..close].trim()));
        let Some(member_id) = ws.dir_to_member_id.get(&canon) else { continue };
        let member_name = ws.resolved[member_id].name.clone();
        let entry = result.entry(member_name).or_default();
        for f in feat_clean.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            entry.insert(f.to_string());
        }
    }
    result
}

fn violations(ws: &Workspace) -> Vec<String> {
    let mut found = Vec::new();

    // 1. Exact allow-lists for layers 0-4 (open-mirror safe: missing enterprise
    //    crates in the mirror simply produce empty reach sets).
    for (name, dev, allowed) in [
        (QUERY, false, &[][..]),
        (QUERY, true, &[QUERY]),
        (CORE, false, &["nano-budget", QUERY]),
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
        let mut combined = declared_reach(ws, name, dev);
        combined.extend(resolved_reach_workspace_members(ws, name, dev));
        for dep in combined {
            if !allowed.contains(&dep.as_str()) {
                let what = if dev { "tests reach" } else { "reaches" };
                found.push(format!("{name} {what} {dep}"));
            }
        }
    }
    for dep in ws.crates.get(BEHAVIOR).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev && dep.package != CORE {
            found.push(format!("{BEHAVIOR} depends on {}", dep.package));
        }
    }
    for dep in ws.crates.get(PARSERS).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev && dep.package != CORE {
            found.push(format!("{PARSERS} depends on {}", dep.package));
        }
    }
    for domain in [RULES, CASES] {
        for dep in ws.crates.get(domain).into_iter().flat_map(|c| &c.deps) {
            if dep.kind != Kind::Dev && !matches!(dep.package.as_str(), CORE | BEHAVIOR) {
                found.push(format!("{domain} depends on {}", dep.package));
            }
        }
    }
    for dep in ws.crates.get(HUNTS).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev && !matches!(dep.package.as_str(), CORE | BEHAVIOR | RULES) {
            found.push(format!("{HUNTS} depends on {}", dep.package));
        }
    }
    for dep in ws.crates.get(SOAR).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev
            && !matches!(dep.package.as_str(), CORE | BEHAVIOR | CASES | CONNECTOR)
        {
            found.push(format!("{SOAR} depends on {}", dep.package));
        }
    }
    for dep in ws.crates.get(RISK).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev && !matches!(dep.package.as_str(), CORE | BEHAVIOR | RULES) {
            found.push(format!("{RISK} depends on {}", dep.package));
        }
    }
    for dep in ws.crates.get(MELOD).into_iter().flat_map(|c| &c.deps) {
        if dep.kind != Kind::Dev
            && !matches!(
                dep.package.as_str(),
                CORE | BEHAVIOR | RULES | PARSERS | CASES | HUNTS | SOAR | RISK | CONNECTOR | OCSF_FORGE
            )
        {
            found.push(format!("{MELOD} depends on {}", dep.package));
        }
    }

    // 2. Sibling independence and strict layer ordering across all workspace
    //    crates present (declared + resolved `--all-features`).
    for name in ws.crates.keys() {
        for (dev, label) in [(false, "build"), (true, "test")] {
            let mut combined = declared_reach(ws, name, dev);
            combined.extend(resolved_reach_workspace_members(ws, name, dev));
            for dep in combined {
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

    if let Some(cycle) = &ws.resolve_cycle_error {
        found.push(format!("resolved dependency graph cycle: {}", cycle.trim()));
    }

    found
}

#[test]
fn rules_and_core_keep_their_layer_boundaries() {
    let ws = load(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."), true);
    for name in [QUERY, CORE, BEHAVIOR, RULES, PARSERS, API_LIB, SEARCH, API] {
        assert!(ws.crates.contains_key(name), "{name} is not a workspace crate: update this test");
        assert!(
            ws.member_ids.contains_key(name),
            "{name} missing from resolved workspace_members: update this test"
        );
    }
    assert_eq!(
        violations(&ws),
        Vec::<String>::new(),
        "\nnanosiem-rules may depend only on nanosiem-core and nanosiem-behavior (and \
         nanosiem-test-db in dev-dependencies). Reach other layers through hooks in \
         nanosiem_core::extensions; never reach nanosiem-cases, nanosiem-parsers, \
         nanosiem-hunts, nanosiem-soar, nanosiem-enterprise, nanosiem-api-lib, \
         nanosiem-search, nanosiem-api, nano-spool, or nano-mssp."
    );

    // Real Cargo-resolved (`cargo tree`) isolated feature-selection checks
    // (works identically in both the full enterprise repo and open-core mirror):
    // `--target all` for structural prohibitions, `--target host-tuple` for
    // positive required-feature activation.
    for open_pkg in [QUERY, CORE, BEHAVIOR, RULES, PARSERS, API_LIB, SEARCH, API] {
        for no_default in [false, true] {
            let tree = cargo_tree_isolated(&ws, open_pkg, no_default, &[], false, true);
            for closed in CLOSED {
                assert!(
                    !tree.contains_key(closed),
                    "open build of {open_pkg} (no_default={no_default}) unexpectedly linked closed crate {closed}"
                );
            }
            assert!(
                !tree.get(CORE).is_some_and(|f| f.contains(ENTERPRISE_FEATURE)),
                "open build of {open_pkg} (no_default={no_default}) unexpectedly enabled {CORE}/{ENTERPRISE_FEATURE}"
            );
        }
    }

    if ws.crates[RULES].features.contains(ENTERPRISE_FEATURE) {
        let rules_ent_host =
            cargo_tree_isolated(&ws, RULES, false, &[ENTERPRISE_FEATURE], false, false);
        assert!(
            rules_ent_host.get(CORE).is_some_and(|f| f.contains(ENTERPRISE_FEATURE)),
            "nanosiem-rules[enterprise] should enable nanosiem-core/enterprise on host target"
        );
        let rules_ent_all =
            cargo_tree_isolated(&ws, RULES, false, &[ENTERPRISE_FEATURE], false, true);
        for forbidden in [
            CASES, PARSERS, HUNTS, SOAR, RISK, MELOD, API_LIB, ENTERPRISE, SEARCH, API, MSSP,
            "nano-spool",
        ] {
            assert!(
                !rules_ent_all.contains_key(forbidden),
                "nanosiem-rules[enterprise] unexpectedly linked {forbidden}"
            );
        }
    }
}

const FIXTURE: [(&str, &str); 19] = [
    ("nano-budget", ""),
    ("nanosiem-test-db", ""),
    ("nano-spool", ""),
    (OCSF_FORGE, ""),
    (QUERY, "[dev-dependencies]\nnanosiem-query = { path = \".\" }\n"),
    (
        CORE,
        "[dependencies]\nnano-budget = { path = \"../nano-budget\" }\n\
         nanosiem-query = { path = \"../nanosiem-query\" }\n",
    ),
    (
        BEHAVIOR,
        "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n",
    ),
    (CONNECTOR, "[dependencies]\nnanosiem-core = { path = \"../nanosiem-core\" }\n"),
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

fn write_fixture_workspace(case: &str, krate: &str, append: &str) -> PathBuf {
    let root: PathBuf =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("rules_dependency_direction").join(case);
    let _ = std::fs::remove_dir_all(&root);
    let members: Vec<&str> = FIXTURE.iter().map(|(name, _)| *name).collect();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\nresolver = \"2\"\nmembers = {members:?}\n\
             [workspace.dependencies]\n\
             shared = {{ package = \"nanosiem-api-lib\", path = \"nanosiem-api-lib\" }}\n"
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
        let head =
            format!("[package]\nname = \"{name}\"\nversion = \"0.0.0\"\n[lib]\npath = \"lib.rs\"\n");
        std::fs::write(root.join(name).join("Cargo.toml"), head + &body).unwrap();
    }
    root
}

fn add_external_intermediary(root: &Path, ext_name: &str, ext_body: &str) {
    let ext_dir = root.join(ext_name);
    std::fs::create_dir_all(&ext_dir).unwrap();
    std::fs::write(ext_dir.join("lib.rs"), "").unwrap();
    std::fs::write(
        ext_dir.join("Cargo.toml"),
        format!(
            "[workspace]\n[package]\nname = \"{ext_name}\"\nversion = \"0.0.0\"\n\
             [lib]\npath = \"lib.rs\"\n{ext_body}"
        ),
    )
    .unwrap();

    let root_manifest = root.join("Cargo.toml");
    let text = std::fs::read_to_string(&root_manifest).unwrap();
    assert!(
        text.contains("[workspace.dependencies]\n"),
        "expected [workspace.dependencies] marker in synthetic workspace Cargo.toml"
    );
    let updated = text.replacen(
        "[workspace.dependencies]\n",
        &format!("exclude = [\"{ext_name}\"]\n[workspace.dependencies]\n"),
        1,
    );
    std::fs::write(root_manifest, updated).unwrap();
}

fn add_offline_patched_dep(root: &Path, patched_crate_name: &str, forbidden_target_member: &str) {
    let cargo_dir = root.join(".cargo");
    std::fs::create_dir_all(&cargo_dir).unwrap();
    std::fs::write(
        cargo_dir.join("config.toml"),
        "[source.crates-io]\nreplace-with = \"local-vendor\"\n\
         [source.local-vendor]\ndirectory = \"vendor\"\n",
    )
    .unwrap();

    let vendor_pkg = root.join("vendor").join(patched_crate_name);
    std::fs::create_dir_all(&vendor_pkg).unwrap();
    std::fs::write(vendor_pkg.join("lib.rs"), "").unwrap();
    std::fs::write(vendor_pkg.join(".cargo-checksum.json"), "{\"files\":{}}").unwrap();
    std::fs::write(
        vendor_pkg.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{patched_crate_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\npath = \"lib.rs\"\n"
        ),
    )
    .unwrap();

    let patch_dir_name = format!("patched-{patched_crate_name}");
    let patch_dir = root.join(&patch_dir_name);
    std::fs::create_dir_all(&patch_dir).unwrap();
    std::fs::write(patch_dir.join("lib.rs"), "").unwrap();
    std::fs::write(
        patch_dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{patched_crate_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\npath = \"lib.rs\"\n\
             [dependencies]\n{forbidden_target_member} = {{ path = \"../{forbidden_target_member}\" }}\n"
        ),
    )
    .unwrap();

    let root_manifest = root.join("Cargo.toml");
    let mut text = std::fs::read_to_string(&root_manifest).unwrap();
    text.push_str(&format!(
        "\n[patch.crates-io]\n{patched_crate_name} = {{ path = \"{patch_dir_name}\" }}\n"
    ));
    std::fs::write(root_manifest, text).unwrap();
}

fn check_fixture(case: &str, krate: &str, append: &str) -> Vec<String> {
    let root = write_fixture_workspace(case, krate, append);
    violations(&load(&root, false))
}

#[test]
fn renamed_build_target_and_transitive_escapes_are_caught() {
    assert_eq!(check_fixture("clean", RULES, ""), Vec::<String>::new());

    for (case, krate, append, expected) in [
        (
            "renamed-spool",
            RULES,
            "[dependencies.storage]\npackage = \"nano-spool\"\npath = \"../nano-spool\"\n",
            "nanosiem-rules depends on nano-spool",
        ),
        (
            "workspace-inherited-alias",
            RULES,
            "[dependencies.shared]\nworkspace = true\n",
            "nanosiem-rules depends on nanosiem-api-lib",
        ),
        (
            "build-dep",
            RULES,
            "[build-dependencies]\nnanosiem-search = { path = \"../nanosiem-search\" }\n",
            "nanosiem-rules depends on nanosiem-search",
        ),
        (
            "target-dep",
            RULES,
            "[target.'cfg(windows)'.dependencies]\nnanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
            "nanosiem-rules depends on nanosiem-api-lib",
        ),
        (
            "optional-sibling-cases",
            RULES,
            "[dependencies.c]\npackage = \"nanosiem-cases\"\npath = \"../nanosiem-cases\"\noptional = true\n",
            "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-cases",
        ),
        (
            "cases-to-rules-sibling",
            CASES,
            "[dependencies.nanosiem-rules]\npath = \"../nanosiem-rules\"\n",
            "sibling violation: nanosiem-cases (build) reaches sibling domain crate nanosiem-rules",
        ),
        (
            "optional-sibling-parsers",
            RULES,
            "[dependencies.p]\npackage = \"nanosiem-parsers\"\npath = \"../nanosiem-parsers\"\noptional = true\n",
            "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-rules-sibling",
            PARSERS,
            "[dependencies.nanosiem-rules]\npath = \"../nanosiem-rules\"\n",
            "sibling violation: nanosiem-parsers (build) reaches sibling domain crate nanosiem-rules",
        ),
        (
            "hunts-to-parsers",
            HUNTS,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-hunts (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-hunts",
            PARSERS,
            "[dependencies.nanosiem-hunts]\npath = \"../nanosiem-hunts\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-hunts",
        ),
        (
            "soar-to-parsers",
            SOAR,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-soar (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-soar",
            PARSERS,
            "[dependencies.nanosiem-soar]\npath = \"../nanosiem-soar\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-soar",
        ),
        (
            "dev-dep-renamed",
            RULES,
            "[dev-dependencies.s]\npackage = \"nano-spool\"\npath = \"../nano-spool\"\n",
            "nanosiem-rules tests reach nano-spool",
        ),
        (
            "unprefixed-crate",
            RULES,
            "[dependencies.widgets]\npath = \"../widgets\"\n",
            "nanosiem-rules depends on widgets",
        ),
        (
            "transitive-through-core",
            CORE,
            "[dependencies.widgets]\npath = \"../widgets\"\n",
            "nanosiem-rules reaches widgets",
        ),
        (
            "transitive-through-test-db",
            "nanosiem-test-db",
            "[dependencies]\nnanosiem-api-lib = { path = \"../nanosiem-api-lib\" }\n",
            "nanosiem-rules tests reach nanosiem-api-lib",
        ),
        (
            "core-to-rules-direct",
            CORE,
            "[dependencies.r]\npackage = \"nanosiem-rules\"\npath = \"../nanosiem-rules\"\noptional = true\n",
            "nanosiem-core reaches nanosiem-rules",
        ),
        (
            "core-to-rules-through-budget",
            "nano-budget",
            "[dependencies]\nnanosiem-rules = { path = \"../nanosiem-rules\" }\n",
            "nanosiem-core reaches nanosiem-rules",
        ),
        (
            "rules-to-hunts",
            RULES,
            "[dependencies.h]\npackage = \"nanosiem-hunts\"\npath = \"../nanosiem-hunts\"\noptional = true\n",
            "layer violation: nanosiem-rules (layer 3, build) reaches nanosiem-hunts (layer 4)",
        ),
        (
            "hunts-to-cases",
            HUNTS,
            "[dependencies.nanosiem-cases]\npath = \"../nanosiem-cases\"\n",
            "layer violation: nanosiem-hunts (build) reaches isolated domain crate nanosiem-cases",
        ),
        (
            "cases-to-hunts",
            CASES,
            "[dependencies.nanosiem-hunts]\npath = \"../nanosiem-hunts\"\n",
            "layer violation: nanosiem-cases (build) reaches isolated domain crate nanosiem-hunts",
        ),
        (
            "hunts-to-soar",
            HUNTS,
            "[dependencies.nanosiem-soar]\npath = \"../nanosiem-soar\"\n",
            "sibling violation: nanosiem-hunts (build) reaches sibling domain crate nanosiem-soar",
        ),
        (
            "soar-to-hunts",
            SOAR,
            "[dependencies.nanosiem-hunts]\npath = \"../nanosiem-hunts\"\n",
            "sibling violation: nanosiem-soar (build) reaches sibling domain crate nanosiem-hunts",
        ),
        (
            "hunts-to-spool",
            HUNTS,
            "[dependencies.nano-spool]\npath = \"../nano-spool\"\n",
            "nanosiem-hunts depends on nano-spool",
        ),
        (
            "hunts-dev-to-spool",
            HUNTS,
            "[dev-dependencies.s]\npackage = \"nano-spool\"\npath = \"../nano-spool\"\n",
            "nanosiem-hunts tests reach nano-spool",
        ),
        (
            "cases-to-spool",
            CASES,
            "[dependencies.nano-spool]\npath = \"../nano-spool\"\n",
            "nanosiem-cases depends on nano-spool",
        ),
        (
            "rules-to-soar",
            RULES,
            "[dependencies.nanosiem-soar]\npath = \"../nanosiem-soar\"\n",
            "layer violation: nanosiem-rules (layer 3, build) reaches nanosiem-soar (layer 4)",
        ),
        (
            "cases-to-soar",
            CASES,
            "[dependencies.nanosiem-soar]\npath = \"../nanosiem-soar\"\n",
            "layer violation: nanosiem-cases (layer 3, build) reaches nanosiem-soar (layer 4)",
        ),
        (
            "behavior-to-rules-upward",
            BEHAVIOR,
            "[dependencies.r]\npackage = \"nanosiem-rules\"\npath = \"../nanosiem-rules\"\noptional = true\n",
            "layer violation: nanosiem-behavior (layer 2, build) reaches nanosiem-rules (layer 3)",
        ),
        (
            "rules-to-risk",
            RULES,
            "[dependencies.nanosiem-risk]\npath = \"../nanosiem-risk\"\n",
            "layer violation: nanosiem-rules (layer 3, build) reaches nanosiem-risk (layer 4)",
        ),
        (
            "cases-to-risk",
            CASES,
            "[dependencies.nanosiem-risk]\npath = \"../nanosiem-risk\"\n",
            "layer violation: nanosiem-cases (build) reaches isolated domain crate nanosiem-risk",
        ),
        (
            "risk-to-cases",
            RISK,
            "[dependencies.nanosiem-cases]\npath = \"../nanosiem-cases\"\n",
            "layer violation: nanosiem-risk (build) reaches isolated domain crate nanosiem-cases",
        ),
        (
            "risk-to-parsers",
            RISK,
            "[dependencies.nanosiem-parsers]\npath = \"../nanosiem-parsers\"\n",
            "layer violation: nanosiem-risk (build) reaches isolated domain crate nanosiem-parsers",
        ),
        (
            "parsers-to-risk",
            PARSERS,
            "[dependencies.nanosiem-risk]\npath = \"../nanosiem-risk\"\n",
            "layer violation: nanosiem-parsers (build) reaches isolated domain crate nanosiem-risk",
        ),
        (
            "hunts-to-risk",
            HUNTS,
            "[dependencies.nanosiem-risk]\npath = \"../nanosiem-risk\"\n",
            "sibling violation: nanosiem-hunts (build) reaches sibling domain crate nanosiem-risk",
        ),
        (
            "risk-to-hunts",
            RISK,
            "[dependencies.nanosiem-hunts]\npath = \"../nanosiem-hunts\"\n",
            "sibling violation: nanosiem-risk (build) reaches sibling domain crate nanosiem-hunts",
        ),
        (
            "soar-to-risk",
            SOAR,
            "[dependencies.nanosiem-risk]\npath = \"../nanosiem-risk\"\n",
            "sibling violation: nanosiem-soar (build) reaches sibling domain crate nanosiem-risk",
        ),
        (
            "risk-to-soar",
            RISK,
            "[dependencies.nanosiem-soar]\npath = \"../nanosiem-soar\"\n",
            "sibling violation: nanosiem-risk (build) reaches sibling domain crate nanosiem-soar",
        ),
        (
            "rules-to-melod",
            RULES,
            "[dependencies.nanosiem-melod]\npath = \"../nanosiem-melod\"\n",
            "layer violation: nanosiem-rules (layer 3, build) reaches nanosiem-melod (layer 5)",
        ),
        (
            "api-lib-to-melod",
            API_LIB,
            "[dependencies.nanosiem-melod]\npath = \"../nanosiem-melod\"\n",
            "sibling violation: nanosiem-api-lib (build) reaches sibling domain crate nanosiem-melod",
        ),
        (
            "melod-to-api-lib",
            MELOD,
            "[dependencies.nanosiem-api-lib]\npath = \"../nanosiem-api-lib\"\n",
            "sibling violation: nanosiem-melod (build) reaches sibling domain crate nanosiem-api-lib",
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
}

#[test]
fn patched_registry_dependencies_are_caught_by_resolved_graph() {
    // 1. `nanosiem-rules` declares a registry dependency (non-null declared `source`)
    //    redirected via `[patch.crates-io]` to higher-layer `nanosiem-soar` (acyclic).
    let root = write_fixture_workspace(
        "patched-rules-to-soar",
        RULES,
        "[dependencies.ext-rules-helper]\nversion = \"0.1.0\"\n",
    );
    add_offline_patched_dep(&root, "ext-rules-helper", SOAR);
    let ws = load(&root, false);
    assert!(ws.resolve_cycle_error.is_none(), "fixture must resolve acyclically");
    assert!(!declared_reach(&ws, RULES, false).contains(SOAR));
    assert!(resolved_reach_workspace_members(&ws, RULES, false).contains(SOAR));
    let found = violations(&ws);
    assert!(
        found.iter().any(|v| v == "nanosiem-rules reaches nanosiem-soar"),
        "expected patched rules violation, got {found:#?}"
    );
    assert!(
        found.iter().any(|v| v == "layer violation: nanosiem-rules (layer 3, build) reaches nanosiem-soar (layer 4)"),
        "expected patched rules layer violation, got {found:#?}"
    );

    // 2. Fable R2 P1 #1: `nanosiem-rules` declares an OPTIONAL registry dependency
    //    activated exclusively through a non-default feature (`opt-escape`),
    //    redirected via `[patch.crates-io]` to sibling `nanosiem-cases` (acyclic).
    let opt_root = write_fixture_workspace(
        "patched-optional-non-default-rules-to-cases",
        RULES,
        "[features]\nopt-escape = [\"dep:ext-opt-cases\"]\n\
         [dependencies.ext-opt-cases]\nversion = \"0.1.0\"\noptional = true\n",
    );
    add_offline_patched_dep(&opt_root, "ext-opt-cases", CASES);
    let opt_ws = load(&opt_root, false);
    assert!(opt_ws.resolve_cycle_error.is_none(), "fixture must resolve acyclically");
    assert!(!declared_reach(&opt_ws, RULES, false).contains(CASES));
    assert!(
        resolved_reach_workspace_members(&opt_ws, RULES, false).contains(CASES),
        "--all-features resolved pass must catch optional non-default patched dep"
    );
    let opt_found = violations(&opt_ws);
    assert!(
        opt_found
            .iter()
            .any(|v| v == "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-cases"),
        "expected optional non-default patched sibling violation, got {opt_found:#?}"
    );

    // 3. `nanosiem-core` declares a registry dependency redirected via
    //    `[patch.crates-io]` to `widgets` (acyclic, catches both core and transitive rules).
    let core_root = write_fixture_workspace(
        "patched-core-to-widgets",
        CORE,
        "[dependencies.ext-core-helper]\nversion = \"0.1.0\"\n",
    );
    add_offline_patched_dep(&core_root, "ext-core-helper", "widgets");
    let core_ws = load(&core_root, false);
    assert!(core_ws.resolve_cycle_error.is_none(), "fixture must resolve acyclically");
    assert!(!declared_reach(&core_ws, CORE, false).contains("widgets"));
    let core_found = violations(&core_ws);
    assert!(
        core_found.iter().any(|v| v == "nanosiem-core reaches widgets"),
        "expected patched core violation, got {core_found:#?}"
    );
    assert!(
        core_found.iter().any(|v| v == "nanosiem-rules reaches widgets"),
        "expected transitive patched rules violation, got {core_found:#?}"
    );

    // 4. Fable R5 P2: verify `--target host-tuple` ignores `CARGO_BUILD_TARGET`
    //    overrides on non-host targets while `--target all` catches them!
    let target_root = write_fixture_workspace(
        "target-host-tuple-ignores-cargo-build-target",
        "widgets",
        "[target.'cfg(target_os = \"windows\")'.dependencies]\next-win-soar = \"0.1.0\"\n",
    );
    add_offline_patched_dep(&target_root, "ext-win-soar", SOAR);
    let target_ws = load(&target_root, false);
    assert!(target_ws.resolve_cycle_error.is_none(), "fixture must resolve acyclically");
    let all_tree = cargo_tree_isolated_with_env(&target_ws, "widgets", false, &[], false, true, &[]);
    assert!(
        all_tree.contains_key(SOAR),
        "--target all must see Windows-only patched edge"
    );
    #[cfg(not(target_os = "windows"))]
    {
        let host_under_override = cargo_tree_isolated_with_env(
            &target_ws,
            "widgets",
            false,
            &[],
            false,
            false,
            &[("CARGO_BUILD_TARGET", "x86_64-pc-windows-msvc")],
        );
        assert!(
            !host_under_override.contains_key(SOAR),
            "--target host-tuple must ignore CARGO_BUILD_TARGET=x86_64-pc-windows-msvc"
        );
    }

    // 5. NAN-6171: External non-workspace path intermediary pulling in sibling
    //    `nanosiem-parsers` (absent from `--no-deps`, caught by resolved graph).
    let ext_parsers_root = write_fixture_workspace(
        "rules-via-external-intermediary-parsers",
        RULES,
        "[dependencies.ext-bridge]\npath = \"../ext-bridge\"\n",
    );
    add_external_intermediary(
        &ext_parsers_root,
        "ext-bridge",
        "[dependencies]\nnanosiem-parsers = { path = \"../nanosiem-parsers\" }\n",
    );
    let ext_parsers_ws = load(&ext_parsers_root, false);
    assert!(
        !ext_parsers_ws.crates.contains_key("ext-bridge"),
        "ext-bridge must NOT be a workspace member in --no-deps"
    );
    assert!(
        !declared_reach(&ext_parsers_ws, RULES, false).contains(PARSERS),
        "sanity: --no-deps declared reach does not traverse excluded path intermediary"
    );
    assert!(
        resolved_reach_workspace_members(&ext_parsers_ws, RULES, false).contains(PARSERS),
        "resolved graph must catch external intermediary to nanosiem-parsers"
    );
    let ext_parsers = violations(&ext_parsers_ws);
    assert!(
        ext_parsers
            .iter()
            .any(|v| v == "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-parsers"),
        "external non-workspace intermediary to parsers was not caught: {ext_parsers:#?}"
    );

    // 6. External non-workspace path intermediary pulling in sibling `nanosiem-cases`
    //    and forming a cycle (`core -> ext-bridge -> rules -> core`).
    let ext_cases_root = write_fixture_workspace(
        "rules-via-external-intermediary",
        RULES,
        "[dependencies.ext-bridge]\npath = \"../ext-bridge\"\n",
    );
    add_external_intermediary(
        &ext_cases_root,
        "ext-bridge",
        "[dependencies]\nnanosiem-cases = { path = \"../nanosiem-cases\" }\n",
    );
    let ext_cases_ws = load(&ext_cases_root, false);
    assert!(
        !ext_cases_ws.crates.contains_key("ext-bridge"),
        "ext-bridge must NOT be a workspace member in --no-deps"
    );
    let ext_cases = violations(&ext_cases_ws);
    assert!(
        ext_cases
            .iter()
            .any(|v| v == "sibling violation: nanosiem-rules (build) reaches sibling domain crate nanosiem-cases"),
        "external non-workspace intermediary to cases was not caught: {ext_cases:#?}"
    );

    let ext_cycle_root = write_fixture_workspace(
        "rules-via-external-cycle-from-core",
        CORE,
        "[dependencies.ext-bridge]\npath = \"../ext-bridge\"\n",
    );
    add_external_intermediary(
        &ext_cycle_root,
        "ext-bridge",
        "[dependencies]\nnanosiem-rules = { path = \"../nanosiem-rules\" }\n",
    );
    let ext_cycle_ws = load(&ext_cycle_root, false);
    assert!(
        !ext_cycle_ws.crates.contains_key("ext-bridge"),
        "ext-bridge must NOT be a workspace member in --no-deps"
    );
    let ext_cycle = violations(&ext_cycle_ws);
    assert!(
        ext_cycle
            .iter()
            .any(|v| v.starts_with("resolved dependency graph cycle:")),
        "external core->rules cycle was not caught: {ext_cycle:#?}"
    );
}
