// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared workspace dependency graph loader for `dependency_direction` guards
//! (`nanosiem-query`, `nanosiem-behavior`, `nanosiem-rules`, `nanosiem-cases`,
//! `nanosiem-parsers`, `nanosiem-hunts`, `nanosiem-soar`, `nanosiem-risk`,
//! `nanosiem-melod`).
//!
//! Combines TWO complementary Cargo metadata passes:
//! 1. **Declared pass (`cargo metadata --no-deps --offline`)**: inspects every
//!    declared `source: null` dependency — including inactive optional,
//!    target-specific (`cfg(windows)`), build, dev, renamed (`package = "..."`),
//!    and workspace-inherited declarations, even if a manifest introduces a
//!    cyclic edge that full resolution would reject.
//! 2. **Resolved pass (`cargo metadata --offline --all-features`)**: walks the
//!    actual `resolve.nodes` graph across ALL resolved packages (workspace
//!    members, `[patch.crates-io]` overrides whose declared `source` is
//!    non-null, and external non-workspace path/registry intermediaries). Any
//!    workspace member reached directly via a patch or transitively through a
//!    non-workspace intermediary is surfaced in both reachability sets and the
//!    crate's effective workspace dependency list.
//!
//! For the real repository (`locked = true`), both passes run with `--locked`
//! and must succeed. For synthetic negative fixtures (`locked = false`), Cargo
//! itself rejecting a `cyclic package dependency` during the resolved pass is
//! treated as a detected cycle while Pass 1 still reports the declared edge.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

pub const QUERY: &str = "nanosiem-query";
pub const CORE: &str = "nanosiem-core";
pub const BEHAVIOR: &str = "nanosiem-behavior";
pub const RULES: &str = "nanosiem-rules";
pub const CASES: &str = "nanosiem-cases";
pub const PARSERS: &str = "nanosiem-parsers";
pub const HUNTS: &str = "nanosiem-hunts";
pub const SOAR: &str = "nanosiem-soar";
pub const RISK: &str = "nanosiem-risk";
pub const MELOD: &str = "nanosiem-melod";
pub const CONNECTOR: &str = "nano-connector";
pub const OCSF_FORGE: &str = "ocsf-forge";
pub const API_LIB: &str = "nanosiem-api-lib";
pub const ENTERPRISE_CRATE: &str = "nanosiem-enterprise";
pub const SEARCH: &str = "nanosiem-search";
pub const API: &str = "nanosiem-api";
pub const MSSP: &str = "nano-mssp";

/// Independent Layer-3 sibling domain crates above `nanosiem-core` (and
/// `nanosiem-behavior` for `rules`/`cases`; `parsers` is strictly isolated from `behavior`).
pub const SIBLINGS: [&str; 3] = [RULES, CASES, PARSERS];

/// Independent Layer-4 sibling enterprise domain crates.
pub const LAYER4_SIBLINGS: [&str; 3] = [HUNTS, SOAR, RISK];

/// Independent Layer-5 sibling crates (open-core bridge vs enterprise AI/Agent Lane).
pub const LAYER5_SIBLINGS: [&str; 2] = [API_LIB, MELOD];

/// Every crate the public open-core mirror strips. Anything not listed is open.
pub const CLOSED: [&str; 7] = [CASES, HUNTS, SOAR, RISK, MELOD, ENTERPRISE_CRATE, MSSP];

/// Permitted strict layer ordering (lower rank may NEVER reach higher rank).
pub fn layer_rank(name: &str) -> Option<u8> {
    match name {
        QUERY => Some(0),
        CORE => Some(1),
        BEHAVIOR => Some(2),
        RULES | CASES | PARSERS => Some(3),
        HUNTS | SOAR | RISK => Some(4),
        API_LIB | MELOD => Some(5),
        ENTERPRISE_CRATE => Some(6),
        SEARCH => Some(7),
        API => Some(8),
        _ => None,
    }
}

pub fn normalize_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Normal,
    Build,
    Dev,
}

/// One workspace dependency edge (either declared directly with `source: null`,
/// or resolved via `[patch.crates-io]` / a non-workspace intermediary).
#[derive(Clone, Debug)]
pub struct Dep {
    /// The target package's real name, whatever alias the manifest declares.
    pub package: String,
    /// The key features refer to it by (`rename` if set, else `package`).
    pub key: String,
    pub kind: Kind,
    pub optional: bool,
    pub features: BTreeSet<String>,
}

pub struct Crate {
    pub manifest_dir: PathBuf,
    pub target_roots: BTreeSet<PathBuf>,
    pub deps: Vec<Dep>,
    pub features: BTreeMap<String, Vec<String>>,
    /// Workspace members reachable via `Normal | Build` edges in `resolve.nodes`
    /// (including through `[patch.crates-io]` and non-workspace intermediaries).
    pub resolved_reach_build: BTreeSet<String>,
    /// Workspace members reachable from root `Dev` edges (plus transitive
    /// `Normal | Build` edges) in `resolve.nodes`.
    pub resolved_reach_test: BTreeSet<String>,
}

pub struct Workspace {
    pub crates: BTreeMap<String, Crate>,
    /// Populated only for synthetic fixtures (`locked == false`) when Cargo's
    /// resolved `--all-features` pass rejects a `cyclic package dependency`
    /// (e.g. a `[patch.crates-io]` or external-intermediary loop).
    pub resolved_cycle: Option<String>,
}

impl std::ops::Deref for Workspace {
    type Target = BTreeMap<String, Crate>;
    fn deref(&self) -> &Self::Target {
        &self.crates
    }
}

impl std::ops::DerefMut for Workspace {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.crates
    }
}

impl<'a> IntoIterator for &'a Workspace {
    type Item = (&'a String, &'a Crate);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Crate>;
    fn into_iter(self) -> Self::IntoIter {
        self.crates.iter()
    }
}

fn strings(value: &Value) -> impl Iterator<Item = String> + '_ {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
}

fn parse_dep(dep: &Value) -> Dep {
    let package = dep["name"].as_str().expect("dependency name").to_string();
    let mut features: BTreeSet<String> = strings(&dep["features"]).collect();
    if dep["uses_default_features"] == true {
        features.insert("default".to_string());
    }
    Dep {
        key: dep["rename"]
            .as_str()
            .map_or_else(|| package.clone(), String::from),
        kind: match dep["kind"].as_str() {
            None => Kind::Normal,
            Some("build") => Kind::Build,
            Some("dev") => Kind::Dev,
            Some(other) => panic!("unknown dependency kind {other}"),
        },
        optional: dep["optional"] == true,
        features,
        package,
    }
}

fn run_metadata(root: &Path, extra_args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args(["metadata", "--offline", "--format-version", "1"]);
    cmd.args(extra_args);
    cmd.arg("--manifest-path").arg(root.join("Cargo.toml"));
    cmd.output().expect("run cargo metadata")
}

/// Load a workspace graph using BOTH declared (`--no-deps`) and resolved
/// (`--all-features`) Cargo metadata, strictly `--offline` (and `--locked` on
/// the real workspace).
pub fn load_workspace(root: &Path, locked: bool) -> Workspace {
    let mut no_deps_args = vec!["--no-deps"];
    if locked {
        no_deps_args.push("--locked");
    }
    let out = run_metadata(root, &no_deps_args);
    assert!(
        out.status.success(),
        "cargo metadata --no-deps: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let declared_meta: Value =
        serde_json::from_slice(&out.stdout).expect("cargo metadata --no-deps is JSON");

    // Keep ALL declared deps (including non-null registry sources) per crate so
    // resolved `[patch.crates-io]` or external-intermediary edges inherit their
    // exact declared `kind`, `optional`, `key`, and `features`.
    let mut all_declared: BTreeMap<String, Vec<Dep>> = BTreeMap::new();
    let mut ws = Workspace {
        crates: BTreeMap::new(),
        resolved_cycle: None,
    };

    for package in declared_meta["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("package name").to_string();
        let manifest_path =
            PathBuf::from(package["manifest_path"].as_str().expect("manifest_path"));
        let manifest_dir = manifest_path
            .parent()
            .expect("manifest parent dir")
            .to_path_buf();
        let target_roots: BTreeSet<PathBuf> = package["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["src_path"].as_str())
            .map(|p| normalize_path(Path::new(p)))
            .collect();
        let raw_deps = package["dependencies"].as_array().expect("dependencies");
        let parsed_all: Vec<Dep> = raw_deps.iter().map(parse_dep).collect();
        let local_deps: Vec<Dep> = raw_deps
            .iter()
            // Workspace/path dependencies have `source: null`; registry/git deps do not.
            .filter(|dep| dep["source"].is_null())
            .map(parse_dep)
            .collect();
        let features = package["features"]
            .as_object()
            .expect("features")
            .iter()
            .map(|(feat, enables)| (feat.clone(), strings(enables).collect()))
            .collect();

        all_declared.insert(name.clone(), parsed_all);
        ws.insert(
            name,
            Crate {
                manifest_dir,
                target_roots,
                deps: local_deps,
                features,
                resolved_reach_build: BTreeSet::new(),
                resolved_reach_test: BTreeSet::new(),
            },
        );
    }

    // Pass 2: resolved `--all-features` dependency graph (`resolve.nodes` + `workspace_members`),
    // strictly `--offline` (and `--locked` on the real workspace; CI prefetches the full
    // locked graph via `cargo fetch --locked`).
    let mut resolved_args = vec!["--all-features"];
    if locked {
        resolved_args.push("--locked");
    }
    let resolved_out = run_metadata(root, &resolved_args);
    if !resolved_out.status.success() {
        let stderr = String::from_utf8_lossy(&resolved_out.stderr);
        if !locked && stderr.contains("cyclic package dependency") {
            // Synthetic fixture introduced an active cycle rejected by Cargo itself
            // (including `[patch.crates-io]` or external-intermediary loops invisible
            // to Pass 1). Record it so `violations()` always reports the loop even
            // when Pass 1 did not see the closing edge.
            let line = stderr
                .lines()
                .find(|l| l.contains("cyclic package dependency"))
                .unwrap_or(stderr.trim())
                .trim()
                .to_string();
            ws.resolved_cycle = Some(line);
            return ws;
        }
        panic!(
            "cargo metadata --offline --all-features failed: {stderr}\n\
             hint: if your local Cargo cache is cold for --all-features, run `cargo fetch --locked` first"
        );
    }

    let resolved_meta: Value =
        serde_json::from_slice(&resolved_out.stdout).expect("cargo metadata resolved JSON");

    let mut id_to_name: BTreeMap<String, String> = BTreeMap::new();
    for package in resolved_meta["packages"].as_array().expect("resolved packages") {
        let id = package["id"].as_str().expect("package id").to_string();
        let name = package["name"].as_str().expect("package name").to_string();
        id_to_name.insert(id, name);
    }

    let ws_member_ids: BTreeSet<String> = strings(&resolved_meta["workspace_members"]).collect();

    // Graph over resolved package IDs: id -> Vec<(dep_pkg_id, is_non_dev, is_dev)>.
    let mut edges: BTreeMap<String, Vec<(String, bool, bool)>> = BTreeMap::new();
    for node in resolved_meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes")
    {
        let id = node["id"].as_str().expect("node id").to_string();
        let mut out_edges = Vec::new();
        for dep in node["deps"].as_array().expect("node deps") {
            let pkg_id = dep["pkg"].as_str().expect("dep pkg id").to_string();
            let dep_kinds = dep["dep_kinds"].as_array();
            let (is_non_dev, is_dev) = match dep_kinds {
                Some(kinds) if !kinds.is_empty() => (
                    kinds
                        .iter()
                        .any(|k| k["kind"].is_null() || k["kind"].as_str() == Some("build")),
                    kinds.iter().any(|k| k["kind"].as_str() == Some("dev")),
                ),
                _ => (true, false),
            };
            out_edges.push((pkg_id, is_non_dev, is_dev));
        }
        edges.insert(id, out_edges);
    }

    // Walk non-dev transitive reachability from any starting set of package IDs.
    let walk_ws_members = |starts: Vec<String>| -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut reached_ws = BTreeSet::new();
        let mut todo = starts;
        while let Some(curr) = todo.pop() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            if ws_member_ids.contains(&curr) {
                if let Some(name) = id_to_name.get(&curr) {
                    reached_ws.insert(name.clone());
                }
            }
            if let Some(neighbors) = edges.get(&curr) {
                for (next, is_non_dev, _) in neighbors {
                    if *is_non_dev && !visited.contains(next) {
                        todo.push(next.clone());
                    }
                }
            }
        }
        reached_ws
    };

    for member_id in &ws_member_ids {
        let Some(member_name) = id_to_name.get(member_id) else {
            continue;
        };
        let Some(krate) = ws.get_mut(member_name) else {
            continue;
        };

        let member_edges = edges.get(member_id).cloned().unwrap_or_default();
        let build_starts: Vec<String> = member_edges
            .iter()
            .filter(|(_, is_non_dev, _)| *is_non_dev)
            .map(|(pkg, _, _)| pkg.clone())
            .collect();
        let dev_starts: Vec<String> = member_edges
            .iter()
            .filter(|(_, _, is_dev)| *is_dev)
            .map(|(pkg, _, _)| pkg.clone())
            .collect();

        krate.resolved_reach_build = walk_ws_members(build_starts);
        krate.resolved_reach_test = walk_ws_members(dev_starts);

        // Surface patched direct workspace deps AND non-workspace intermediaries
        // that transitively pull in workspace crates inside `krate.deps` so
        // direct-dependency, optionality, and feature-closure rules catch them too.
        let declared = all_declared.get(member_name);
        for (target_id, is_non_dev, is_dev) in &member_edges {
            let Some(target_name) = id_to_name.get(target_id) else {
                continue;
            };
            let ws_targets: BTreeSet<String> = if ws_member_ids.contains(target_id) {
                BTreeSet::from([target_name.clone()])
            } else {
                // External/non-workspace intermediary: check whether it reaches any workspace crate.
                walk_ws_members(vec![target_id.clone()])
            };
            if ws_targets.is_empty() {
                continue;
            }
            let matching_declared: Vec<&Dep> = declared
                .into_iter()
                .flatten()
                .filter(|d| d.package == *target_name)
                .collect();

            for ws_target in ws_targets {
                let mut push_if_missing = |kind: Kind, optional: bool, key: String, feats: BTreeSet<String>| {
                    let exists = krate.deps.iter().any(|existing| {
                        existing.package == ws_target
                            && existing.kind == kind
                            && existing.optional == optional
                            && existing.key == key
                            && existing.features == feats
                    });
                    if !exists {
                        krate.deps.push(Dep {
                            package: ws_target.clone(),
                            key,
                            kind,
                            optional,
                            features: feats,
                        });
                    }
                };

                if !matching_declared.is_empty() {
                    for decl in &matching_declared {
                        if (decl.kind == Kind::Dev && *is_dev)
                            || (decl.kind != Kind::Dev && *is_non_dev)
                        {
                            push_if_missing(
                                decl.kind,
                                decl.optional,
                                decl.key.clone(),
                                decl.features.clone(),
                            );
                        }
                    }
                } else {
                    if *is_non_dev {
                        push_if_missing(Kind::Normal, false, target_name.clone(), BTreeSet::new());
                    }
                    if *is_dev {
                        push_if_missing(Kind::Dev, false, target_name.clone(), BTreeSet::new());
                    }
                }
            }
        }
    }

    ws
}

/// Every workspace crate `name` can reach transitively across BOTH declared
/// (`--no-deps`, including inactive optional and target-specific deps) AND
/// resolved (`--all-features`, including `[patch.crates-io]` and external
/// non-workspace intermediaries) graphs.
///
/// When `dev` is `true`, starts from `name`'s dev-dependencies and follows
/// their non-dev dependencies (Cargo resolver 2 semantics).
pub fn reach(ws: &Workspace, name: &str, dev: bool) -> BTreeSet<String> {
    let direct = |krate: &str, dev_only: bool| {
        ws.get(krate)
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
    if let Some(krate) = ws.get(name) {
        if dev {
            seen.extend(krate.resolved_reach_test.iter().cloned());
        } else {
            seen.extend(krate.resolved_reach_build.iter().cloned());
        }
    }
    seen
}
