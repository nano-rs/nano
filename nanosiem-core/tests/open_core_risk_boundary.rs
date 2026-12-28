// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4926: the enterprise risk features (watchlists, watchlist entity
//! suggestions, the entity risk timeline) live in `nanosiem-risk` (re-exported
//! via `nanosiem-enterprise::risk`) or in explicitly stripped
//! `LicenseRef-NanoSIEM-Enterprise` modules.
//! `nanosiem-query`, `nanosiem-core`, `nanosiem-behavior`, `nanosiem-rules`, and `nanosiem-parsers` ship to the open-core mirror, so their
//! retained open sources may carry only the neutral read-time score-weight
//! plumbing those features bind (`risk::score_weights`, the
//! `RiskScoreWeightsSource` hook). This test fails the moment proprietary risk
//! implementation, permission, or audit vocabulary is reintroduced in any
//! retained open-core file — or in any enterprise-header file that is not
//! guaranteed stripped by `tools/sync-to-nano-mirror.sh` +
//! `tools/check-mirror-enterprise-strip.py`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// Case-insensitive markers of the enterprise implementations.
const FORBIDDEN: &[&str] = &[
    "watchlist",
    "risk:watchlists",
    "rule_timeline_buckets",
    "risktimelinebucket",
    "entityrisktimeline",
    "suggest_query",
    "riskSuggest",
    "risksuggest",
    "risk_tenant_clears",
    "risk_clears",
];

const ENTERPRISE_SPDX: &str = "SPDX-License-Identifier: LicenseRef-NanoSIEM-Enterprise";

fn has_enterprise_spdx_header(raw: &str) -> bool {
    raw.lines().take(5).any(|line| line.contains(ENTERPRISE_SPDX))
}

/// In the full private repository, returns `(sync_script, derived_strip_paths)`
/// where `derived_strip_paths` is the exact set emitted by
/// `tools/check-mirror-enterprise-strip.py <repo_root>` (the paths removed by
/// `--apply`). In the stripped open-core mirror neither tool exists (`None`),
/// so NO `LicenseRef-NanoSIEM-Enterprise` file may survive at all.
fn load_mirror_strip_coverage(repo_root: &Path) -> Option<(String, BTreeSet<String>)> {
    let sync_script =
        std::fs::read_to_string(repo_root.join("tools/sync-to-nano-mirror.sh")).ok()?;
    let strip_tool = repo_root.join("tools/check-mirror-enterprise-strip.py");
    if !strip_tool.is_file() {
        return None;
    }
    let output = Command::new("python3")
        .arg(&strip_tool)
        .arg(repo_root)
        .output()
        .expect("run tools/check-mirror-enterprise-strip.py");
    assert!(
        output.status.success(),
        "check-mirror-enterprise-strip.py failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let derived: BTreeSet<String> = String::from_utf8(output.stdout)
        .expect("utf8 paths from check-mirror-enterprise-strip.py")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Some((sync_script, derived))
}

fn is_stripped_in_mirror(rel: &str, coverage: Option<&(String, BTreeSet<String>)>) -> bool {
    let Some((sync_script, derived)) = coverage else {
        return false;
    };
    if derived.contains(rel) || sync_script.contains(rel) {
        return true;
    }
    // Check if an ancestor directory is itself stripped (e.g. `nanosiem-core/src/playbooks`).
    let mut prefix = rel;
    while let Some((parent, _)) = prefix.rsplit_once('/') {
        if derived.contains(parent) {
            return true;
        }
        prefix = parent;
    }
    false
}

fn scan(
    repo_root: &Path,
    dir: &Path,
    coverage: Option<&(String, BTreeSet<String>)>,
    hits: &mut Vec<String>,
) {
    for entry in std::fs::read_dir(dir).expect("read crate sources") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            scan(repo_root, &path, coverage, hits);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let raw = std::fs::read_to_string(&path).expect("read source");
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if has_enterprise_spdx_header(&raw) {
                if !is_stripped_in_mirror(&rel, coverage) {
                    hits.push(format!(
                        "{rel} carries `{ENTERPRISE_SPDX}` but is not stripped by tools/sync-to-nano-mirror.sh or tools/check-mirror-enterprise-strip.py (or survived in the open mirror)"
                    ));
                }
                continue;
            }
            let text = raw.to_lowercase();
            for marker in FORBIDDEN {
                if text.contains(&marker.to_lowercase()) {
                    hits.push(format!("{rel} contains `{marker}`"));
                }
            }
        }
    }
}

#[test]
fn core_carries_no_enterprise_risk_implementation() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().expect("workspace root");
    let query_src = repo_root.join("nanosiem-query/src");
    assert!(query_src.is_dir(), "nanosiem-query/src must exist");
    let core_src = manifest_dir.join("src");
    let behavior_src = repo_root.join("nanosiem-behavior/src");
    assert!(behavior_src.is_dir(), "nanosiem-behavior/src must exist");
    let rules_src = repo_root.join("nanosiem-rules/src");
    assert!(rules_src.is_dir(), "nanosiem-rules/src must exist");
    let parsers_src = repo_root.join("nanosiem-parsers/src");
    assert!(parsers_src.is_dir(), "nanosiem-parsers/src must exist");

    let coverage = load_mirror_strip_coverage(repo_root);
    let mut hits = Vec::new();
    scan(repo_root, &query_src, coverage.as_ref(), &mut hits);
    scan(repo_root, &core_src, coverage.as_ref(), &mut hits);
    scan(repo_root, &behavior_src, coverage.as_ref(), &mut hits);
    scan(repo_root, &rules_src, coverage.as_ref(), &mut hits);
    scan(repo_root, &parsers_src, coverage.as_ref(), &mut hits);
    assert!(
        hits.is_empty(),
        "enterprise risk code leaked into the open core:\n{}",
        hits.join("\n")
    );
    // The enterprise modules must not come back as core modules either.
    for module in ["watchlist.rs", "watchlist_suggest.rs", "timeline.rs"] {
        assert!(
            !core_src.join("risk").join(module).exists(),
            "nanosiem-core/src/risk/{module} belongs in nanosiem-risk"
        );
    }
}
