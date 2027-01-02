// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5021: the cloud CTE builder gates the client's text itself, on both
//! branches, so no enforcement error can turn into an unscoped scan.

use super::super::npl_golden_corpus_tests::sql_only_service;
use super::*;
use crate::auth::{compose_viewer_scope, ScopeSet};
use chrono::{TimeZone, Utc};

fn range() -> TimeRange {
    TimeRange::new(
        Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2026, 11, 1, 6, 0, 0).unwrap(),
    )
}

/// A low-privilege analyst: denied one restricted source, no audit:view.
fn analyst() -> ScopeSet {
    compose_viewer_scope(
        &ScopeSet::from_denied(std::collections::BTreeSet::from(["hr_payroll".to_string()])),
        false,
    )
}

fn assert_gated(sql: &str) {
    assert!(
        sql.contains("'hr_payroll'") && sql.contains("'audit'"),
        "cloud base CTE is missing the caller's source gate:\n{sql}"
    );
}

/// The reported trigger: the pretty-printer could not round-trip this valid
/// query, `enforce_source_scope` returned Err, and the cloud endpoints ran
/// the raw client text unscoped.
#[tokio::test]
async fn the_round_trip_trigger_is_gated_not_passed_through() {
    let svc = sql_only_service("udm");
    for q in [
        r#"error | fillnull value='a"b'"#,
        r#"* | cloud principal='x"y'"#,
        r#"source_type=hr_payroll OR source_type=audit"#,
        r#"* | append [ search source_type=hr_payroll ]"#,
    ] {
        let sql = svc
            .build_cloud_base_cte(q, &range(), &analyst())
            .unwrap_or_else(|e| panic!("{q}: {e}"));
        assert_gated(&sql);
    }
}

#[tokio::test]
async fn unparseable_text_takes_the_scoped_fallback_scan() {
    let svc = sql_only_service("udm");
    let sql = svc
        .build_cloud_base_cte("((( not nPL", &range(), &analyst())
        .expect("fallback scan");
    // NAN-5793: the fallback scan binds the deny list; no name in the text.
    assert!(sql.contains("lower(source_type) NOT IN {nano_source_deny:Array(String)}"), "{sql}");
    assert!(!sql.contains("hr_payroll"), "{sql}");
}

#[tokio::test]
async fn text_an_entry_point_already_gated_is_not_double_wrapped() {
    let deny = analyst().deny_set().clone();
    let once = crate::search::query_processing::enforce_source_scope("error", &deny).unwrap();
    let svc = sql_only_service("udm");
    let sql = svc.build_cloud_base_cte(&once, &range(), &analyst()).unwrap();
    assert_eq!(sql.matches("'hr_payroll'").count(), 1, "{sql}");
}

#[tokio::test]
async fn an_unrestricted_caller_gets_the_query_verbatim() {
    let svc = sql_only_service("udm");
    let sql = svc
        .build_cloud_base_cte("error", &range(), &ScopeSet::unrestricted())
        .unwrap();
    assert!(!sql.contains("NOT IN"), "{sql}");
}

fn collect_non_test_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_non_test_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path.to_string_lossy().contains("test")
        {
            out.push(path);
        }
    }
}

fn scan_swallowed_scope_errors(files: &[std::path::PathBuf]) -> Vec<String> {
    let mut offenders = Vec::new();
    for file in files {
        let src = std::fs::read_to_string(file).unwrap();
        for (idx, _) in src.match_indices("enforce_source_scope(") {
            let window: String = src[idx..].chars().take(240).collect();
            let call = window.split(';').next().unwrap_or_default();
            // `unwrap_or_else(|e| panic!(..))` in a test helper fails loudly; fine.
            if (call.contains(".unwrap_or") || call.contains(".ok()")) && !call.contains("panic!(") {
                offenders.push(format!("{}: {}", file.display(), call.lines().next().unwrap_or_default()));
            }
        }
    }
    offenders
}

#[test]
fn no_caller_turns_a_scope_enforcement_error_into_an_unscoped_query() {
    // Tripwire over every non-test source file in core, rules, parsers, and relocated
    // enterprise trees (`nanosiem-hunts/src`, `nanosiem-enterprise/src/playbook_repository`):
    // an `enforce_source_scope(..)` result must be propagated, never defaulted.
    let mut files = Vec::new();
    let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    collect_non_test_rs_files(&core.join("../nanosiem-query/src"), &mut files);
    collect_non_test_rs_files(&core.join("src"), &mut files);
    collect_non_test_rs_files(&core.join("../nanosiem-behavior/src"), &mut files);
    collect_non_test_rs_files(&core.join("../nanosiem-rules/src"), &mut files);
    collect_non_test_rs_files(&core.join("../nanosiem-parsers/src"), &mut files);

    // In the enterprise repo (`nanosiem-enterprise/` present), both relocated
    // trees must exist and contribute source files; in the stripped open-core
    // mirror, `nanosiem-enterprise/` and `nanosiem-hunts/` are absent.
    let enterprise_repo = core.join("../nanosiem-enterprise").is_dir();
    for relocated in [
        core.join("../nanosiem-hunts/src"),
        core.join("../nanosiem-soar/src"),
        core.join("../nanosiem-risk/src"),
        core.join("../nanosiem-melod/src"),
        core.join("../nanosiem-enterprise/src/playbook_repository"),
    ] {
        if enterprise_repo || relocated.is_dir() {
            assert!(
                relocated.is_dir(),
                "expected relocated enterprise tree {} to exist when nanosiem-enterprise is present",
                relocated.display()
            );
            let before = files.len();
            collect_non_test_rs_files(&relocated, &mut files);
            assert!(
                files.len() > before,
                "expected relocated tree {} to contribute Rust sources to scope guard",
                relocated.display()
            );
        }
    }

    let offenders = scan_swallowed_scope_errors(&files);
    assert!(
        offenders.is_empty(),
        "source-scope enforcement errors swallowed (NAN-5021):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn relocated_hunts_and_playbook_repository_trees_catch_swallowed_scope_errors() {
    let root = std::env::temp_dir().join(format!(
        "cloud_scope_construction_relocated_fixture_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let hunts = root.join("nanosiem-hunts/src");
    let playbook_repo = root.join("nanosiem-enterprise/src/playbook_repository/service");
    std::fs::create_dir_all(&hunts).unwrap();
    std::fs::create_dir_all(&playbook_repo).unwrap();
    std::fs::write(
        hunts.join("bad_hunt.rs"),
        "fn f() { let _ = enforce_source_scope(q, s).unwrap_or_default(); }\n",
    )
    .unwrap();
    std::fs::write(
        playbook_repo.join("bad_sync.rs"),
        "fn g() { let _ = enforce_source_scope(q, s).ok(); }\n",
    )
    .unwrap();

    let mut files = Vec::new();
    collect_non_test_rs_files(&hunts, &mut files);
    collect_non_test_rs_files(&playbook_repo, &mut files);
    let offenders = scan_swallowed_scope_errors(&files);
    assert!(
        offenders.iter().any(|o| o.contains("bad_hunt.rs")),
        "expected hunts fixture hit, got {offenders:#?}"
    );
    assert!(
        offenders.iter().any(|o| o.contains("bad_sync.rs")),
        "expected playbook_repository fixture hit, got {offenders:#?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// NAN-5793 review (P1): the `| resolve_identity` ASOF build side reads
/// `identity_observations`, which the AST gate does not cover. The cloud CTE
/// must carry the caller's deny-set on the generator so that join is scoped.
#[tokio::test]
async fn the_identity_build_side_is_scoped_in_the_cloud_cte() {
    let svc = sql_only_service("udm");
    let sql = svc
        .build_cloud_base_cte("* | resolve_identity field=src_ip", &range(), &analyst())
        .expect("identity CTE");
    assert!(sql.contains("identity_observations"), "{sql}");
    assert!(
        sql.contains("lower(source) NOT IN ('audit', 'hr_payroll')"),
        "the identity_observations build side must exclude denied sources:\n{sql}"
    );
    let open = svc
        .build_cloud_base_cte("* | resolve_identity field=src_ip", &range(), &ScopeSet::unrestricted())
        .expect("identity CTE");
    assert!(!open.contains("lower(source)"), "{open}");
}

/// NAN-5793 review (P1): a `[dataset=risk …]` subsearch has its AST gate
/// stripped in favour of the risk source's origin-manifest gate, which is
/// built from the generator's deny-set. Without it the subsearch read every
/// finding, denied origins included.
#[tokio::test]
async fn a_risk_subsearch_in_the_cloud_cte_keeps_the_origin_gate() {
    let svc = sql_only_service("udm");
    let sql = svc
        .build_cloud_base_cte(
            "user IN [dataset=risk score_24h > 0 | return entity]",
            &range(),
            &analyst(),
        )
        .expect("risk subsearch CTE");
    assert!(
        sql.contains("origin_source_types") && sql.contains("'__nano:unresolved_source__'"),
        "the risk subsearch must exclude findings from denied origins:\n{sql}"
    );
}

/// NAN-5793 review (P1): the cloud CTE runs the same dataset permission check
/// as every other nPL path.
#[tokio::test]
async fn a_signals_subsearch_needs_detections_view_in_the_cloud_cte() {
    let svc = sql_only_service("udm");
    let err = svc
        .build_cloud_base_cte(
            "user IN [dataset=signals | return risk_entity]",
            &range(),
            &analyst().with_signals_denied(true),
        )
        .expect_err("signals without detections:view");
    assert!(matches!(err, SearchError::Forbidden(_)), "{err:?}");
}

/// NAN-6524 (P1-3): `build_cloud_base_cte` excludes internal nano SIEM audit rows
/// (`source_type="audit"` / `cloud_provider="nano"`) by default, and opts back in
/// when explicitly requested.
#[tokio::test]
async fn cloud_base_cte_excludes_internal_audit_by_default_unless_targeted() {
    let svc = sql_only_service("ocsf");
    let default_sql = svc
        .build_cloud_base_cte(r#"metadata.log_source="mizan_cloud""#, &range(), &ScopeSet::unrestricted())
        .expect("default cloud CTE");
    assert!(
        default_sql.contains("lower(source_type) != 'audit'")
            && default_sql.contains("!= 'nano'"),
        "expected default internal audit exclusion in cloud_base CTE:\n{default_sql}"
    );

    let audit_sql = svc
        .build_cloud_base_cte(r#"metadata.log_source="audit""#, &range(), &ScopeSet::unrestricted())
        .expect("explicit audit cloud CTE");
    assert!(
        !audit_sql.contains("lower(source_type) != 'audit'"),
        "explicit audit filter must not exclude audit:\n{audit_sql}"
    );

    let nano_provider_sql = svc
        .build_cloud_base_cte(r#"* | cloud provider=nano"#, &range(), &ScopeSet::unrestricted())
        .expect("explicit nano provider cloud CTE");
    assert!(
        !nano_provider_sql.contains("lower(source_type) != 'audit'"),
        "explicit provider=nano must not exclude audit:\n{nano_provider_sql}"
    );
}
