// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308: what a caller limited to one tenant learns about shared rules from
//! nPL, on a store with one hot and one cold finding. There is no Postgres here,
//! so every rule counts as hidden.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{Duration, Utc};
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::storage::live_store::{
    run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierOptions,
    LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L2,
};
use nano_spool::storage::{save_prevalence_snapshot, ColdTierConfig, ColdTierFormat, WriterConfig};
use nano_spool::types::{
    mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceEntityKind, PrevalenceRecord, PrevalenceSnapshot,
};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::search::service::DynamicFieldBucket;
use nanosiem_core::search::{SearchRequest, SearchResponse, TimeRangeInput};
use serde_json::{json, Value};

use super::detections::{NanoOcsfDetectionRunner, NanoOcsfRuleSpec};
use super::NanoOcsfBackend;
use crate::error::SearchError;
use crate::findings_sql_fixture::{in_enclave_process, ENCLAVE};
use crate::handlers::{FieldInventoryRequest, FieldStatsRequest, FieldValuesRequest};

const RULE: &str = "Shared DCSync";
const RULE_ID: &str = "00000000-0000-0000-0000-0000000000aa";
/// Everything that names the hidden rule.
const SECRETS: [&str; 5] = ["DCSync", RULE_ID, "T1003", "corr-1", "dcsync-details"];

/// In the findings only, and known to the prevalence snapshot.
const RARE_DOMAIN: &str = "rare.example.org";

struct Store {
    dirs: [PathBuf; 2],
    backend: Arc<NanoOcsfBackend>,
    finding_id: String,
}

impl Drop for Store {
    fn drop(&mut self) {
        for dir in &self.dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Per tenant: a finding and a process event two days ago (cold), and the same
/// one hour ago (hot).
fn store(tenants: &[&str]) -> Store {
    let dirs = ["data", "cold"].map(|part| {
        std::env::temp_dir().join(format!("nano_tenant_findings_{part}_{}", uuid::Uuid::now_v7()))
    });
    dirs.iter().for_each(|dir| std::fs::create_dir_all(dir).unwrap());
    let coord = ManifestCoordinator::open(&dirs[0]).unwrap();
    let now = Utc::now();
    let mut finding_id = String::new();
    let mut n = 0;
    for tenant in tenants {
        for age in [Duration::days(2), Duration::hours(1)] {
            let at = (now - age).timestamp_millis();
            for (class_uid, source) in [(2004, "signals"), (1007, "windows_sysmon")] {
                n += 1;
                let mut payload = json!({
                    "class_uid": class_uid, "severity": "high", "severity_id": 4,
                    "metadata": { "log_source": source }, "device": { "hostname": "h1" },
                });
                if class_uid == 2004 {
                    payload["query"] = json!({ "hostname": RARE_DOMAIN });
                    payload["risk_score"] = json!(70);
                    payload["message"] = json!(format!("{RULE} matched"));
                    payload["finding_info"] = json!({
                        "uid": RULE_ID, "title": RULE, "analytic": { "uid": RULE_ID, "name": RULE },
                    });
                    payload["metadata"]["correlation_uid"] = json!("corr-1");
                    payload["attacks"] = json!([{ "technique": { "uid": "T1003" } }]);
                    payload["unmapped"] = json!({
                        "rule_name": RULE, "rule_id": RULE_ID, "risk_entity": "h1",
                        "risk_details": "dcsync-details",
                    });
                }
                let id = mint_uuidv8(at, class_uid, 1, n);
                if class_uid == 2004 {
                    finding_id = uuid::Uuid::from_bytes(id).to_string();
                }
                let record = OcsfRecord {
                    id,
                    event_time_ms: at,
                    ingest_time_ms: at,
                    class_uid,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: deterministic_source_type_id(source),
                    source_type: source.into(),
                    wire_bytes: payload.to_string().len(),
                    payload,
                    matched_rule_ids: Vec::new(),
                };
                let file = format!("seg_{n}.seg");
                let config = WriterConfig {
                    segment_id: format!("seg_{n}"),
                    tenant_id: tenant.to_string(),
                    ..Default::default()
                };
                let (meta, _) =
                    write_segment_atomic_with_sidecar(dirs[0].join(&file), vec![record], config).unwrap();
                coord
                    .commit_segment(ManifestSegmentEntry::from_meta(&meta, file, TIER_L2), None)
                    .unwrap();
            }
        }
    }
    let config = ColdTierConfig::local(&dirs[1], 1, 90).with_format(ColdTierFormat::Parquet);
    let cold = config.build_object_store().unwrap().unwrap();
    let options = ColdTierOptions::from_config(&config, 0);
    let moved =
        run_cold_tier_cycle_coordinated(&coord, &config, cold.as_ref(), &options, now.timestamp_millis())
            .unwrap();
    assert_eq!(moved.segments_tiered, 2 * tenants.len(), "the old half is cold");
    let mut known = PrevalenceSnapshot {
        snapshot_sha256: "sha-tenant-findings".into(),
        revision: "rev-1".into(),
        built_at_ms: now.timestamp_millis(),
        window_days: 30,
        ..Default::default()
    };
    for tenant in tenants {
        known.tenant_entries.insert(
            (tenant.to_string(), PrevalenceEntityKind::Domain, RARE_DOMAIN.to_string()),
            PrevalenceRecord {
                host_count: 1,
                event_count: 2,
                first_seen_ms: (now - Duration::days(2)).timestamp_millis(),
                last_seen_ms: (now - Duration::hours(1)).timestamp_millis(),
                is_exact: true,
            },
        );
    }
    save_prevalence_snapshot(&dirs[0], &known).unwrap();
    let live = LiveOcsfStore::open_with_cold_tier(&dirs[0], config).unwrap();
    Store { dirs, backend: Arc::new(NanoOcsfBackend::from_store(Arc::new(live))), finding_id }
}

fn caller(tenant: Option<&str>) -> ScopeSet {
    ScopeSet::unrestricted().with_watch_tenant(tenant.map(str::to_string))
}

fn window() -> TimeRangeInput {
    TimeRangeInput::new(Utc::now() - Duration::days(3), Utc::now())
}

async fn search(
    store: &Store,
    tenant: &str,
    scope: &ScopeSet,
    dataset: Option<&str>,
    query: &str,
) -> Result<SearchResponse, SearchError> {
    let req: SearchRequest = serde_json::from_value(json!({
        "query": query, "time_range": window(), "limit": 50, "dataset": dataset, "use_cache": false,
    }))
    .unwrap();
    store.backend.execute_search_for_tenant(&req, scope, Some(tenant)).await
}

fn assert_no_secret(what: &str, answer: &impl serde::Serialize) {
    let text = serde_json::to_string(answer).unwrap();
    for secret in SECRETS {
        assert!(!text.contains(secret), "{what} tells {secret}: {text}");
    }
}

/// Leaks 1 to 5, in the search and in `dataset=signals`.
const LEAKS: [&str; 9] = [
    "| eval x=substr(finding_info.title, 1, 9) | stats count by x",
    "| eval x=md5(finding_info.title) | table x",
    "| rename finding_info.title as t | table t",
    "| stats count by finding_info.title",
    "| stats dc(finding_info.analytic.uid) as rules, values(message) as m by device.hostname",
    "| where finding_info.title=\"Shared DCSync\" | stats count",
    "| where like(finding_info.title, \"Shared%\") | stats count",
    "| sort finding_info.title | table finding_info.title, attacks",
    "| stats count by attacks.technique.uid",
];

#[tokio::test]
async fn a_tenant_user_cannot_learn_hidden_rule_names_from_a_search() {
    let store = store(&["acme"]);
    let acme = caller(Some("acme"));
    for pipe in LEAKS {
        let query = format!("class_uid=2004 {pipe}");
        let open = search(&store, "acme", &caller(None), None, &query).await.unwrap();
        assert!(!open.results.is_empty(), "the query works: {query}");
        let answer = search(&store, "acme", &acme, None, &query).await.unwrap();
        assert_no_secret(&query, &answer.results);
        let found: u64 = answer
            .results
            .iter()
            .filter_map(|row| row.get("count").and_then(Value::as_u64))
            .sum();
        assert_eq!(found, 0, "{query}: {:?}", answer.results);
        assert!(
            answer.warnings.iter().flatten().any(|w| w.code == "FINDINGS_NOT_INCLUDED"),
            "{query} says why"
        );
        let refused = search(&store, "acme", &acme, Some("signals"), &format!("* {pipe}")).await;
        assert!(matches!(refused, Err(SearchError::Forbidden(_))), "{pipe}: {refused:?}");
    }
    for query in ["finding_info.title=/Shared.*/", "DCSync", "attacks.technique.uid=\"T1003\"", "*"] {
        let answer = search(&store, "acme", &acme, None, query).await.unwrap();
        assert_no_secret(query, &answer.results);
        assert_no_secret(query, &answer.fields);
    }
    let events = search(&store, "acme", &acme, None, "class_uid=1007").await.unwrap();
    assert_eq!(events.results.len(), 2, "own events, hot and cold");
    assert!(events.warnings.iter().flatten().all(|w| w.code != "FINDINGS_NOT_INCLUDED"));
}

#[tokio::test]
async fn a_tenant_user_still_lists_and_counts_findings() {
    let store = store(&["acme"]);
    let acme = caller(Some("acme"));
    let list = search(&store, "acme", &acme, Some("signals"), "* | sort -risk_score").await.unwrap();
    assert_eq!(list.results.len(), 2, "hot and cold");
    for row in &list.results {
        assert_eq!(row["rule_name"], "Platform rule", "{row}");
        assert_eq!(row["severity"], "high", "{row}");
        assert_eq!(row["risk_score"].as_f64(), Some(70.0), "{row}");
    }
    assert_no_secret("list", &list);
    let plain = search(&store, "acme", &acme, None, "dataset=signals").await.unwrap();
    assert_eq!(plain.results.len(), 2);
    assert_no_secret("plain list", &plain);
    let groups =
        search(&store, "acme", &acme, Some("signals"), "* | stats count by severity").await.unwrap();
    assert_eq!(groups.results.len(), 1);
    assert_eq!(groups.results[0]["count"].as_f64(), Some(2.0));
    for (dataset, query) in [(Some("risk"), "*"), (None, "* | risk")] {
        let risk = search(&store, "acme", &acme, dataset, query).await.unwrap();
        assert_no_secret(query, &risk);
    }

    let row = store
        .backend
        .fetch_log_by_id_with_hints_for_tenant(&store.finding_id, &acme, Some("acme"), None, None)
        .await
        .unwrap()
        .expect("own finding by id");
    assert_no_secret("one finding", &row);
    assert_eq!(row["rule_name"], "Platform rule");
}

#[tokio::test]
async fn field_lists_follow_the_same_rule() {
    let store = store(&["acme"]);
    let (backend, acme) = (&store.backend, caller(Some("acme")));
    let TimeRangeInput { start, end } = window();
    for dataset in [None, Some("signals".to_string())] {
        let values = |field: &str| FieldValuesRequest {
            field: field.into(),
            query: "*".into(),
            start,
            end,
            limit: 10,
            dataset: dataset.clone(),
        };
        for field in ["finding_info.title", "message", "attacks.technique.uid"] {
            match backend.field_values_for_tenant(&values(field), &acme, Some("acme")).await {
                Ok(found) => {
                    assert!(dataset.is_none(), "{field} must be refused");
                    assert_no_secret(field, &found);
                }
                Err(error) => assert!(
                    dataset.is_some() && matches!(error, SearchError::Forbidden(_)),
                    "{field}: {error}"
                ),
            }
        }
        backend.field_values_for_tenant(&values("severity"), &acme, Some("acme")).await.unwrap();
        let stats = FieldStatsRequest {
            query: "*".into(),
            start,
            end,
            request_id: None,
            columns: None,
            dataset: dataset.clone(),
        };
        let stats = backend.field_stats_for_query_for_tenant(&stats, &acme, Some("acme")).await.unwrap();
        assert_no_secret("field stats", &stats);
        let inventory = FieldInventoryRequest {
            query: "finding_info.title=\"Shared DCSync\"".into(),
            start,
            end,
            bucket: None,
            request_id: None,
            dataset: dataset.clone(),
        };
        let found = backend.field_inventory_for_tenant(&inventory, &acme, Some("acme")).await;
        match dataset {
            Some(_) => assert!(matches!(found, Err(SearchError::Forbidden(_)))),
            None => assert!(found.unwrap().names.is_empty(), "a yes/no test on the name"),
        }
    }
}

#[tokio::test]
async fn enclave_operators_and_analysts_search_findings_as_before() {
    if !in_enclave_process(concat!(
        module_path!(),
        "::enclave_operators_and_analysts_search_findings_as_before"
    )) {
        return;
    }
    let store = store(&[ENCLAVE]);
    for scope in [caller(Some(ENCLAVE)), caller(None)] {
        for (dataset, base) in [(None, "class_uid=2004"), (Some("signals"), "*")] {
            for pipe in LEAKS {
                let query = format!("{base} {pipe}");
                let answer = search(&store, ENCLAVE, &scope, dataset, &query).await;
                let answer = answer.unwrap_or_else(|error| panic!("{query}: {error}"));
                assert!(!answer.results.is_empty(), "{query}");
                assert!(
                    answer.warnings.iter().flatten().all(|w| w.code != "FINDINGS_NOT_INCLUDED"),
                    "{query}"
                );
            }
        }
        let names = search(&store, ENCLAVE, &scope, None, "class_uid=2004 | table finding_info.title");
        let names = serde_json::to_string(&names.await.unwrap().results).unwrap();
        assert_eq!(names.matches(RULE).count(), 2, "{names}");
    }
}

/// Leak 6: a rule of one tenant fires on the names of other rules.
#[tokio::test]
async fn rules_of_one_tenant_run_without_findings() {
    let store = store(&["acme"]);
    let runner = NanoOcsfDetectionRunner::new(Arc::clone(&store.backend));
    let window = window();
    let (start, end) = (window.start.timestamp_millis(), window.end.timestamp_millis());
    for query in [
        "class_uid=2004 finding_info.title=\"Shared DCSync\"",
        "class_uid=2004 | stats count by finding_info.title",
        "class_uid=2004 | eval x=lower(finding_info.title) | where x=\"shared dcsync\"",
    ] {
        for (findings_denied, fires) in [(false, true), (true, false)] {
            let rule = NanoOcsfRuleSpec {
                id: format!("rule-{findings_denied}"),
                name: "names of others".into(),
                tenant_id: Some("acme".into()),
                npl_query: query.into(),
                lookback_secs: 3 * 86_400,
                severity: "high".into(),
                findings_denied,
                ..Default::default()
            };
            let one = runner
                .evaluate_single_rule_range(&rule, start, end, &ScopeSet::unrestricted())
                .unwrap();
            assert_eq!(!one.is_empty(), fires, "one rule: {query}");
            let tick = NanoOcsfDetectionRunner::new(Arc::clone(&store.backend))
                .tick(&[rule], end)
                .unwrap();
            assert!(tick.errors.is_empty(), "{query}: {:?}", tick.errors);
            assert_eq!(!tick.alerts.is_empty(), fires, "scheduled run: {query}");
        }
    }
}

/// Trying out a rule and the agent backtest use the caller's scope.
#[tokio::test]
async fn rule_tests_do_not_show_findings_to_a_tenant_user() {
    let store = store(&["acme"]);
    let query = "class_uid=2004 finding_info.title=\"Shared DCSync\"";
    let run = |scope: ScopeSet, query: &'static str| {
        let backend = Arc::clone(&store.backend);
        async move {
            let id = uuid::Uuid::from_u128(5);
            let (name, range) = ("t".to_string(), window());
            backend
                .live_test_detection_query(id, name, query, &range, vec![range.clone()], 3600, 10, &scope)
                .await
        }
    };
    let analyst = run(caller(None), query).await.unwrap();
    assert!(serde_json::to_string(&analyst).unwrap().contains(RULE), "the query works");
    assert!(matches!(run(caller(Some("acme")), query).await, Err(SearchError::Forbidden(_))));
    let unnamed = run(caller(Some("acme")), "finding_info.title=\"Shared DCSync\"").await.unwrap();
    assert_no_secret("rule test", &unnamed);
    let backtest = store.backend.evaluate_backtest_window(query, &window(), 10, &caller(Some("acme"))).await;
    assert!(matches!(backtest, Err(SearchError::Forbidden(_))));
}

/// Raw findings, however the query asks for them. The second of each pair is the
/// same query about a rule that does not exist.
const RAW_FINDINGS: [[&str; 2]; 5] = [
    ["class_uid=2004 | risk", "class_uid=2004 finding_info.title=\"Nope\" | risk"],
    ["finding_info.title=\"Shared*\" | risk", "finding_info.title=\"Nope*\" | risk"],
    ["class_uid=2004 finding_info.title=\"Shared*\"", "class_uid=2004 finding_info.title=\"Nope*\""],
    ["finding_info.title=/Shared.*/", "finding_info.title=/Nope.*/"],
    ["DCSync", "Nope"],
];

/// What every field and prevalence function answers about one query, as text.
async fn field_and_prevalence_answers(
    store: &Store,
    tenant: &str,
    scope: &ScopeSet,
    dataset: Option<&str>,
    query: &str,
) -> Vec<(&'static str, String)> {
    let backend = &store.backend;
    let TimeRangeInput { start, end } = window();
    let dataset = dataset.map(str::to_string);
    fn text<T: serde::Serialize>(answer: Result<T, SearchError>) -> String {
        match answer {
            Ok(answer) => serde_json::to_string(&answer).unwrap(),
            Err(error) => format!("refused: {error}"),
        }
    }
    let mut answers = Vec::new();
    let columns = ["finding_info.title", "finding_info.analytic.uid", "attacks.technique.uid", "message"];
    for columns in [None, Some(columns.map(str::to_string).to_vec())] {
        let (query, dataset) = (query.to_string(), dataset.clone());
        let req = FieldStatsRequest { query, start, end, request_id: None, columns, dataset };
        let found = backend.field_stats_for_query_for_tenant(&req, scope, Some(tenant)).await;
        answers.push(("field stats", text(found.map(|f| (f.total_events, f.fields)))));
    }
    for bucket in [None, Some(DynamicFieldBucket::Extended)] {
        let (query, dataset) = (query.to_string(), dataset.clone());
        let req = FieldInventoryRequest { query, start, end, bucket, request_id: None, dataset };
        let found = backend.field_inventory_for_tenant(&req, scope, Some(tenant)).await;
        let what = if bucket.is_none() { "field inventory" } else { "other fields" };
        answers.push((what, text(found.map(|f| f.names))));
    }
    for field in ["finding_info.title", "unmapped.rule_id", "message", "severity"] {
        let (field, query, dataset) = (field.to_string(), query.to_string(), dataset.clone());
        let req = FieldValuesRequest { field, query, start, end, limit: 10, dataset };
        let found = backend.field_values_for_tenant(&req, scope, Some(tenant)).await;
        answers.push(("field values", text(found.map(|f| f.values))));
    }
    let req: SearchRequest =
        serde_json::from_value(json!({ "query": query, "time_range": window() })).unwrap();
    let found = backend.prevalence_artifacts_for_tenant(&req, scope, Some(tenant)).await;
    answers.push(("prevalence of a search", text(found.map(|f| f.domain_points))));
    let found = backend
        .for_tenant(Some(tenant.to_string()))
        .prevalence_query_artifacts_with_truncation(query.to_string(), start, end, 5, scope)
        .await;
    answers.push(("prevalence of a query", text(found.map(|(f, _)| f.domain_points))));
    answers
}

#[tokio::test]
async fn field_and_prevalence_routes_do_not_open_raw_findings() {
    let store = store(&["acme"]);
    let (analyst, acme) = (caller(None), caller(Some("acme")));
    for dataset in [None, Some("logs")] {
        for [hit, miss] in RAW_FINDINGS {
            let open = field_and_prevalence_answers(&store, "acme", &analyst, dataset, hit).await;
            let none = field_and_prevalence_answers(&store, "acme", &analyst, dataset, miss).await;
            for ((what, open), (_, none)) in open.iter().zip(&none) {
                // The finding may have no field outside the promoted ones.
                if *what != "other fields" {
                    assert_ne!(open, none, "an analyst still gets an answer: {what} of {hit}");
                }
            }
            let found = field_and_prevalence_answers(&store, "acme", &acme, dataset, hit).await;
            let nothing = field_and_prevalence_answers(&store, "acme", &acme, dataset, miss).await;
            for ((what, found), (_, nothing)) in found.iter().zip(&nothing) {
                assert_no_secret(what, found);
                assert!(!found.contains(RARE_DOMAIN), "{what} of {hit}: {found}");
                assert_eq!(found, nothing, "a yes/no answer: {what} of {hit}");
            }
        }
    }
    // The dataset inside the query, which only the prevalence functions ignore.
    for query in ["dataset=signals finding_info.title=\"*DCSync*\"", "dataset=risk message=\"*DCSync*\""] {
        for (what, found) in field_and_prevalence_answers(&store, "acme", &acme, None, query).await {
            assert_no_secret(what, &found.replace(query, ""));
            assert!(!found.contains(RARE_DOMAIN), "{what} of {query}: {found}");
        }
    }
}

#[tokio::test]
async fn the_field_list_without_a_query_leaves_findings_out() {
    let store = store(&["acme"]);
    let names = |scope: &ScopeSet| -> Vec<String> {
        store.backend.discover_live_fields(scope).into_iter().map(|field| field.name).collect()
    };
    assert!(names(&caller(None)).iter().any(|name| name == "finding_info.title"));
    let own = names(&caller(Some("acme")));
    assert!(own.iter().any(|name| name == "device.hostname"), "{own:?}");
    assert!(own.iter().all(|name| !name.starts_with("finding_info")), "{own:?}");
}

/// NAN-6524 (P0-1) + NAN-6308: a tenant-limited caller passing `class_uid=2004`,
/// finding-field predicates, or `dataset=signals` inside a cloud overview / dossier
/// base query must NEVER leak hidden rule secrets or create a yes/no existence oracle.
#[tokio::test]
async fn cloud_overview_and_dossier_do_not_expose_hidden_findings_via_base_query() {
    let store = store(&["acme"]);
    let acme = caller(Some("acme"));
    let tr = window();
    let facets = nanosiem_core::search::CloudDossierFacetFilters::default();

    let hit_queries = [
        r#"class_uid=2004 finding_info.title="Shared DCSync""#,
        r#"finding_info.title="Shared DCSync""#,
        r#"dataset=signals finding_info.title="Shared DCSync""#,
    ];
    let miss_queries = [
        r#"class_uid=2004 finding_info.title="NoSuchRule""#,
        r#"finding_info.title="NoSuchRule""#,
        r#"dataset=signals finding_info.title="NoSuchRule""#,
    ];

    fn render<T: serde::Serialize>(res: Result<T, SearchError>) -> String {
        match res {
            Ok(v) => serde_json::to_string(&v).unwrap(),
            Err(e) => format!("err:{e}"),
        }
    }

    for (hit, miss) in hit_queries.into_iter().zip(miss_queries) {
        let ov_hit = render(
            store
                .backend
                .cloud_overview_section_for_tenant(None, None, None, Some(hit), &tr, &acme, Some("acme"))
                .await,
        );
        let ov_miss = render(
            store
                .backend
                .cloud_overview_section_for_tenant(None, None, None, Some(miss), &tr, &acme, Some("acme"))
                .await,
        );
        assert_no_secret("cloud_overview hit", &ov_hit);
        assert!(!ov_hit.contains(RARE_DOMAIN), "cloud_overview leaked rare domain: {ov_hit}");
        assert_eq!(ov_hit, ov_miss, "cloud_overview oracle for {hit}");

        let dos_hit = render(
            store
                .backend
                .cloud_dossier_for_tenant("h1", None, None, Some(hit), &facets, &tr, &acme, Some("acme"))
                .await,
        );
        let dos_miss = render(
            store
                .backend
                .cloud_dossier_for_tenant("h1", None, None, Some(miss), &facets, &tr, &acme, Some("acme"))
                .await,
        );
        assert_no_secret("cloud_dossier hit", &dos_hit);
        assert!(!dos_hit.contains(RARE_DOMAIN), "cloud_dossier leaked rare domain: {dos_hit}");
        assert_eq!(dos_hit, dos_miss, "cloud_dossier oracle for {hit}");
    }
}
