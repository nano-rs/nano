// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6180: where `source_router` sends an event, checked from the rendered
//! tree alone.
//!
//! The oracle is the parser set (who claims a `source_type`), never the
//! router's own shape, so the same assertions hold however the routes are laid
//! out: every event reaches exactly one place, exactly once. A route that is
//! missing drops or raw-stores acknowledged events; one that is doubled stores
//! them twice.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use vrl::compiler::runtime::Runtime;
use vrl::compiler::state::RuntimeState;
use vrl::compiler::{Program, TargetValue, TimeZone};

use super::VectorConfigManager;
use crate::parsers::types::Parser;

pub(super) fn parser(name: &str, source_type: &str, keys: &[&str]) -> Parser {
    let mut id = [0u8; 16];
    for (i, b) in name.bytes().enumerate() {
        id[i % 16] = id[i % 16].wrapping_mul(31).wrapping_add(b);
    }
    let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    Parser {
        activation_parked: false,
        id: uuid::Uuid::from_bytes(id),
        name: name.into(),
        description: None,
        source_type: source_type.into(),
        parser_vrl: ".class_uid = 0".into(),
        output_fields: None,
        feed_id: None,
        dispatch_source_config_id: None,
        dispatch_route_name: None,
        namespace: "default".into(),
        enabled: true,
        validated: true,
        validation_error: None,
        timezone: "UTC".into(),
        match_values: (!keys.is_empty()).then(|| keys.iter().map(|k| k.to_string()).collect()),
        sampling_ratio: None,
        sampling_exclude_condition: None,
        extension_vrl: None,
        extension_enabled: false,
        category: None,
        vendor: None,
        product: None,
        kind: "log".into(),
        enrich_kind: None,
        enrich_source: None,
        target_table: None,
        normalize_vrl: None,
        created_at: at,
        updated_at: at,
    }
}

/// Every shipped parser's name and claimed source types, without its VRL. A
/// deploy refuses two parsers that claim one source type, so a later claimant
/// of a taken key is left out. The set lists every key any of them claims.
pub(super) fn shipped() -> (Vec<Parser>, BTreeSet<String>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../deploy/parsers-ocsf");
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("deploy/parsers-ocsf")
        .flatten()
        .map(|e| e.path().join("parser.yaml"))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    assert!(files.len() >= 60, "only {} shipped parsers found", files.len());
    let (mut out, mut taken, mut every) = (Vec::<Parser>::new(), BTreeSet::new(), BTreeSet::new());
    for file in files {
        let yaml = crate::parser_repository::parse_parser_yaml(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let keys = yaml.match_values.clone().unwrap_or_default();
        let candidate = parser(&yaml.name, "http", &keys.iter().map(String::as_str).collect::<Vec<_>>());
        let claims = VectorConfigManager::parser_source_types(&candidate);
        every.extend(claims.iter().cloned());
        let name_taken = out
            .iter()
            .any(|p| VectorConfigManager::safe_name(&p.name) == VectorConfigManager::safe_name(&candidate.name));
        if !name_taken && !claims.iter().any(|k| taken.contains(k)) {
            taken.extend(claims);
            out.push(candidate);
        }
    }
    (out, every)
}

/// The rendered parser tree, reduced to what decides where an event goes.
struct Tree {
    /// Route transforms: every `(route name, condition)`.
    routers: BTreeMap<String, Vec<(String, Program)>>,
    /// Input reference -> the `(file, component)`s that read it.
    readers: BTreeMap<String, Vec<(String, String)>>,
    runtime: RefCell<Runtime>,
}

impl Tree {
    async fn render(parsers: &[Parser]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let manager = VectorConfigManager::new(dir.path());
        manager.stage_parsers(parsers).await.expect("stage");
        manager.promote_staged().await.expect("promote");
        let mut tree = Tree {
            routers: BTreeMap::new(),
            readers: BTreeMap::new(),
            runtime: RefCell::new(Runtime::new(RuntimeState::default())),
        };
        for entry in std::fs::read_dir(manager.parsers_dir()).unwrap().flatten() {
            let file = entry.file_name().to_string_lossy().to_string();
            if !file.ends_with(".toml") {
                continue;
            }
            let raw = std::fs::read_to_string(entry.path()).unwrap();
            let doc: toml::Table =
                toml::from_str(&nanosiem_core::vector_env::substitute_like_vector(&raw)).unwrap();
            for section in ["transforms", "sinks"] {
                for (id, def) in doc.get(section).and_then(|t| t.as_table()).into_iter().flatten() {
                    for input in def["inputs"].as_array().into_iter().flatten().filter_map(|i| i.as_str()) {
                        tree.readers.entry(input.into()).or_default().push((file.clone(), id.clone()));
                    }
                    if id.starts_with("source_router") {
                        let routes = def["route"].as_table().unwrap().iter().map(|(name, cond)| {
                            let cond = cond.as_str().unwrap();
                            let program = vrl::compiler::compile(cond, &vrl::stdlib::all())
                                .unwrap_or_else(|d| panic!("{id}.{name}: {d:?}\n{cond}"))
                                .program;
                            (name.clone(), program)
                        });
                        tree.routers.insert(id.clone(), routes.collect());
                    }
                }
            }
        }
        // Every router output is read, and every router input a parser names exists.
        for (id, routes) in &tree.routers {
            for (route, _) in routes.iter().filter(|(route, _)| !route.ends_with("-token_bound")) {
                assert!(tree.readers.contains_key(&format!("{id}.{route}")), "nothing reads {id}.{route}");
            }
        }
        for input in tree.readers.keys().filter(|i| i.starts_with("source_router")) {
            let (id, route) = input.split_once('.').expect("a route output");
            assert!(
                tree.routers.get(id).is_some_and(|r| r.iter().any(|(name, _)| name == route)),
                "{input} is read but never emitted"
            );
        }
        tree
    }

    /// The files whose components receive `event`, one entry per delivery.
    fn deliver(&self, event: &Value, metadata: &Value) -> Vec<String> {
        let (mut queue, mut out) = (vec!["source_router".to_string()], Vec::new());
        while let Some(router) = queue.pop() {
            for (route, condition) in &self.routers[&router] {
                let mut target = TargetValue {
                    value: vrl::value::Value::from(event.clone()),
                    metadata: vrl::value::Value::from(metadata.clone()),
                    secrets: vrl::value::Secrets::new(),
                };
                let mut runtime = self.runtime.borrow_mut();
                let hit = runtime.resolve(&mut target, condition, &TimeZone::Local);
                runtime.clear();
                if !matches!(hit, Ok(vrl::value::Value::Boolean(true))) {
                    continue;
                }
                for (file, reader) in self.readers.get(&format!("{router}.{route}")).into_iter().flatten() {
                    if self.routers.contains_key(reader) {
                        queue.push(reader.clone());
                    } else if reader != "placeholder_combiner" {
                        // `placeholder_combiner` is a `false` filter on `generic`.
                        out.push(file.clone());
                    }
                }
            }
        }
        out.sort();
        out
    }
}

const RAW: &str = "_pipeline.toml";

fn file_of(parser: &Parser) -> String {
    format!("{}.toml", VectorConfigManager::safe_name(&parser.name))
}

/// Every known `source_type`, spelled right and wrong, for one parser set.
async fn assert_parity(parsers: &[Parser], known: &BTreeSet<String>) {
    let tree = Tree::render(parsers).await;
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for p in parsers.iter().filter(|p| p.enabled && !p.source_type.starts_with("splunk")) {
        for key in VectorConfigManager::parser_source_types(p) {
            assert!(owner.insert(key.clone(), file_of(p)).is_none(), "{key} claimed twice");
        }
    }
    let n = parsers.len();
    let expect = |source_type: &str| vec![owner.get(source_type).cloned().unwrap_or_else(|| RAW.into())];
    let unbound = json!({});
    for key in known.iter().chain(owner.keys()) {
        for spelling in [key.clone(), key.to_uppercase(), format!(" {key}"), format!("{key}x"), key.chars().skip(1).collect()] {
            let event = json!({ "source_type": spelling, "message": "m" });
            assert_eq!(tree.deliver(&event, &unbound), expect(&spelling), "{spelling:?} with {n} parsers");
        }
        // Not the string itself, so no parser claims it.
        let event = json!({ "source_type": [key], "message": "m" });
        assert_eq!(tree.deliver(&event, &unbound), vec![RAW], "[{key:?}] with {n} parsers");
    }
    for odd in [json!(null), json!(""), json!("unknown"), json!(42), json!(1.5), json!(true), json!({"a": 1}), json!([]), json!("a\"b'c\\")] {
        let event = json!({ "source_type": odd, "message": "m" });
        assert_eq!(tree.deliver(&event, &unbound), vec![RAW], "{odd} with {n} parsers");
    }
    assert_eq!(tree.deliver(&json!({ "message": "m" }), &unbound), vec![RAW], "missing source_type, {n} parsers");
    // NAN-1124: push-enrichment records never enter the logs pipeline.
    for enrich in ["nano_enrich", "nano_enrich_users", "NANO_Enrich_x"] {
        let event = json!({ "source_type": enrich, "message": "m" });
        assert!(tree.deliver(&event, &unbound).is_empty(), "{enrich} reached the logs lane");
    }
}

#[tokio::test]
async fn every_known_source_type_reaches_its_parser_exactly_once() {
    let (all, known) = shipped();
    // Around every size where the layout could change, and the full set.
    let sizes: BTreeSet<usize> = [1, 2, 15, 16, 17, 32, 33, all.len()].into_iter().collect();
    for n in sizes {
        assert_parity(&all[..n], &known).await;
    }
}

#[tokio::test]
async fn names_and_values_that_need_escaping_route_the_same() {
    let (mut all, known) = shipped();
    all.push(parser("Weird (Name) – 1", "http", &["it's", "a\"b", "back\\slash", "dollar$${X}", "ünï"]));
    all.push(parser("no_match_values", "routed", &[]));
    all.push(parser("unknown label", "apache_error_like", &["custom.type"]));
    let mut disabled = parser("switched_off", "http", &["switched_off"]);
    disabled.enabled = false;
    all.push(disabled);
    assert_parity(&all, &known).await;
    assert_parity(&all[all.len() - 4..], &known).await;
}

/// NAN-5071: a source-bound HEC token on the HTTP lane reaches the HEC parser
/// once, and a declared (unbound) HEC type still falls to `generic`.
#[tokio::test]
async fn token_bound_events_reach_the_hec_parser_exactly_once() {
    let (all, _) = shipped();
    for n in [3, 15, 16, all.len()] {
        let mut set = all[..n].to_vec();
        set.push(parser("asa_hec", "splunk_hec", &["asa_hec", "shared_key"]));
        set.push(parser("routed_shared", "http", &["shared_key"]));
        let tree = Tree::render(&set).await;
        let to = |source_type: &str, credential: &str| {
            tree.deliver(
                &json!({ "source_type": source_type, "message": "m" }),
                &json!({ "nano_credential_name": credential }),
            )
        };
        assert_eq!(to("asa_hec", "asa_hec"), vec!["asa_hec.toml"], "{n}");
        assert_eq!(to("asa_hec", "*"), vec![RAW], "{n}");
        assert_eq!(to("asa_hec", ""), vec![RAW], "{n}");
        assert_eq!(to("shared_key", "shared_key"), vec!["routed_shared.toml"], "{n}: never doubled");
        let first = VectorConfigManager::parser_source_types(&set[0])[0].clone();
        assert_eq!(to(&first, &first), vec![file_of(&set[0])], "{n}");
    }
}

/// NAN-6180: from 16 parsers on, no router evaluates a route per parser.
#[tokio::test]
async fn the_two_level_router_bounds_the_conditions_an_event_costs() {
    let (all, _) = shipped();
    let conditions = |tree: &Tree| tree.routers.values().map(Vec::len).max().unwrap();
    let flat = Tree::render(&all[..15]).await;
    assert_eq!((flat.routers.len(), conditions(&flat)), (1, 16));
    let bucketed = Tree::render(&all).await;
    assert!(bucketed.routers.len() > 2, "{:?}", bucketed.routers.keys());
    assert!(conditions(&bucketed) <= all.len() / 3, "{} parsers", all.len());
}
