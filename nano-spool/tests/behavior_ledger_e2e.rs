// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end integration tests for Continuous Behavior Ledger (`OCSFBHL1` + `OCSFBHD1`),
//! internal HTTP endpoints (`/internal/baseline/{entity,routes,learn-only}`),
//! `DistributedCompactorGc` native `deviations` `.seg` publication, `dataset="logs"` vs
//! `dataset="deviations"` isolation, denied-source zero-leakage, and GDPR Art. 17 zero-residue
//! across `.bhl`, string arena, AND `deviations` `.seg` segments!

use axum::http::StatusCode;
use nano_budget::RuntimeResourceBudget;
use nano_spool::ingest::registry::ParserRegistry;
use nano_spool::ingest::server::{build_router_with_config, IngestServerConfig};
use nano_spool::storage::behavior_ledger::{
    behavior_delta_object_key, build_behavior_delta_from_records, deterministic_source_type_id,
    encode_behavior_delta_zstd, entity_hash, BehaviorLedgerConfig, BehaviorLedgerDiskIndex,
    BehaviorLedgerHandle, BehaviorRelation, DeviationRecord, BEHAVIOR_LEDGER_FILE_NAME,
    DEVIATION_CLASS_UID,
};
use nano_spool::storage::catalog::{
    CatalogFilter, CompactorGcConfig, DistributedCompactorGc, InMemorySegmentCatalog,
    NvmeLruCache, SegmentCatalog,
};
use nano_spool::storage::live_store::{
    GdprErasureMode, GdprErasureRule, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry,
    TIER_L1,
};
use nano_spool::storage::multivm::StatelessSearchNode;
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::reader::SegmentReader;
use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope, MS_PER_DAY};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

fn mk_rec(
    class_uid: u32,
    source_type: &str,
    ts: i64,
    payload: Value,
    seq: u64,
) -> OcsfRecord {
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seq),
        event_time_ms: ts,
        ingest_time_ms: ts + 500,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: deterministic_source_type_id(source_type),
        source_type: source_type.to_string(),
        payload,
        wire_bytes: 256,
        matched_rule_ids: Vec::new(),
    }
}

#[tokio::test]
async fn internal_baseline_http_endpoints_auth_learn_only_and_denied_source_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger = Arc::new(
        BehaviorLedgerHandle::open_or_create(
            tmp.path(),
            BehaviorLedgerConfig {
                budget: RuntimeResourceBudget::for_testing(6 * nano_budget::GIB, 4)
                    .behavior_ledger_budget(),
                ..Default::default()
            },
        )
        .unwrap(),
    );

    let mut cfg = IngestServerConfig::default();
    cfg.internal_control_token = Some("top-secret-internal-token".to_string());
    cfg.allow_unauthenticated_internal = false;
    cfg.behavior_ledger = Some(Arc::clone(&ledger));
    let router = build_router_with_config(Arc::new(ParserRegistry::new()), None, cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Fail-closed auth check (missing token -> 401 Unauthorized!).
    let unauth_resp = client
        .get(format!("{base}/internal/baseline/entity?tenant=t1&subject=alice"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unauth_resp.status(),
        StatusCode::UNAUTHORIZED,
        "internal baseline endpoints must fail closed without scoped token"
    );

    // 2. POST /internal/baseline/learn-only with 4 days of public_src + secret_src history (35d old
    //    backfill bypassed safely by learn_only = true, 0 .seg written, 0 deviations emitted!).
    let old_base = chrono::Utc::now().timestamp_millis() - 35 * MS_PER_DAY;
    let mut records = Vec::new();
    for d in 0..4i64 {
        let ts = old_base + d * MS_PER_DAY;
        records.push(json!({
            "class_uid": 3002,
            "time": ts,
            "metadata": {"log_source": "public_src"},
            "user": {"name": "alice"},
            "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 100}},
            "status_id": 1
        }));
        records.push(json!({
            "class_uid": 3002,
            "time": ts + 1_000,
            "metadata": {"log_source": "secret_src"},
            "user": {"name": "alice"},
            "src_endpoint": {"ip": "203.0.113.9", "autonomous_system": {"number": 99999}},
            "status_id": 1
        }));
        records.push(json!({
            "class_uid": 4002,
            "time": ts + 2_000,
            "metadata": {"log_source": "public_src"},
            "http_request": {"http_method": "GET", "url": {"hostname": "api.nano.test", "path": format!("/v1/orders/{}", 1000 + d)}},
            "http_response": {"code": 200, "length": 512, "content_type": "application/json"},
            "src_endpoint": {"ip": format!("198.51.{}.1", 10 + d)}
        }));
        records.push(json!({
            "class_uid": 4002,
            "time": ts + 3_000,
            "metadata": {"log_source": "secret_src"},
            "http_request": {"http_method": "GET", "url": {"hostname": "api.nano.test", "path": format!("/v1/secret-payroll/{}", 2000 + d)}},
            "http_response": {"code": 200, "length": 512, "content_type": "application/json"},
            "src_endpoint": {"ip": format!("203.0.113.{}", 10 + d)}
        }));
    }

    let learn_body = json!({
        "tenant_id": "t1",
        "batch_id": "warmup-batch-1",
        "records": records,
    });
    let learn_resp = client
        .post(format!("{base}/internal/baseline/learn-only"))
        .header("x-nano-internal-token", "top-secret-internal-token")
        .json(&learn_body)
        .send()
        .await
        .unwrap();
    assert_eq!(learn_resp.status(), StatusCode::OK);
    let learn_json: Value = learn_resp.json().await.unwrap();
    assert_eq!(learn_json["accepted_records"], json!(16));
    assert_eq!(learn_json["deviations_emitted"], json!(0));
    assert_eq!(learn_json["segments_written"], json!(0));

    // Verify zero `.seg` files created on disk by learn-only!
    let seg_files = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("seg"))
        .count();
    assert_eq!(seg_files, 0, "learn-only must create 0 .seg files on disk");

    // 3. GET /internal/baseline/entity with denied_sources=secret_src -> ZERO secret_src leakage!
    let ent_resp = client
        .get(format!(
            "{base}/internal/baseline/entity?tenant=t1&subject=alice&denied_sources=secret_src"
        ))
        .header("x-nano-internal-token", "top-secret-internal-token")
        .send()
        .await
        .unwrap();
    assert_eq!(ent_resp.status(), StatusCode::OK);
    let ent_json: Value = ent_resp.json().await.unwrap();
    assert_eq!(ent_json["coverage"], json!("warming"));
    let behaviors = ent_json["normal_behaviors"].as_array().unwrap();
    assert!(behaviors.iter().any(|b| b["object"] == json!("as100")));
    assert!(
        !behaviors.iter().any(|b| b["object"] == json!("as99999")),
        "secret_src ASN must never appear when denied_sources=secret_src!"
    );

    // 4. GET /internal/baseline/routes with denied_sources=secret_src -> ZERO secret_src routes!
    let routes_resp = client
        .get(format!(
            "{base}/internal/baseline/routes?tenant=t1&host=api.nano.test&denied_sources=secret_src"
        ))
        .header("x-nano-internal-token", "top-secret-internal-token")
        .send()
        .await
        .unwrap();
    assert_eq!(routes_resp.status(), StatusCode::OK);
    let routes_json: Value = routes_resp.json().await.unwrap();
    let routes = routes_json["routes"].as_array().unwrap();
    assert!(routes
        .iter()
        .any(|r| r["route_template"] == json!("/v1/orders/<INT>")));
    assert!(
        !routes
            .iter()
            .any(|r| r["route_template"].as_str().unwrap_or("").contains("secret-payroll")),
        "secret_src route must never appear when denied_sources=secret_src!"
    );

    server.abort();
}

#[tokio::test]
async fn compactor_folds_bhd_emits_deviations_seg_and_stateless_search_isolates_datasets() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let budget = RuntimeResourceBudget::for_testing(6 * nano_budget::GIB, 4).behavior_ledger_budget();
    let base_ts = 1_735_000_000_000i64;

    // Seed a raw log segment (`class_uid = 6003`) AND persist its `OCSFBHD1` delta to ObjectStore!
    let raw_rec = mk_rec(
        6003,
        "aws_cloudtrail",
        base_ts,
        json!({
            "class_uid": 6003,
            "time": base_ts,
            "actor": {"user": {"uid": "arn:aws:iam::111122223333:user/alice"}},
            "api": {"operation": "AttachRolePolicy", "service": {"name": "iam"}},
            "status_id": 1
        }),
        1,
    );
    let seg_key = "enclave1/segments/d=20080/c=6003/seg_raw_1.seg";
    let (seg_bytes, seg_meta, _prev, bhd) = SegmentWriter::write_to_vec_with_sidecars(
        vec![raw_rec],
        WriterConfig {
            segment_id: "seg_raw_1".to_string(),
            tenant_id: "t1".to_string(),
            logical_path: Some(seg_key.to_string()),
            ..Default::default()
        },
        budget,
        0,
    )
    .unwrap();
    store.put(seg_key, &seg_bytes).unwrap();
    catalog
        .register_segment(nano_spool::storage::catalog::CatalogSegmentRecord {
            segment_id: "seg_raw_1".to_string(),
            node_id: "node-1".to_string(),
            object_key: seg_key.to_string(),
            object_uri: format!("mem://{seg_key}"),
            format: nano_spool::storage::catalog::SegmentFormat::Seg,
            sha256: nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes)),
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: seg_meta.min_event_time_ms,
            max_event_time_ms: seg_meta.max_event_time_ms,
            row_count: seg_meta.row_count,
            bytes: seg_bytes.len() as u64,
            raw_wire_bytes: seg_meta.raw_wire_bytes,
            source_type_ids: seg_meta.source_type_ids,
            source_type_names: seg_meta.source_type_names,
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["t1".to_string()],
            tier: nano_spool::storage::catalog::CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: base_ts,
            tombstoned_at_ms: None,
            flush_id: None,
        })
        .await
        .unwrap();

    // Persist `OCSFBHD1` behavioral delta before WAL ack!
    let bhd_key = behavior_delta_object_key("enclave1", 0, "seg_raw_1");
    store
        .put(&bhd_key, &encode_behavior_delta_zstd(&bhd).unwrap())
        .unwrap();

    // Run one compactor cycle (same `DistributedCompactorGc` used by `--embedded-compactor`!).
    let mut comp_cfg = CompactorGcConfig::new("comp-1", tmp.path().join("scratch"));
    comp_cfg.object_prefix = "enclave1/segments".to_string();
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_budget = budget;
    comp_cfg.behavior_ledger_publish_min_interval_secs = 60;
    let compactor = DistributedCompactorGc::new(comp_cfg, Arc::clone(&catalog), Arc::clone(&store));
    let rep = compactor.run_cycle(base_ts + 10_000).await.unwrap();
    assert_eq!(rep.behavior_deltas_folded, 1);
    assert!(rep.behavior_deviations_emitted >= 1);
    assert_eq!(rep.behavior_ledger_checkpoints_uploaded, 1);

    // Rate limit check: second cycle 10s later must NOT upload another checkpoint (<= 1 PUT/min)!
    let rep2 = compactor.run_cycle(base_ts + 20_000).await.unwrap();
    assert_eq!(rep2.behavior_ledger_checkpoints_uploaded, 0);

    // StatelessSearchNode dataset isolation check: `logs` excludes 2099; `deviations` returns ONLY 2099!
    let nvme_cache = Arc::new(NvmeLruCache::open(tmp.path().join("nvme_cache"), 64 * 1024 * 1024).unwrap());
    let search_node = StatelessSearchNode::new(
        "search-1",
        Arc::clone(&catalog),
        Arc::clone(&store),
        nvme_cache,
    );
    let rbac = RbacScope::from_untrusted_request(Some("t1"), None, Vec::new()).unwrap();
    let logs_res = search_node
        .query_npl_with_dataset("*", &CatalogFilter::default(), &rbac, Some("logs"))
        .await
        .unwrap();
    assert_eq!(logs_res.rows.len(), 1);
    assert_eq!(logs_res.rows[0]["class_uid"], json!(6003));

    // Piped nPL queries must preserve pipe stages outside the injected dataset filter!
    let piped_logs = search_node
        .query_npl_with_dataset(
            "class_uid=6003 | stats count() as c",
            &CatalogFilter::default(),
            &rbac,
            Some("logs"),
        )
        .await
        .unwrap();
    assert_eq!(piped_logs.rows.len(), 1);

    let dev_res = search_node
        .query_npl_with_dataset("*", &CatalogFilter::default(), &rbac, Some("deviations"))
        .await
        .unwrap();
    assert!(!dev_res.rows.is_empty());
    assert!(dev_res
        .rows
        .iter()
        .all(|r| r["class_uid"] == json!(DEVIATION_CLASS_UID)));

    let piped_devs = search_node
        .query_npl_with_dataset(
            "* | stats count() as c",
            &CatalogFilter::default(),
            &rbac,
            Some("deviations"),
        )
        .await
        .unwrap();
    assert_eq!(piped_devs.rows.len(), 1);

    // Denied source on `deviations` returns 0 rows!
    let denied_src_id = deterministic_source_type_id("aws_cloudtrail");
    let denied_rbac =
        RbacScope::from_untrusted_request(Some("t1"), None, vec![denied_src_id]).unwrap();
    let denied_dev_res = search_node
        .query_npl_with_dataset("*", &CatalogFilter::default(), &denied_rbac, Some("deviations"))
        .await
        .unwrap();
    assert_eq!(denied_dev_res.rows.len(), 0);
}

#[test]
fn gdpr_art17_zero_residue_across_bhl_string_arena_and_deviations_seg() {
    let tmp = tempfile::tempdir().unwrap();
    let ts = 1_735_000_000_000i64;
    let budget = RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();

    // 1. Seed ManifestCoordinator + native `deviations` `.seg` segment containing victim + survivor!
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let victim_dev = DeviationRecord {
        tenant_id: "tenant-gdpr".to_string(),
        event_time_ms: ts,
        ingest_time_ms: ts + 500,
        relation: BehaviorRelation::CloudPrivilegedOp,
        subject: "erased.user@eu.example".to_string(),
        subject_display: None,
        object: "iam:attachrolepolicy".to_string(),
        observed: 1.0,
        expected: 0.01,
        peer_expected: 0.01,
        surprise_bits: 7.0,
        active_days: 4,
        coverage: "warming".to_string(),
        baseline_version: 1,
        shadow: false,
        origin_source_type: "aws_cloudtrail".to_string(),
        parser_quarantined: false,
        fast_lane_ewma: 0.0,
        lexical_perplexity_bits: 0.0,
        privileged_budget_30d: 1,
        exemplar_event_uids: vec!["uid-v1".to_string()],
        src_ip: None,
        device_hostname: None,
        source_segment_id: None,
        custom_relation_name: None,
        custom_family: None,
        custom_privileged: None,
        definition_id: None,
        definition_version: None,
    }
    .to_ocsf_record(1, 1);
    let survivor_dev = DeviationRecord {
        tenant_id: "tenant-gdpr".to_string(),
        event_time_ms: ts + 1_000,
        ingest_time_ms: ts + 1_500,
        relation: BehaviorRelation::CloudPrivilegedOp,
        subject: "kept.user@eu.example".to_string(),
        subject_display: None,
        object: "iam:attachrolepolicy".to_string(),
        observed: 1.0,
        expected: 0.01,
        peer_expected: 0.01,
        surprise_bits: 7.0,
        active_days: 4,
        coverage: "warming".to_string(),
        baseline_version: 1,
        shadow: false,
        origin_source_type: "aws_cloudtrail".to_string(),
        parser_quarantined: false,
        fast_lane_ewma: 0.0,
        lexical_perplexity_bits: 0.0,
        privileged_budget_30d: 1,
        exemplar_event_uids: vec!["uid-k1".to_string()],
        src_ip: None,
        device_hostname: None,
        source_segment_id: None,
        custom_relation_name: None,
        custom_family: None,
        custom_privileged: None,
        definition_id: None,
        definition_version: None,
    }
    .to_ocsf_record(1, 2);

    let seg_file = "gdpr_deviations_seg.seg".to_string();
    let seg_path = tmp.path().join(&seg_file);
    let meta = SegmentWriter::write_to_file(
        &seg_path,
        vec![victim_dev, survivor_dev],
        WriterConfig {
            segment_id: "gdpr_deviations_seg".to_string(),
            tenant_id: "tenant-gdpr".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(ManifestSegmentEntry::from_meta(&meta, seg_file, TIER_L1), None)
        .unwrap();

    // 2. Seed BehaviorLedger in the SAME `data_dir` with victim + survivor!
    let ledger = BehaviorLedgerHandle::open_or_create(
        tmp.path(),
        BehaviorLedgerConfig {
            budget,
            ..Default::default()
        },
    )
    .unwrap();
    let delta = build_behavior_delta_from_records(
        "seg-eu-1",
        "tenant-gdpr",
        &[
            mk_rec(
                3002,
                "okta",
                ts,
                json!({
                    "class_uid": 3002,
                    "user": {"name": "erased.user@eu.example"},
                    "src_endpoint": {"ip": "198.51.100.44", "autonomous_system": {"number": 15169}},
                    "status_id": 1
                }),
                10,
            ),
            mk_rec(
                3002,
                "okta",
                ts + 1_000,
                json!({
                    "class_uid": 3002,
                    "user": {"name": "kept.user@eu.example"},
                    "src_endpoint": {"ip": "198.51.100.55", "autonomous_system": {"number": 15169}},
                    "status_id": 1
                }),
                11,
            ),
        ],
        budget,
        0,
        false,
    );
    ledger.fold_delta(&delta).unwrap();
    ledger.publish_local_checkpoint(ts + 2_000).unwrap();

    // 3. Execute standard `nano-spool` GDPR Art. 17 erasure on `data_dir`!
    let rule = GdprErasureRule {
        rule_id: "eu-art17-1".to_string(),
        tenant_id: "tenant-gdpr".to_string(),
        subject_values: vec!["erased.user@eu.example".to_string()],
        subject_hashes: Vec::new(),
        subject_lengths: Vec::new(),
        subject_hash_alg: None,
        mode: GdprErasureMode::DropMatchingRows,
        created_at_ms: ts + 60_000,
    };
    let report = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &[rule], 0).unwrap();
    assert!(report.errors.is_empty(), "GDPR erasure errors: {:?}", report.errors);
    assert_eq!(report.rows_dropped, 1, "victim deviation row must be dropped from .seg");

    // 4. Verify ZERO surviving plaintext OR hash bytes in `.bhl` AND string arena!
    let bhl_path = tmp.path().join(BEHAVIOR_LEDGER_FILE_NAME);
    let raw_bhl = std::fs::read(&bhl_path).unwrap();
    assert!(
        !raw_bhl
            .windows(b"erased.user@eu.example".len())
            .any(|w| w == b"erased.user@eu.example"),
        "erased plaintext survived in .bhl!"
    );
    let erased_hash = entity_hash("erased.user@eu.example").to_be_bytes();
    assert!(
        !raw_bhl.windows(16).any(|w| w == erased_hash),
        "erased hash survived in .bhl!"
    );
    let idx = BehaviorLedgerDiskIndex::open(&bhl_path).unwrap();
    assert!(idx
        .lookup_edge_scoped(
            "tenant-gdpr",
            BehaviorRelation::AuthUserAsn,
            "kept.user@eu.example",
            "as15169",
            &HashSet::new()
        )
        .is_some());

    // 5. Verify ZERO surviving victim rows OR plaintext bytes in rewritten `deviations` `.seg`!
    let snap = coord.snapshot();
    assert_eq!(snap.segments.len(), 1);
    assert_eq!(snap.segments[0].row_count, 1, "only survivor deviation row may remain");
    let rewritten_seg_path = tmp.path().join(&snap.segments[0].file_name);
    let raw_seg = std::fs::read(&rewritten_seg_path).unwrap();
    assert!(
        !raw_seg
            .windows(b"erased.user@eu.example".len())
            .any(|w| w == b"erased.user@eu.example"),
        "erased plaintext survived in rewritten deviations .seg!"
    );
    let reader = Arc::new(SegmentReader::open_local(&rewritten_seg_path).unwrap());
    let engine = QueryEngine::new(DuckDbConfig::default());
    let rbac = RbacScope::from_untrusted_request(Some("tenant-gdpr"), None, Vec::new()).unwrap();
    let (res, _) = engine.execute_npl("*", &[reader], &rbac).unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(
        res.rows[0]
            .get("deviation.subject")
            .or_else(|| res.rows[0].get("deviation").and_then(|d| d.get("subject"))),
        Some(&json!("kept.user@eu.example"))
    );
}

/// Fault-injecting `ObjectStore` wrapper for testing P0-1, P1-1, P0-2, and P0-3 failure paths.
struct FaultObjectStore {
    inner: Arc<InMemoryObjectStore>,
    fail_head_prefix: std::sync::Mutex<Option<String>>,
    fail_get_prefix: std::sync::Mutex<Option<String>>,
    fail_put_if_match_prefix: std::sync::Mutex<Option<String>>,
}

impl FaultObjectStore {
    fn new(inner: Arc<InMemoryObjectStore>) -> Self {
        Self {
            inner,
            fail_head_prefix: std::sync::Mutex::new(None),
            fail_get_prefix: std::sync::Mutex::new(None),
            fail_put_if_match_prefix: std::sync::Mutex::new(None),
        }
    }

    fn set_fail_head(&self, prefix: Option<&str>) {
        *self.fail_head_prefix.lock().unwrap() = prefix.map(str::to_string);
    }

    fn set_fail_get(&self, prefix: Option<&str>) {
        *self.fail_get_prefix.lock().unwrap() = prefix.map(str::to_string);
    }

    fn set_fail_put_if_match(&self, prefix: Option<&str>) {
        *self.fail_put_if_match_prefix.lock().unwrap() = prefix.map(str::to_string);
    }
}

impl ObjectStore for FaultObjectStore {
    fn head(&self, key: &str) -> nano_spool::storage::Result<nano_spool::storage::object_store::ObjectMeta> {
        if let Some(ref p) = *self.fail_head_prefix.lock().unwrap() {
            if key.starts_with(p) {
                return Err(nano_spool::storage::StorageError::ObjectStore {
                    backend: "fault",
                    detail: format!("injected transient HEAD 503 on {key}"),
                });
            }
        }
        self.inner.head(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> nano_spool::storage::Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }

    fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
        if let Some(ref p) = *self.fail_get_prefix.lock().unwrap() {
            if key.starts_with(p) {
                return Err(nano_spool::storage::StorageError::ObjectStore {
                    backend: "fault",
                    detail: format!("injected transient GET 503 on {key}"),
                });
            }
        }
        self.inner.get_all(key)
    }

    fn put(&self, key: &str, data: &[u8]) -> nano_spool::storage::Result<nano_spool::storage::object_store::ObjectMeta> {
        self.inner.put(key, data)
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> nano_spool::storage::Result<nano_spool::storage::object_store::ObjectMeta> {
        if let Some(ref p) = *self.fail_put_if_match_prefix.lock().unwrap() {
            if key.starts_with(p) {
                return Err(nano_spool::storage::StorageError::ObjectStore {
                    backend: "fault",
                    detail: format!("injected transient PUT 503 on {key}"),
                });
            }
        }
        self.inner.put_if_match(key, data, expected_etag)
    }

    fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
        self.inner.delete(key)
    }

    fn list_prefix(&self, prefix: &str) -> nano_spool::storage::Result<Vec<nano_spool::storage::object_store::ObjectMeta>> {
        self.inner.list_prefix(prefix)
    }
}

#[tokio::test]
async fn p0_1_and_p1_1_uncheckpointed_bhd_retained_no_dup_2099_and_fail_before_wal_ack() {
    let tmp = tempfile::tempdir().unwrap();
    let mem_store = Arc::new(InMemoryObjectStore::new());
    let fault_store = Arc::new(FaultObjectStore::new(Arc::clone(&mem_store)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&fault_store) as Arc<dyn ObjectStore>;
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();
    let base_ts = 1_735_000_000_000i64;

    // 1. P0-1a: Uncheckpointed `.bhd` MUST NOT be deleted before checkpoint publish!
    let d1 = build_behavior_delta_from_records(
        "seg_p01_1",
        "t1",
        &[mk_rec(
            6003,
            "aws_cloudtrail",
            base_ts,
            json!({
                "class_uid": 6003,
                "actor": {"user": {"uid": "arn:aws:iam::111122223333:user/alice"}},
                "api": {"operation": "ListBuckets", "service": {"name": "s3"}},
                "status_id": 1
            }),
            1,
        )],
        budget,
        0,
        false,
    );
    let bhd1_key = behavior_delta_object_key("enclave1", 0, "seg_p01_1");
    store
        .put(&bhd1_key, &encode_behavior_delta_zstd(&d1).unwrap())
        .unwrap();

    let mut comp_cfg = CompactorGcConfig::new("comp-p01", tmp.path().join("scratch1"));
    comp_cfg.object_prefix = "enclave1/segments".to_string();
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_budget = budget;
    comp_cfg.behavior_ledger_publish_min_interval_secs = 300;
    let compactor = DistributedCompactorGc::new(comp_cfg, Arc::clone(&catalog), Arc::clone(&store));

    // Cycle 1 publishes checkpoint and deletes `seg_p01_1.bhd`.
    let r1 = compactor.run_cycle(base_ts + 1_000).await.unwrap();
    assert_eq!(r1.behavior_deltas_folded, 1);
    assert_eq!(r1.behavior_ledger_checkpoints_uploaded, 1);
    assert!(
        store.head(&bhd1_key).is_err(),
        "checkpointed delta must be deleted after publish"
    );

    // Upload `seg_p01_2.bhd` inside the 300s publish throttle window!
    let d2 = build_behavior_delta_from_records(
        "seg_p01_2",
        "t1",
        &[mk_rec(
            6003,
            "aws_cloudtrail",
            base_ts + 10_000,
            json!({
                "class_uid": 6003,
                "actor": {"user": {"uid": "arn:aws:iam::111122223333:user/alice"}},
                "api": {"operation": "AttachRolePolicy", "service": {"name": "iam"}},
                "status_id": 1
            }),
            2,
        )],
        budget,
        0,
        false,
    );
    let bhd2_key = behavior_delta_object_key("enclave1", 0, "seg_p01_2");
    store
        .put(&bhd2_key, &encode_behavior_delta_zstd(&d2).unwrap())
        .unwrap();

    // Cycle 2 folds `seg_p01_2` in RAM without publishing checkpoint (rate limited).
    let r2 = compactor.run_cycle(base_ts + 20_000).await.unwrap();
    assert_eq!(r2.behavior_deltas_folded, 1);
    assert_eq!(r2.behavior_ledger_checkpoints_uploaded, 0);
    assert!(
        store.head(&bhd2_key).is_ok(),
        "uncheckpointed .bhd must survive cycle 2!"
    );

    // Cycle 3 STILL inside throttle window -> MUST NOT prematurely delete `seg_p01_2.bhd`!
    let r3 = compactor.run_cycle(base_ts + 40_000).await.unwrap();
    assert_eq!(r3.behavior_deltas_folded, 0);
    assert_eq!(r3.behavior_ledger_checkpoints_uploaded, 0);
    assert!(
        store.head(&bhd2_key).is_ok(),
        "P0-1 regression: uncheckpointed .bhd was prematurely deleted on subsequent cycle!"
    );

    // P0-1b: Simulate compactor crash BEFORE checkpoint publish & restart fresh compactor replaying `seg_p01_2.bhd`!
    let dev_segs_before = catalog
        .list_active_segments(&CatalogFilter {
            class_uid: Some(DEVIATION_CLASS_UID),
            ..Default::default()
        })
        .await
        .unwrap()
        .len();
    assert_eq!(
        dev_segs_before, 1,
        "cycle 2 should have emitted 1 deviation .seg"
    );

    // Simulate old compactor losing its advisory lock on crash so restarted compactor takes over!
    compactor.release_leadership().await.unwrap();
    let mut comp_cfg_b = CompactorGcConfig::new("comp-p01-restarted", tmp.path().join("scratch2"));
    comp_cfg_b.object_prefix = "enclave1/segments".to_string();
    comp_cfg_b.behavior_ledger_enabled = true;
    comp_cfg_b.behavior_ledger_budget = budget;
    comp_cfg_b.behavior_ledger_publish_min_interval_secs = 300;
    let compactor_b =
        DistributedCompactorGc::new(comp_cfg_b, Arc::clone(&catalog), Arc::clone(&store));
    // Replays `seg_p01_2.bhd` from old checkpoint, publishes checkpoint, and deletes `seg_p01_2.bhd`!
    let rb = compactor_b.run_cycle(base_ts + 400_000).await.unwrap();
    assert_eq!(rb.behavior_ledger_checkpoints_uploaded, 1);
    assert!(
        store.head(&bhd2_key).is_err(),
        "delta must be deleted once checkpoint is published"
    );
    let dev_segs_after = catalog
        .list_active_segments(&CatalogFilter {
            class_uid: Some(DEVIATION_CLASS_UID),
            ..Default::default()
        })
        .await
        .unwrap()
        .len();
    assert_eq!(
        dev_segs_after, 1,
        "replaying uncheckpointed .bhd after crash must NOT emit duplicate 2099 .seg!"
    );

    // 2. P1-1: Transient `.bhd` upload failure in `MultiVmIngestFlusher` MUST fail BEFORE WAL ack!
    let mut flusher_cfg =
        nano_spool::storage::multivm::MultiVmFlusherConfig::new("ingest-p11", tmp.path().join("flusher"));
    flusher_cfg.key_prefix = "enclave1/segments".to_string();
    flusher_cfg.wal_enabled = true;
    let flusher = nano_spool::storage::multivm::MultiVmIngestFlusher::open(
        flusher_cfg,
        Arc::clone(&store),
        Arc::clone(&catalog),
    )
    .unwrap();

    fault_store.set_fail_put_if_match(Some("enclave1/behavior_ledger/deltas/"));
    let rec_p11 = mk_rec(
        6003,
        "aws_cloudtrail",
        base_ts + 500_000,
        json!({
            "class_uid": 6003,
            "actor": {"user": {"uid": "arn:aws:iam::111122223333:user/dave"}},
            "api": {"operation": "CreateAccessKey", "service": {"name": "iam"}},
            "status_id": 1
        }),
        300,
    );
    let fail_rep = flusher.ingest_and_flush(vec![rec_p11]).await.unwrap();
    assert_eq!(
        fail_rep.segments_flushed, 0,
        "P1-1: segment must NOT be uploaded/acked when .bhd put_if_match fails!"
    );
    assert!(
        fail_rep.failed_queued_for_retry >= 1,
        "P1-1: transient .bhd failure must queue pending segment for retry before WAL ack"
    );
    assert!(
        store
            .list_prefix("enclave1/behavior_ledger/deltas/")
            .unwrap()
            .is_empty(),
        "no .bhd should exist while fault is active"
    );

    // Clear fault and flush again -> preserved pending delta + segment succeed cleanly!
    fault_store.set_fail_put_if_match(None);
    let ok_rep = flusher.flush_ready(true).await.unwrap();
    assert!(
        ok_rep.retries_succeeded >= 1 || ok_rep.segments_flushed >= 1,
        "retry after transient .bhd fault must upload preserved segment: {ok_rep:?}"
    );
    assert_eq!(
        store
            .list_prefix("enclave1/behavior_ledger/deltas/")
            .unwrap()
            .len(),
        1,
        "retry must persist the preserved OCSFBHD1 delta!"
    );
}

#[tokio::test]
async fn p0_2_transient_object_store_error_during_bootstrap_never_wipes_ledger() {
    let tmp = tempfile::tempdir().unwrap();
    let mem_store = Arc::new(InMemoryObjectStore::new());
    let fault_store = Arc::new(FaultObjectStore::new(Arc::clone(&mem_store)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&fault_store) as Arc<dyn ObjectStore>;
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();
    let base_ts = 1_735_000_000_000i64;

    // 1. Seed valid remote checkpoint + `.bhl` via Compactor A!
    let d1 = build_behavior_delta_from_records(
        "seg_seed_1",
        "t1",
        &[mk_rec(
            3002,
            "okta",
            base_ts,
            json!({
                "class_uid": 3002,
                "user": {"name": "alice"},
                "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 15169}},
                "status_id": 1
            }),
            1,
        )],
        budget,
        0,
        false,
    );
    let bhd1 = behavior_delta_object_key("enclave2", 0, "seg_seed_1");
    store
        .put(&bhd1, &encode_behavior_delta_zstd(&d1).unwrap())
        .unwrap();

    let mut cfg_a = CompactorGcConfig::new("comp-a", tmp.path().join("sa"));
    cfg_a.object_prefix = "enclave2/segments".to_string();
    cfg_a.behavior_ledger_enabled = true;
    cfg_a.behavior_ledger_budget = budget;
    let comp_a = DistributedCompactorGc::new(cfg_a, Arc::clone(&catalog), Arc::clone(&store));
    comp_a.run_cycle(base_ts + 1_000).await.unwrap();
    comp_a.release_leadership().await.unwrap();

    let ckpt_key = nano_spool::storage::behavior_ledger::behavior_ledger_checkpoint_object_key(
        "enclave2/segments",
    );
    let orig_ckpt_bytes = mem_store.get_all(&ckpt_key).unwrap();
    assert!(!orig_ckpt_bytes.is_empty());

    // 2. Start Compactor B while ObjectStore throws transient 503 on checkpoint HEAD/GET!
    let mut cfg_b = CompactorGcConfig::new("comp-b", tmp.path().join("sb"));
    cfg_b.object_prefix = "enclave2/segments".to_string();
    cfg_b.behavior_ledger_enabled = true;
    cfg_b.behavior_ledger_budget = budget;
    let comp_b = DistributedCompactorGc::new(cfg_b, Arc::clone(&catalog), Arc::clone(&store));

    fault_store.set_fail_head(Some(&ckpt_key));
    let rep_head = comp_b.run_cycle(base_ts + 120_000).await.unwrap();
    assert!(
        rep_head.behavior_ledger_error.is_some(),
        "P0-2: transient HEAD error during bootstrap MUST fail Phase 1e (got ok report: {rep_head:?})"
    );
    assert_eq!(rep_head.behavior_deltas_folded, 0);
    assert_eq!(rep_head.behavior_ledger_checkpoints_uploaded, 0);
    assert_eq!(
        mem_store.get_all(&ckpt_key).unwrap(),
        orig_ckpt_bytes,
        "P0-2: remote checkpoint must NOT be overwritten on transient HEAD error!"
    );

    fault_store.set_fail_head(None);
    fault_store.set_fail_get(Some(&ckpt_key));
    let rep_get = comp_b.run_cycle(base_ts + 180_000).await.unwrap();
    assert!(
        rep_get.behavior_ledger_error.is_some(),
        "P0-2: transient GET error during bootstrap MUST fail Phase 1e (got ok report: {rep_get:?})"
    );
    assert_eq!(rep_get.behavior_deltas_folded, 0);
    assert_eq!(rep_get.behavior_ledger_checkpoints_uploaded, 0);
    assert_eq!(
        mem_store.get_all(&ckpt_key).unwrap(),
        orig_ckpt_bytes,
        "P0-2: remote checkpoint must NOT be overwritten on transient GET error!"
    );

    // 3a. Corrupt BOTH checkpoint bytes AND fallback `.bhl` manifest -> MUST fail closed in Phase 1e
    //     and NEVER wipe remote checkpoint!
    fault_store.set_fail_get(None);
    let manifest_key =
        nano_spool::storage::behavior_ledger::behavior_ledger_manifest_object_key("enclave2");
    let orig_manifest_bytes = mem_store.get_all(&manifest_key).unwrap();
    mem_store.put(&ckpt_key, b"not-valid-zstd-corrupt-ckpt").unwrap();
    mem_store.put(&manifest_key, b"not-valid-bhl-manifest").unwrap();
    let rep_corrupt = comp_b.run_cycle(base_ts + 240_000).await.unwrap();
    assert!(
        rep_corrupt.behavior_ledger_error.is_some(),
        "P0-2: corrupt checkpoint + corrupt .bhl manifest during bootstrap MUST fail Phase 1e (got ok report: {rep_corrupt:?})"
    );
    assert_eq!(rep_corrupt.behavior_ledger_checkpoints_uploaded, 0);
    assert_eq!(
        mem_store.get_all(&ckpt_key).unwrap(),
        b"not-valid-zstd-corrupt-ckpt",
        "P0-2: corrupt checkpoint must NOT be silently overwritten with empty ledger!"
    );

    // 3b. Restore valid `.bhl` manifest while checkpoint stays corrupt -> P1-13 `.bhl` fallback
    //     recovers cleanly AND self-heals the corrupt remote checkpoint with alice's baseline intact!
    mem_store.put(&manifest_key, &orig_manifest_bytes).unwrap();
    let rep_bhl_fallback = comp_b.run_cycle(base_ts + 260_000).await.unwrap();
    assert!(
        rep_bhl_fallback.behavior_ledger_error.is_none(),
        "P1-13: compactor MUST recover cleanly from valid remote .bhl when checkpoint is corrupt: {rep_bhl_fallback:?}"
    );
    assert_eq!(
        rep_bhl_fallback.behavior_ledger_checkpoints_uploaded, 1,
        "P1-13: recovering from .bhl fallback should heal the corrupt remote checkpoint"
    );

    // 4. Compactor B continues cleanly after recovery, folding bob's delta with alice still intact!
    let handle_b = Arc::new(
        BehaviorLedgerHandle::open_or_create(
            tmp.path().join("hb"),
            BehaviorLedgerConfig {
                budget,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let d2 = build_behavior_delta_from_records(
        "seg_seed_2",
        "t1",
        &[mk_rec(
            3002,
            "okta",
            base_ts + 360_000,
            json!({
                "class_uid": 3002,
                "user": {"name": "bob"},
                "src_endpoint": {"ip": "198.51.100.2", "autonomous_system": {"number": 13335}},
                "status_id": 1
            }),
            2,
        )],
        budget,
        0,
        false,
    );
    store
        .put(
            &behavior_delta_object_key("enclave2", 0, "seg_seed_2"),
            &encode_behavior_delta_zstd(&d2).unwrap(),
        )
        .unwrap();
    let comp_b = comp_b.with_behavior_ledger_handle(Arc::clone(&handle_b));
    comp_b.run_cycle(base_ts + 361_000).await.unwrap();
    let ent_alice = handle_b.query_entity("t1", "alice", &HashSet::new(), 10);
    assert!(
        ent_alice.normal_behaviors.iter().any(|b| b.object == "as15169"),
        "alice's pre-existing baseline must survive transient bootstrap errors!"
    );
    let ent_bob = handle_b.query_entity("t1", "bob", &HashSet::new(), 10);
    assert!(ent_bob.normal_behaviors.iter().any(|b| b.object == "as13335"));
}

#[tokio::test]
async fn p0_3_gdpr_object_store_deletes_old_bhl_parts_cas_blocks_stale_compactor_and_live_ram_scrub() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();
    let base_ts = 1_735_000_000_000i64;

    // 1. Seed gen-1 checkpoint + `.bhl.zst` parts containing victim + survivor!
    let d1 = build_behavior_delta_from_records(
        "seg_gdpr_obj_1",
        "t-eu",
        &[
            mk_rec(
                3002,
                "okta",
                base_ts,
                json!({
                    "class_uid": 3002,
                    "user": {"name": "erased.obj@eu.example"},
                    "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 64512}},
                    "status_id": 1
                }),
                1,
            ),
            mk_rec(
                3002,
                "okta",
                base_ts + 1_000,
                json!({
                    "class_uid": 3002,
                    "user": {"name": "kept.obj@eu.example"},
                    "src_endpoint": {"ip": "198.51.100.2", "autonomous_system": {"number": 15169}},
                    "status_id": 1
                }),
                2,
            ),
        ],
        budget,
        0,
        false,
    );
    store
        .put(
            &behavior_delta_object_key("enclave3", 0, "seg_gdpr_obj_1"),
            &encode_behavior_delta_zstd(&d1).unwrap(),
        )
        .unwrap();

    let mut comp_cfg = CompactorGcConfig::new("comp-gdpr", tmp.path().join("comp_scratch"));
    comp_cfg.object_prefix = "enclave3/segments".to_string();
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_budget = budget;
    comp_cfg.behavior_ledger_publish_min_interval_secs = 1;
    let compactor = DistributedCompactorGc::new(comp_cfg, Arc::clone(&catalog), Arc::clone(&store));
    compactor.run_cycle(base_ts + 5_000).await.unwrap();

    let parts_prefix = "enclave3/behavior_ledger/parts/";
    let parts_before = store.list_prefix(parts_prefix).unwrap();
    assert!(
        parts_before.iter().any(|o| o.key.contains("/g0_")),
        "expected gen-0 .bhl.zst parts before GDPR scrub: {:?}",
        parts_before
    );

    // Attach a live `BehaviorLedgerHandle` synced from ObjectStore to `MultiVmIngestFlusher`!
    let live_handle = Arc::new(
        BehaviorLedgerHandle::open_or_create(
            tmp.path().join("live_bhl"),
            BehaviorLedgerConfig {
                budget,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let sync_loop = nano_spool::storage::behavior_ledger::BehaviorLedgerSyncLoop::new(
        Arc::clone(&store),
        "enclave3/segments",
        tmp.path().join("live_bhl").join(BEHAVIOR_LEDGER_FILE_NAME),
        Arc::clone(&live_handle),
        std::time::Duration::from_secs(60),
        budget.disk_cap_bytes,
    );
    let mut last_etag = None;
    assert!(
        sync_loop.sync_once(&mut last_etag).await.unwrap(),
        "sync_once must load gen-1 .bhl"
    );
    assert!(
        !live_handle
            .query_entity("t-eu", "erased.obj@eu.example", &HashSet::new(), 10)
            .normal_behaviors
            .is_empty(),
        "victim must be present in live handle before GDPR scrub"
    );

    let mut flusher_cfg = nano_spool::storage::multivm::MultiVmFlusherConfig::new(
        "flusher-gdpr",
        tmp.path().join("flusher_gdpr"),
    );
    flusher_cfg.key_prefix = "enclave3/segments".to_string();
    let flusher = nano_spool::storage::multivm::MultiVmIngestFlusher::open(
        flusher_cfg,
        Arc::clone(&store),
        Arc::clone(&catalog),
    )
    .unwrap();
    flusher.attach_behavior_ledger(Arc::clone(&live_handle));

    // 2. Execute Multi-VM GDPR erasure!
    let rule = GdprErasureRule {
        rule_id: "gdpr-obj-1".to_string(),
        tenant_id: "t-eu".to_string(),
        subject_values: vec!["erased.obj@eu.example".to_string()],
        subject_hashes: Vec::new(),
        subject_lengths: Vec::new(),
        subject_hash_alg: None,
        mode: GdprErasureMode::DropMatchingRows,
        created_at_ms: base_ts + 20_000,
    };
    let gdpr_res = flusher.gdpr_erase(rule).await.unwrap();
    let gdpr_errs = gdpr_res["errors"].as_array().cloned().unwrap_or_default();
    assert!(gdpr_errs.is_empty(), "GDPR erase errors: {gdpr_errs:?}");

    // 3. ZERO prior `g0_*.bhl.zst` parts may remain in ObjectStore!
    let parts_after = store.list_prefix(parts_prefix).unwrap();
    assert!(
        !parts_after.iter().any(|o| o.key.contains("/g0_")),
        "P0-3: old gen-0 .bhl.zst parts MUST be deleted after GDPR scrub: {:?}",
        parts_after
    );
    assert!(
        parts_after.iter().any(|o| o.key.contains("/g1_")),
        "expected scrubbed gen-1 .bhl.zst parts: {:?}",
        parts_after
    );

    // 4. Live attached `BehaviorLedgerHandle` RAM/mmap MUST immediately hide the erased subject!
    assert!(
        live_handle
            .query_entity("t-eu", "erased.obj@eu.example", &HashSet::new(), 10)
            .normal_behaviors
            .is_empty(),
        "P0-3: live BehaviorLedgerHandle must scrub erased subject immediately"
    );
    assert!(
        !live_handle
            .query_entity("t-eu", "kept.obj@eu.example", &HashSet::new(), 10)
            .normal_behaviors
            .is_empty(),
        "survivor must remain visible in live BehaviorLedgerHandle"
    );

    // 5. Stale compactor (which held pre-GDPR ETag) running a new cycle MUST NOT resurrect victim!
    let d_post = build_behavior_delta_from_records(
        "seg_gdpr_obj_2",
        "t-eu",
        &[mk_rec(
            3002,
            "okta",
            base_ts + 60_000,
            json!({
                "class_uid": 3002,
                "user": {"name": "kept.obj@eu.example"},
                "src_endpoint": {"ip": "198.51.100.3", "autonomous_system": {"number": 13335}},
                "status_id": 1
            }),
            3,
        )],
        budget,
        1,
        false,
    );
    store
        .put(
            &behavior_delta_object_key("enclave3", 1, "seg_gdpr_obj_2"),
            &encode_behavior_delta_zstd(&d_post).unwrap(),
        )
        .unwrap();
    let _ = compactor.run_cycle(base_ts + 70_000).await;
    let _ = compactor.run_cycle(base_ts + 80_000).await;

    let synced_after = nano_spool::storage::behavior_ledger::sync_behavior_ledger_from_store(
        store.as_ref(),
        "enclave3/segments",
        &tmp.path().join("verify_post_stale.bhl"),
        0,
        budget.disk_cap_bytes,
    )
    .unwrap()
    .expect("post-GDPR .bhl");
    assert!(
        synced_after
            .query_entity_baseline("t-eu", "erased.obj@eu.example", &HashSet::new(), 10)
            .normal_behaviors
            .is_empty(),
        "P0-3 CAS guard: stale compactor MUST NEVER overwrite GDPR-scrubbed checkpoint and resurrect erased PII!"
    );
}

#[tokio::test]
async fn p0_6_live_wiring_sync_loop_embedded_compactor_and_single_vm_pipeline() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();
    let base_ts = 1_735_000_000_000i64;

    // 1. Multi-VM embedded compactor direct refresh + remote `BehaviorLedgerSyncLoop`:
    let embedded_handle = Arc::new(
        BehaviorLedgerHandle::open_or_create(
            tmp.path().join("embedded_bhl"),
            BehaviorLedgerConfig {
                budget,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let remote_handle = Arc::new(
        BehaviorLedgerHandle::open_or_create(
            tmp.path().join("remote_bhl"),
            BehaviorLedgerConfig {
                budget,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let d1 = build_behavior_delta_from_records(
        "seg_p06_1",
        "t1",
        &[mk_rec(
            3002,
            "okta",
            base_ts,
            json!({
                "class_uid": 3002,
                "user": {"name": "wired.user@corp.example"},
                "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 15169}},
                "status_id": 1
            }),
            1,
        )],
        budget,
        0,
        false,
    );
    store
        .put(
            &behavior_delta_object_key("enclave6", 0, "seg_p06_1"),
            &encode_behavior_delta_zstd(&d1).unwrap(),
        )
        .unwrap();

    let mut comp_cfg = CompactorGcConfig::new("comp-p06", tmp.path().join("comp6"));
    comp_cfg.object_prefix = "enclave6/segments".to_string();
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_budget = budget;
    let compactor = DistributedCompactorGc::new(comp_cfg, Arc::clone(&catalog), Arc::clone(&store))
        .with_behavior_ledger_handle(Arc::clone(&embedded_handle));
    compactor.run_cycle(base_ts + 5_000).await.unwrap();

    // Embedded compactor handle IMMEDIATELY serves live baseline without polling!
    assert!(
        embedded_handle
            .query_entity("t1", "wired.user@corp.example", &HashSet::new(), 10)
            .normal_behaviors
            .iter()
            .any(|b| b.object == "as15169"),
        "P0-6: embedded compactor must install freshly published .bhl directly into BehaviorLedgerHandle"
    );

    // Remote reader's `BehaviorLedgerSyncLoop::sync_once` serves the same live baseline!
    let sync_loop = nano_spool::storage::behavior_ledger::BehaviorLedgerSyncLoop::new(
        Arc::clone(&store),
        "enclave6/segments",
        tmp.path().join("remote_bhl").join(BEHAVIOR_LEDGER_FILE_NAME),
        Arc::clone(&remote_handle),
        std::time::Duration::from_secs(60),
        budget.disk_cap_bytes,
    );
    let mut remote_etag = None;
    assert!(sync_loop.sync_once(&mut remote_etag).await.unwrap());
    assert!(
        !sync_loop.sync_once(&mut remote_etag).await.unwrap(),
        "second sync_once with unchanged manifest ETag must be a zero-download no-op"
    );
    assert!(
        remote_handle
            .query_entity("t1", "wired.user@corp.example", &HashSet::new(), 10)
            .normal_behaviors
            .iter()
            .any(|b| b.object == "as15169"),
        "P0-6: remote BehaviorLedgerSyncLoop must serve live baselines from ObjectStore"
    );

    // 2. Single-VM `LiveIngestPipeline`: live ingest folds into BehaviorLedgerHandle AND commits 2099 `.seg`!
    let single_dir = tmp.path().join("single_vm");
    let mut cfg = nano_spool::storage::live_store::LiveIngestConfig::new(&single_dir);
    cfg.flush_rows = 1;
    cfg.flush_secs = 1;
    let (sink, handle) = nano_spool::storage::live_store::LiveIngestPipeline::start_fallible(
        cfg,
        None,
        nano_spool::ingest::enrich::EnrichmentGrant::default(),
    )
    .unwrap();
    let single_bhl = handle.behavior_ledger_handle();
    let now_ms = chrono::Utc::now().timestamp_millis();
    sink(vec![mk_rec(
        6003,
        "aws_cloudtrail",
        now_ms - 1_000,
        json!({
            "class_uid": 6003,
            "actor": {"user": {"uid": "arn:aws:iam::111122223333:user/singlevm-alice"}},
            "api": {"operation": "AttachRolePolicy", "service": {"name": "iam"}},
            "status_id": 1
        }),
        42,
    )])
    .unwrap();
    handle.flush_now().unwrap();
    let _summary = handle.shutdown().unwrap();

    // Live handle has folded baseline!
    let ent = single_bhl.query_entity("default", "singlevm-alice", &HashSet::new(), 20);
    assert!(
        !ent.normal_behaviors.is_empty(),
        "P0-6: single-VM LiveIngestPipeline must fold flushed segments into BehaviorLedgerHandle"
    );

    // ManifestCoordinator on disk has BOTH the raw 6003 `.seg` AND the emitted 2099 deviation `.seg`!
    let coord = ManifestCoordinator::open(&single_dir).unwrap();
    let snap = coord.snapshot();
    assert!(
        snap.segments.iter().any(|s| s.class_uid == 6003),
        "expected raw 6003 segment in single-VM manifest"
    );
    assert!(
        snap.segments.iter().any(|s| s.class_uid == DEVIATION_CLASS_UID),
        "P0-6: single-VM LiveIngestPipeline must commit emitted class_uid=2099 deviation .seg!"
    );
}

#[tokio::test]
async fn nan_6200_multivm_phase1e_bhl_disk_cap_retry_and_ckpt_bhl_consistency() {
    use nano_spool::storage::behavior_ledger::{
        behavior_deltas_object_prefix, behavior_ledger_checkpoint_object_key,
        behavior_ledger_manifest_object_key, sync_behavior_ledger_from_store, BehaviorEdgeDelta,
        BehaviorLedgerReducer, SegmentBehaviorDelta, EDGE_FLAG_PRIVILEGED, FAST_LANE_SLOTS,
    };

    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let prefix = "enclave6200/segments";
    let base_ts = 1_785_000_000_000i64;

    // Seed 8 `OCSFBHD1` deltas with 6,000 high-cardinality non-privileged edges (generating
    // ~900 KiB+ raw `.bhl`, large `peer_object_breadth`, `folded_segment_ids`, and multiple `.bhr`
    // spills) plus 6 privileged edges!
    for batch in 0..8u32 {
        let ts = base_ts + (batch as i64) * MS_PER_DAY;
        let seg_id = format!("nan6200-mvm-seg-{batch:02}");
        let mut delta = SegmentBehaviorDelta {
            segment_id: seg_id.clone(),
            tenant_id: "t1".into(),
            erasure_generation: 0,
            min_event_time_ms: ts,
            max_event_time_ms: ts,
            max_ingest_time_ms: ts,
            learn_only: true,
            ..Default::default()
        };
        if batch < 6 {
            delta.edges.push(BehaviorEdgeDelta {
                relation: BehaviorRelation::CloudPrivilegedOp,
                subject: format!("mvm-sec-admin-{batch:02}@corp.example"),
                object: format!("aws:iam:putrolepolicy:{batch:02}"),
                source_name: "aws_cloudtrail".into(),
                count: 4,
                first_event_time_ms: ts,
                last_event_time_ms: ts,
                max_ingest_time_ms: ts,
                flags: EDGE_FLAG_PRIVILEGED,
                max_volume_q: 0,
                max_lexical_perplexity: 0.0,
                fast_lane_slot_counts: [0; FAST_LANE_SLOTS],
                exemplar_uids: Vec::new(),
                sample_src_ip: None,
                sample_device_hostname: None,
            });
        }
        for i in 0..750u32 {
            delta.edges.push(BehaviorEdgeDelta {
                relation: BehaviorRelation::HostProcess,
                subject: format!("mvm-node-{batch:02}-{:02}.cluster.internal", i % 30),
                object: format!("synthetic-high-card-proc-{batch:02}-{i:04}.bin"),
                source_name: "sysmon".into(),
                count: 1,
                first_event_time_ms: ts,
                last_event_time_ms: ts,
                max_ingest_time_ms: ts,
                flags: 0,
                max_volume_q: 0,
                max_lexical_perplexity: 0.0,
                fast_lane_slot_counts: [0; FAST_LANE_SLOTS],
                exemplar_uids: Vec::new(),
                sample_src_ip: None,
                sample_device_hostname: None,
            });
        }
        let encoded = encode_behavior_delta_zstd(&delta).unwrap();
        store
            .put(&behavior_delta_object_key(prefix, 0, &seg_id), &encoded)
            .unwrap();
    }

    // Tight `disk_cap_bytes` (384 KiB — well below the ~900 KiB unpruned `.bhl` + spills!) forces
    // Multi-VM Phase 1e's `.bhl` disk-cap retry loop to reclaim accurately without spinning 4×!
    let tight_cap = 384 * 1024u64;
    let mut budget =
        RuntimeResourceBudget::for_testing(4 * nano_budget::GIB, 2).behavior_ledger_budget();
    budget.max_edges_in_ram = 512;
    budget.disk_cap_bytes = tight_cap;

    let mut comp_cfg = CompactorGcConfig::new("comp-nan6200", tmp.path().join("comp_scratch"));
    comp_cfg.object_prefix = prefix.to_string();
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_budget = budget;
    let compactor = DistributedCompactorGc::new(comp_cfg, Arc::clone(&catalog), Arc::clone(&store));

    let report = compactor
        .run_cycle(base_ts + 10 * MS_PER_DAY)
        .await
        .expect("compactor cycle must succeed under tight Phase 1e disk_cap_bytes");
    assert!(
        report.behavior_ledger_error.is_none(),
        "Phase 1e must recover via bounded .bhl disk-cap retry, got error: {:?}",
        report.behavior_ledger_error
    );

    // Verify both `.ckpt.zst` and `.bhl` manifest were uploaded and are 100% consistent!
    let ckpt_key = behavior_ledger_checkpoint_object_key(prefix);
    let manifest_key = behavior_ledger_manifest_object_key(prefix);
    let ckpt_bytes = store
        .get_all(&ckpt_key)
        .expect("remote .ckpt.zst must be published");
    assert!(
        store.get_all(&manifest_key).is_ok(),
        "remote .bhl manifest must be published"
    );

    let local_bhl = tmp.path().join("synced").join(BEHAVIOR_LEDGER_FILE_NAME);
    let synced_idx = sync_behavior_ledger_from_store(
        store.as_ref(),
        prefix,
        &local_bhl,
        0,
        tight_cap,
    )
    .expect("sync_behavior_ledger_from_store must succeed")
    .expect("synced .bhl index must be present");

    let bhl_file_len = std::fs::metadata(&local_bhl).unwrap().len();
    assert!(
        bhl_file_len <= tight_cap,
        "published .bhl ({bhl_file_len} bytes) must fit within tight_cap ({tight_cap})"
    );

    let mut restore_budget = budget;
    restore_budget.disk_cap_bytes = u64::MAX;
    restore_budget.max_edges_in_ram = 64_000;
    let ckpt_reducer = BehaviorLedgerReducer::from_checkpoint_zstd(
        &ckpt_bytes,
        BehaviorLedgerConfig {
            budget: restore_budget,
            ..Default::default()
        },
    )
    .expect("published remote .ckpt.zst must decode cleanly");
    let bhl_reducer = BehaviorLedgerReducer::from_disk_index(
        &synced_idx,
        BehaviorLedgerConfig {
            budget: restore_budget,
            ..Default::default()
        },
    );

    assert!(ckpt_reducer.edge_count() > 0);
    assert_eq!(
        ckpt_reducer.edge_count(),
        bhl_reducer.edge_count(),
        "remote .ckpt.zst and .bhl MUST stay 100% consistent after Phase 1e disk-cap retry re-encode"
    );
    assert_eq!(
        ckpt_reducer.folded_segment_ids_snapshot(),
        bhl_reducer.folded_segment_ids_snapshot(),
        "remote .ckpt.zst and .bhl folded_segment_ids must match"
    );
    assert_eq!(ckpt_reducer.folded_segment_ids_snapshot().len(), 8);

    // Verify all 6 privileged edges survived tight disk-cap reclamation in the published `.bhl`!
    for batch in 0..6u32 {
        let subj = format!("mvm-sec-admin-{batch:02}@corp.example");
        let resp = synced_idx.query_entity_baseline("t1", &subj, &HashSet::new(), 10);
        assert!(
            resp.normal_behaviors
                .iter()
                .any(|e| e.object == format!("aws:iam:putrolepolicy:{batch:02}")),
            "privileged edge for {subj} must survive Multi-VM Phase 1e disk-cap reclamation"
        );
    }

    // Verify all 8 `.bhd` deltas were drained after successful publish!
    let remaining_deltas = store
        .list_prefix(&behavior_deltas_object_prefix(prefix))
        .unwrap();
    assert!(
        remaining_deltas.is_empty(),
        "all 8 .bhd deltas must be drained after successful Phase 1e publish, left: {remaining_deltas:?}"
    );
}
