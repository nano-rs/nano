// SPDX-License-Identifier: AGPL-3.0-or-later

//! Multi-Cloud Object-Store Wire Tests (RustFS SigV4, GCS HMAC + Native Bearer, Azure Blob
//! SharedKey + SAS + Bearer) & REAL LIVE `rustfs/rustfs:latest` Docker Wire E2E Suite (NAN-6026).
//!
//! - Always-on in-process HTTP mock wire tests run under default `cargo test --offline`.
//! - Live `rustfs/rustfs:latest` Docker E2E test is gated behind
//!   `#[ignore = "requires live RUSTFS_LIVE_ENDPOINT"]` and invoked explicitly with
//!   `RUSTFS_LIVE_ENDPOINT=http://127.0.0.1:19000 cargo test --offline -p nano-spool --test rustfs_live_e2e -- --ignored --nocapture`.

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::query::{execute_federated_npl, QueryEngine};
use nano_spool::storage::{
    hmac_sha256, run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar,
    AzureBlobConfig, AzureBlobObjectStore, CatalogFilter, ColdTierConfig, ColdTierFormat,
    ColdTierOptions,
    ColdTierProvider, CompactorGcConfig, DistributedCompactorGc, GcsConfig, GcsObjectStore,
    InMemoryObjectStore, InMemorySegmentCatalog, LiveOcsfStore, ManifestCoordinator,
    ManifestSegmentEntry, MultiVmFlusherConfig, MultiVmIngestFlusher, NvmeLruCache, ObjectStore,
    S3CompatObjectStore, S3Config, SegmentFormat, StatelessSearchNode, StorageError, WriterConfig,
    TIER_L0, TIER_L2,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn make_record(
    event_time_ms: i64,
    class_uid: u32,
    source_type: &str,
    hostname: &str,
    bytes: i64,
    rand62: u64,
) -> OcsfRecord {
    let source_type_id = deterministic_source_type_id(source_type);
    let payload = json!({
        "class_uid": class_uid,
        "time": event_time_ms,
        "device": { "hostname": hostname },
        "traffic": { "bytes": bytes },
        "message": format!("wire-e2e event from {hostname} bytes={bytes}")
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(event_time_ms, class_uid, 1, rand62),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_9,
        source_type_id,
        source_type: source_type.to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [b0] => {
            let n = (*b0 as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = ((*b0 as u32) << 16) | ((*b1 as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn assert_wire_object_store_lifecycle(store: &dyn ObjectStore, tag: &str) {
    let key_a = format!("wire/{tag}/a.bin");
    let key_b = format!("wire/{tag}/b.bin");
    let cas_key = format!("wire/{tag}/manifest.json");
    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    // Missing -> NotFound
    assert!(matches!(
        store.head(&format!("wire/{tag}/missing.bin")),
        Err(StorageError::NotFound { .. })
    ));

    // PUT -> HEAD -> GET all -> GET range
    let put_meta = store.put(&key_a, payload).expect("put a.bin");
    assert_eq!(put_meta.size, payload.len() as u64);
    assert!(!put_meta.etag.is_empty());

    let head_meta = store.head(&key_a).expect("head a.bin");
    assert_eq!(head_meta.size, payload.len() as u64);
    assert_eq!(head_meta.etag, put_meta.etag);

    assert_eq!(store.get_all(&key_a).expect("get_all a.bin"), payload);
    assert_eq!(
        store.get_range(&key_a, 10, 10).expect("get_range mid"),
        &payload[10..20]
    );
    assert_eq!(
        store
            .get_range(&key_a, (payload.len() - 8) as u64, 8)
            .expect("get_range tail"),
        &payload[payload.len() - 8..]
    );

    // Atomic CAS `put_if_match`: create-if-absent, reject duplicate create, match update, reject stale
    let cas_v1 = store
        .put_if_match(&cas_key, br#"{"gen":1}"#, None)
        .expect("CAS initial create");
    assert!(
        matches!(
            store.put_if_match(&cas_key, br#"{"gen":99}"#, None),
            Err(StorageError::CasConflict { .. })
        ),
        "duplicate create-if-absent MUST fail with CasConflict ({tag})"
    );
    let cas_v2 = store
        .put_if_match(&cas_key, br#"{"gen":2}"#, Some(&cas_v1.etag))
        .expect("CAS matching ETag update");
    assert_ne!(cas_v2.etag, cas_v1.etag);
    assert!(
        matches!(
            store.put_if_match(&cas_key, br#"{"gen":3}"#, Some(&cas_v1.etag)),
            Err(StorageError::CasConflict { .. })
        ),
        "stale ETag CAS update MUST fail with CasConflict ({tag})"
    );
    assert_eq!(store.get_all(&cas_key).unwrap(), br#"{"gen":2}"#);

    // LIST prefix + DELETE (idempotent)
    store.put(&key_b, b"second-object").expect("put b.bin");
    let listed = store.list_prefix(&format!("wire/{tag}/")).expect("list_prefix");
    let keys: Vec<&str> = listed.iter().map(|m| m.key.as_str()).collect();
    assert_eq!(keys, vec![key_a.as_str(), key_b.as_str(), cas_key.as_str()]);

    store.delete(&key_a).expect("delete a.bin");
    store.delete(&key_a).expect("idempotent second delete");
    assert!(matches!(
        store.head(&key_a),
        Err(StorageError::NotFound { .. })
    ));
    store.delete(&key_b).expect("delete b.bin");
    store.delete(&cas_key).expect("delete manifest.json");
}

fn verify_cold_parquet_offload_and_federated_duckdb(
    cold_cfg: &ColdTierConfig,
    cold_store: &Arc<dyn ObjectStore>,
) {
    let cold_cfg = cold_cfg.clone().with_format(ColdTierFormat::Parquet);
    let cold_cfg = &cold_cfg;
    let data_dir = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
    let now_ms = chrono::Utc::now().timestamp_millis();
    let old_ms = now_ms - 15 * 86_400_000;
    let recent_ms = now_ms - 60_000;

    let (cold_sysmon_meta, _) = write_segment_atomic_with_sidecar(
        data_dir.path().join("l2_sysmon_old.seg"),
        vec![
            make_record(old_ms, 1007, "windows_sysmon", "wks-cold-1", 120, 1),
            make_record(old_ms + 1_000, 1007, "windows_sysmon", "wks-cold-2", 280, 2),
        ],
        WriterConfig {
            segment_id: "l2_sysmon_old".into(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let (cold_okta_meta, _) = write_segment_atomic_with_sidecar(
        data_dir.path().join("l2_okta_old.seg"),
        vec![make_record(
            old_ms + 2_000,
            1007,
            "okta_system_log",
            "okta-cold-1",
            600,
            3,
        )],
        WriterConfig {
            segment_id: "l2_okta_old".into(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let (hot_sysmon_meta, _) = write_segment_atomic_with_sidecar(
        data_dir.path().join("l0_sysmon_hot.seg"),
        vec![make_record(recent_ms, 1007, "windows_sysmon", "wks-hot-1", 100, 4)],
        WriterConfig {
            segment_id: "l0_sysmon_hot".into(),
            ..WriterConfig::default()
        },
    )
    .unwrap();

    coord
        .commit_segment(
            ManifestSegmentEntry::from_meta(&cold_sysmon_meta, "l2_sysmon_old.seg".into(), TIER_L2),
            None,
        )
        .unwrap();
    coord
        .commit_segment(
            ManifestSegmentEntry::from_meta(&cold_okta_meta, "l2_okta_old.seg".into(), TIER_L2),
            None,
        )
        .unwrap();
    coord
        .commit_segment(
            ManifestSegmentEntry::from_meta(&hot_sysmon_meta, "l0_sysmon_hot.seg".into(), TIER_L0),
            None,
        )
        .unwrap();

    let rep = run_cold_tier_cycle_coordinated(
        &coord,
        cold_cfg,
        cold_store.as_ref(),
        &ColdTierOptions::from_config(cold_cfg, 0),
        now_ms,
    )
    .expect("cold tier offload cycle");
    assert_eq!(rep.segments_tiered, 2);
    assert!(!data_dir.path().join("l2_sysmon_old.seg").exists());
    assert!(!data_dir.path().join("l2_okta_old.seg").exists());

    // Federated Gear-2 DuckDB query spanning hot NVMe + remote cold Parquet
    let live = LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone())
        .unwrap()
        .with_cold_store(Arc::clone(cold_store));
    let snap = live.snapshot();
    assert_eq!(snap.segments.len(), 1);
    assert_eq!(snap.cold_segments.len(), 2);

    let engine = QueryEngine::default();
    let (res1, _, cs1) = execute_federated_npl(
        &engine,
        "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes",
        &snap.open_segments().unwrap(),
        &snap.cold_segments,
        live.cold_store().as_ref(),
        &live.cold_cache_dir(),
        &RbacScope::unrestricted(),
    )
    .expect("federated cold miss query");
    assert_eq!(cs1.cold_segments_read, 2);
    assert_eq!(cs1.cold_remote_fetches, 2);
    assert_eq!(cs1.cold_cache_hits, 0);
    assert_eq!(res1.rows[0]["count"], json!(4));
    assert_eq!(res1.rows[0]["total_bytes"], json!(1100.0));

    // Repeat query serves 100% from local cold cache (0 remote fetches!)
    let (res2, _, cs2) = execute_federated_npl(
        &engine,
        "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes",
        &snap.open_segments().unwrap(),
        &snap.cold_segments,
        live.cold_store().as_ref(),
        &live.cold_cache_dir(),
        &RbacScope::unrestricted(),
    )
    .expect("federated warm cache query");
    assert_eq!(cs2.cold_segments_read, 2);
    assert_eq!(cs2.cold_remote_fetches, 0);
    assert_eq!(cs2.cold_cache_hits, 2);
    assert_eq!(res2.rows[0]["count"], json!(4));
    assert_eq!(res2.rows[0]["total_bytes"], json!(1100.0));

    // Fail-closed RBAC prunes cold Okta segment before reading!
    let okta_id = deterministic_source_type_id("okta_system_log");
    let mut rbac = RbacScope::unrestricted();
    rbac.denied_source_type_ids = vec![okta_id];
    let (res_rbac, _, cs_rbac) = execute_federated_npl(
        &engine,
        "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes",
        &snap.open_segments().unwrap(),
        &snap.cold_segments,
        live.cold_store().as_ref(),
        &live.cold_cache_dir(),
        &rbac,
    )
    .expect("federated RBAC query");
    assert_eq!(cs_rbac.cold_segments_pruned_rbac, 1);
    assert_eq!(cs_rbac.cold_segments_read, 1);
    assert_eq!(res_rbac.rows[0]["count"], json!(3));
    assert_eq!(res_rbac.rows[0]["total_bytes"], json!(500.0));

    // Clean up uploaded cold Parquet blobs
    for cref in &snap.cold_segments {
        let _ = cold_store.delete(&cref.object_key);
    }
}

// =============================================================================
// 1. Always-On In-Process Mock HTTP Wire Tests (RustFS SigV4, GCS, Azure Blob)
// =============================================================================

#[derive(Clone)]
struct MockS3WireState {
    store: Arc<InMemoryObjectStore>,
    expected_access_key: String,
    saw_sigv4: Arc<AtomicU64>,
}

async fn spawn_mock_s3_server(expected_access_key: &str) -> (String, Arc<AtomicU64>, oneshot::Sender<()>) {
    fn check_sigv4(headers: &HeaderMap, expected_key: &str, counter: &AtomicU64) -> bool {
        let prefix = format!("AWS4-HMAC-SHA256 Credential={expected_key}/");
        let ok = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.starts_with(&prefix))
            && headers.contains_key("x-amz-date")
            && headers.contains_key("x-amz-content-sha256");
        if ok {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    async fn handle_bucket(
        State(st): State<MockS3WireState>,
        AxumPath(_bucket): AxumPath<String>,
        method: axum::http::Method,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        if !check_sigv4(&headers, &st.expected_access_key, &st.saw_sigv4) {
            return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
        }
        if method == axum::http::Method::PUT {
            return StatusCode::OK.into_response();
        }
        let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
        let items = st.store.list_prefix(prefix).unwrap_or_default();
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
        );
        for item in items {
            xml.push_str(&format!(
                "<Contents><Key>{}</Key><Size>{}</Size><ETag>&quot;{}&quot;</ETag><LastModified>2026-11-27T00:00:00Z</LastModified></Contents>",
                item.key, item.size, item.etag
            ));
        }
        xml.push_str("</ListBucketResult>");
        (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
    }

    async fn handle_object(
        State(st): State<MockS3WireState>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
        method: axum::http::Method,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        if !check_sigv4(&headers, &st.expected_access_key, &st.saw_sigv4) {
            return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
        }
        match method {
            axum::http::Method::HEAD => match st.store.head(&key) {
                Ok(m) => (
                    StatusCode::OK,
                    [
                        ("content-length", m.size.to_string()),
                        ("etag", format!("\"{}\"", m.etag)),
                    ],
                )
                    .into_response(),
                Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
            axum::http::Method::GET => {
                if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok()) {
                    let Some(spec) = range.strip_prefix("bytes=") else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let Some((s, e)) = spec.split_once('-') else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let (Ok(start), Ok(end_inc)) = (s.parse::<u64>(), e.parse::<u64>()) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let len = (end_inc - start + 1) as usize;
                    match st.store.get_range(&key, start, len) {
                        Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                    }
                } else {
                    match st.store.get_all(&key) {
                        Ok(b) => (StatusCode::OK, b).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }
            axum::http::Method::PUT => {
                let inm = headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string());
                let im = headers
                    .get("if-match")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string());
                let res = if inm.as_deref() == Some("*") {
                    st.store.put_if_match(&key, &body, None)
                } else if let Some(exp) = im {
                    st.store.put_if_match(&key, &body, Some(&exp))
                } else {
                    st.store.put(&key, &body)
                };
                match res {
                    Ok(m) => (StatusCode::OK, [("etag", format!("\"{}\"", m.etag))]).into_response(),
                    Err(StorageError::CasConflict { .. }) => {
                        StatusCode::PRECONDITION_FAILED.into_response()
                    }
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
            axum::http::Method::DELETE => {
                let _ = st.store.delete(&key);
                StatusCode::NO_CONTENT.into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    let saw = Arc::new(AtomicU64::new(0));
    let state = MockS3WireState {
        store: Arc::new(InMemoryObjectStore::new()),
        expected_access_key: expected_access_key.to_string(),
        saw_sigv4: Arc::clone(&saw),
    };
    let app = Router::new()
        .route("/{bucket}", any(handle_bucket))
        .route("/{bucket}/{*key}", any(handle_object))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), saw, tx)
}

#[tokio::test]
async fn mock_wire_rustfs_sigv4_full_lifecycle_and_federated_parquet() {
    let (endpoint, saw_sigv4, shutdown) = spawn_mock_s3_server("RUSTFS_WIRE_KEY").await;
    let cfg = ColdTierConfig::rustfs(&endpoint, "rustfs-wire-bucket", "RUSTFS_WIRE_KEY", "RUSTFS_WIRE_SECRET")
        .with_prefix("tenant-a")
        .with_hot_days(7);

    let cfg_probe = cfg.clone();
    let probe = tokio::task::spawn_blocking(move || cfg_probe.probe())
        .await
        .unwrap();
    assert!(probe.enabled && probe.reachable);
    assert_eq!(probe.provider, ColdTierProvider::RustFs);

    let store = cfg.build_object_store().unwrap().unwrap();
    let store_life = Arc::clone(&store);
    tokio::task::spawn_blocking(move || {
        assert_wire_object_store_lifecycle(store_life.as_ref(), "rustfs-mock");
    })
    .await
    .unwrap();

    let cfg_fed = cfg.clone();
    let store_fed = Arc::clone(&store);
    tokio::task::spawn_blocking(move || {
        verify_cold_parquet_offload_and_federated_duckdb(&cfg_fed, &store_fed);
    })
    .await
    .unwrap();

    assert!(saw_sigv4.load(Ordering::Relaxed) >= 20);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn mock_wire_gcs_hmac_and_native_bearer_full_lifecycle() {
    // Part 1: GCS S3-interop HMAC over SigV4 HTTP
    let (hmac_ep, saw_hmac, shutdown_hmac) = spawn_mock_s3_server("GOOG1E_HMAC_WIRE").await;
    let hmac_cfg = ColdTierConfig::gcs_hmac("gcs-hmac-bucket", "GOOG1E_HMAC_WIRE", "GCS_HMAC_SECRET")
        .with_endpoint(&hmac_ep)
        .with_prefix("hmac-prefix")
        .with_hot_days(7);
    assert!(hmac_cfg.is_gcs_hmac_mode());
    let hmac_store = hmac_cfg.build_object_store().unwrap().unwrap();

    let hmac_store_c = Arc::clone(&hmac_store);
    let hmac_cfg_c = hmac_cfg.clone();
    tokio::task::spawn_blocking(move || {
        let probe = hmac_cfg_c.probe();
        assert!(probe.enabled && probe.reachable);
        assert_eq!(probe.provider, ColdTierProvider::Gcs);
        assert_wire_object_store_lifecycle(hmac_store_c.as_ref(), "gcs-hmac");
        verify_cold_parquet_offload_and_federated_duckdb(&hmac_cfg_c, &hmac_store_c);
    })
    .await
    .unwrap();
    assert!(saw_hmac.load(Ordering::Relaxed) >= 20);
    let _ = shutdown_hmac.send(());

    // Part 2: GCS Native HTTP Bearer (Range, x-goog-if-generation-match CAS, JSON + XML list)
    #[derive(Clone)]
    struct MockGcsWireState {
        store: Arc<InMemoryObjectStore>,
        generations: Arc<std::sync::Mutex<HashMap<String, u64>>>,
        next_gen: Arc<AtomicU64>,
        token: String,
        saw_bearer: Arc<AtomicU64>,
    }

    async fn gcs_json_list(
        State(st): State<MockGcsWireState>,
        AxumPath(_bucket): AxumPath<String>,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        if headers.get("authorization").and_then(|v| v.to_str().ok())
            != Some(&format!("Bearer {}", st.token))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        st.saw_bearer.fetch_add(1, Ordering::Relaxed);
        let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
        let gens = st.generations.lock().unwrap();
        let items: Vec<Value> = st
            .store
            .list_prefix(prefix)
            .unwrap_or_default()
            .into_iter()
            .map(|o| {
                let g = gens.get(&o.key).copied().unwrap_or(1);
                json!({
                    "name": o.key,
                    "size": o.size.to_string(),
                    "etag": o.etag,
                    "generation": g.to_string()
                })
            })
            .collect();
        drop(gens);
        (
            StatusCode::OK,
            [("content-type", "application/json")],
            json!({ "kind": "storage#objects", "items": items }).to_string(),
        )
            .into_response()
    }

    async fn gcs_xml_list(
        State(st): State<MockGcsWireState>,
        AxumPath(_bucket): AxumPath<String>,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        if headers.get("authorization").and_then(|v| v.to_str().ok())
            != Some(&format!("Bearer {}", st.token))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        st.saw_bearer.fetch_add(1, Ordering::Relaxed);
        let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
        let items = st.store.list_prefix(prefix).unwrap_or_default();
        let gens = st.generations.lock().unwrap();
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
        );
        for item in items {
            let g = gens.get(&item.key).copied().unwrap_or(1);
            xml.push_str(&format!(
                "<Contents><Key>{}</Key><Generation>{}</Generation><Size>{}</Size><ETag>&quot;{}&quot;</ETag></Contents>",
                item.key, g, item.size, item.etag
            ));
        }
        drop(gens);
        xml.push_str("</ListBucketResult>");
        (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
    }

    async fn gcs_obj(
        State(st): State<MockGcsWireState>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
        method: axum::http::Method,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        if headers.get("authorization").and_then(|v| v.to_str().ok())
            != Some(&format!("Bearer {}", st.token))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        st.saw_bearer.fetch_add(1, Ordering::Relaxed);
        match method {
            axum::http::Method::HEAD => match st.store.head(&key) {
                Ok(m) => {
                    let g = st.generations.lock().unwrap().get(&key).copied().unwrap_or(1);
                    (
                        StatusCode::OK,
                        [
                            ("content-length", m.size.to_string()),
                            ("etag", format!("\"{}\"", m.etag)),
                            ("x-goog-generation", g.to_string()),
                        ],
                    )
                        .into_response()
                }
                Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
            axum::http::Method::GET => {
                if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok()) {
                    let spec = range.strip_prefix("bytes=").unwrap_or("0-0");
                    let (s, e) = spec.split_once('-').unwrap_or(("0", "0"));
                    let start: u64 = s.parse().unwrap_or(0);
                    let end: u64 = e.parse().unwrap_or(0);
                    match st.store.get_range(&key, start, (end - start + 1) as usize) {
                        Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                    }
                } else {
                    match st.store.get_all(&key) {
                        Ok(b) => (StatusCode::OK, b).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }
            axum::http::Method::PUT => {
                if headers.contains_key("if-match") {
                    return (
                        StatusCode::BAD_REQUEST,
                        "GCS XML PUT must use x-goog-if-generation-match, not If-Match",
                    )
                        .into_response();
                }
                let gen_match = headers
                    .get("x-goog-if-generation-match")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string());
                let mut gens = st.generations.lock().unwrap();
                let cur_gen = gens.get(&key).copied();
                if let Some(ref exp_str) = gen_match {
                    let Ok(exp_gen) = exp_str.parse::<u64>() else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    if exp_gen == 0 {
                        if cur_gen.is_some() {
                            return StatusCode::PRECONDITION_FAILED.into_response();
                        }
                    } else if cur_gen != Some(exp_gen) {
                        return StatusCode::PRECONDITION_FAILED.into_response();
                    }
                }
                match st.store.put(&key, &body) {
                    Ok(m) => {
                        let new_gen = st.next_gen.fetch_add(1, Ordering::Relaxed);
                        gens.insert(key.clone(), new_gen);
                        (
                            StatusCode::OK,
                            [
                                ("etag", format!("\"{}\"", m.etag)),
                                ("x-goog-generation", new_gen.to_string()),
                            ],
                        )
                            .into_response()
                    }
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
            axum::http::Method::DELETE => {
                let _ = st.store.delete(&key);
                st.generations.lock().unwrap().remove(&key);
                StatusCode::NO_CONTENT.into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    let gcs_state = MockGcsWireState {
        store: Arc::new(InMemoryObjectStore::new()),
        generations: Arc::new(std::sync::Mutex::new(HashMap::new())),
        next_gen: Arc::new(AtomicU64::new(1000)),
        token: "ya29.wire-gcs-bearer".to_string(),
        saw_bearer: Arc::new(AtomicU64::new(0)),
    };
    let saw_bearer = Arc::clone(&gcs_state.saw_bearer);
    let app = Router::new()
        .route("/storage/v1/b/{bucket}/o", get(gcs_json_list))
        .route("/{bucket}", any(gcs_xml_list))
        .route("/{bucket}/{*key}", any(gcs_obj))
        .with_state(gcs_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    let gcs_cfg = ColdTierConfig::gcs_bearer("gcs-native-bucket", "ya29.wire-gcs-bearer")
        .with_endpoint(format!("http://{addr}"))
        .with_prefix("native-prefix")
        .with_hot_days(7);
    assert!(!gcs_cfg.is_gcs_hmac_mode());
    let gcs_store = gcs_cfg.build_object_store().unwrap().unwrap();

    // Also test JSON list mode directly on `GcsObjectStore`
    let gcs_json_store = Arc::new(
        GcsObjectStore::new(
            GcsConfig::with_bearer("gcs-native-bucket", "ya29.wire-gcs-bearer")
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("json-prefix")
                .with_json_list(true),
        )
        .unwrap(),
    );

    tokio::task::spawn_blocking(move || {
        let probe = gcs_cfg.probe();
        assert!(probe.enabled && probe.reachable);
        assert_eq!(probe.provider, ColdTierProvider::Gcs);
        assert_wire_object_store_lifecycle(gcs_store.as_ref(), "gcs-bearer");
        assert_wire_object_store_lifecycle(gcs_json_store.as_ref(), "gcs-json-list");
        verify_cold_parquet_offload_and_federated_duckdb(&gcs_cfg, &gcs_store);
    })
    .await
    .unwrap();

    assert!(saw_bearer.load(Ordering::Relaxed) >= 30);
    let _ = tx.send(());
}

#[tokio::test]
async fn mock_wire_azure_blob_shared_key_sas_and_bearer_full_lifecycle() {
    let key_bytes = b"azure-wire-test-shared-key-32byt".to_vec();
    let key_b64 = encode_b64(&key_bytes);

    #[derive(Clone)]
    struct MockAzureWireState {
        store: Arc<InMemoryObjectStore>,
        account: String,
        key: Vec<u8>,
        sas_sig: String,
        bearer: String,
        saw_sk: Arc<AtomicU64>,
        saw_sas: Arc<AtomicU64>,
        saw_bearer: Arc<AtomicU64>,
    }

    fn verify_az(
        st: &MockAzureWireState,
        method: &str,
        path: &str,
        params: &HashMap<String, String>,
        headers: &HeaderMap,
        body_len: usize,
    ) -> bool {
        if !headers.contains_key("x-ms-date") || !headers.contains_key("x-ms-version") {
            return false;
        }
        if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
            if auth == format!("Bearer {}", st.bearer) {
                st.saw_bearer.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            if let Some(rest) = auth.strip_prefix(&format!("SharedKey {}:", st.account)) {
                // Recompute canonical SharedKey StringToSign server-side!
                let cl = if method == "PUT" && body_len > 0 {
                    body_len.to_string()
                } else {
                    String::new()
                };
                let ct = headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let im = headers
                    .get("if-match")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let inm = headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let mut xms: BTreeMap<String, String> = BTreeMap::new();
                for (k, v) in headers {
                    let lower = k.as_str().to_ascii_lowercase();
                    if lower.starts_with("x-ms-") {
                        if let Ok(vs) = v.to_str() {
                            xms.insert(lower, vs.trim().to_string());
                        }
                    }
                }
                let mut can_hdrs = String::new();
                for (k, v) in &xms {
                    can_hdrs.push_str(&format!("{k}:{v}\n"));
                }
                let mut can_res = format!("/{}{path}", st.account);
                let mut qmap: BTreeMap<String, String> = BTreeMap::new();
                for (k, v) in params {
                    qmap.insert(k.to_ascii_lowercase(), v.clone());
                }
                for (k, v) in qmap {
                    can_res.push_str(&format!("\n{k}:{v}"));
                }
                let sts = format!(
                    "{method}\n\n\n{cl}\n\n{ct}\n\n\n{im}\n{inm}\n\n\n{can_hdrs}{can_res}"
                );
                let expected = encode_b64(&hmac_sha256(&st.key, sts.as_bytes()));
                if rest == expected {
                    st.saw_sk.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
            return false;
        }
        if params.get("sig").map(|s| s.as_str()) == Some(st.sas_sig.as_str()) {
            st.saw_sas.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    async fn az_list(
        State(st): State<MockAzureWireState>,
        AxumPath(container): AxumPath<String>,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        if !verify_az(&st, "GET", &format!("/{container}"), &params, &headers, 0) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
        let items = st.store.list_prefix(prefix).unwrap_or_default();
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>"#,
        );
        for item in items {
            xml.push_str(&format!(
                "<Blob><Name>{}</Name><Properties><Last-Modified>Fri, 27 Nov 2026 11:00:00 GMT</Last-Modified><Etag>&quot;{}&quot;</Etag><Content-Length>{}</Content-Length></Properties></Blob>",
                item.key, item.etag, item.size
            ));
        }
        xml.push_str("</Blobs><NextMarker /></EnumerationResults>");
        (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
    }

    async fn az_blob(
        State(st): State<MockAzureWireState>,
        AxumPath((_container, key)): AxumPath<(String, String)>,
        uri: axum::http::Uri,
        method: axum::http::Method,
        Query(params): Query<HashMap<String, String>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        if !verify_az(
            &st,
            method.as_str(),
            uri.path(),
            &params,
            &headers,
            body.len(),
        ) {
            return StatusCode::FORBIDDEN.into_response();
        }
        match method {
            axum::http::Method::HEAD => match st.store.head(&key) {
                Ok(m) => (
                    StatusCode::OK,
                    [
                        ("content-length", m.size.to_string()),
                        ("etag", format!("\"{}\"", m.etag)),
                    ],
                )
                    .into_response(),
                Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
            axum::http::Method::GET => {
                if let Some(range) = headers.get("x-ms-range").and_then(|v| v.to_str().ok()) {
                    let spec = range.strip_prefix("bytes=").unwrap_or("0-0");
                    let (s, e) = spec.split_once('-').unwrap_or(("0", "0"));
                    let start: u64 = s.parse().unwrap_or(0);
                    let end: u64 = e.parse().unwrap_or(0);
                    match st.store.get_range(&key, start, (end - start + 1) as usize) {
                        Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                    }
                } else {
                    match st.store.get_all(&key) {
                        Ok(b) => (StatusCode::OK, b).into_response(),
                        Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }
            axum::http::Method::PUT => {
                if headers
                    .get("x-ms-blob-type")
                    .and_then(|v| v.to_str().ok())
                    != Some("BlockBlob")
                {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let inm = headers.get("if-none-match").and_then(|v| v.to_str().ok());
                let im = headers.get("if-match").and_then(|v| v.to_str().ok());
                let res = if inm == Some("*") {
                    st.store.put_if_match(&key, &body, None)
                } else if let Some(exp) = im {
                    st.store.put_if_match(&key, &body, Some(exp))
                } else {
                    st.store.put(&key, &body)
                };
                match res {
                    Ok(m) => {
                        (StatusCode::CREATED, [("etag", format!("\"{}\"", m.etag))]).into_response()
                    }
                    Err(StorageError::CasConflict { .. }) => {
                        StatusCode::PRECONDITION_FAILED.into_response()
                    }
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
            axum::http::Method::DELETE => {
                let _ = st.store.delete(&key);
                StatusCode::ACCEPTED.into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    let az_state = MockAzureWireState {
        store: Arc::new(InMemoryObjectStore::new()),
        account: "acmesiemsa".to_string(),
        key: key_bytes,
        sas_sig: "WIRE_SAS_SIG".to_string(),
        bearer: "eyJ.wire-azure-entra".to_string(),
        saw_sk: Arc::new(AtomicU64::new(0)),
        saw_sas: Arc::new(AtomicU64::new(0)),
        saw_bearer: Arc::new(AtomicU64::new(0)),
    };
    let check = az_state.clone();
    let app = Router::new()
        .route("/{container}", any(az_list))
        .route("/{container}/{*key}", any(az_blob))
        .with_state(az_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    let ep = format!("http://{addr}");
    let sk_cfg = ColdTierConfig::azure_shared_key("acmesiemsa", "siem-cold", &key_b64)
        .with_endpoint(&ep)
        .with_prefix("sk")
        .with_hot_days(7);
    let sas_store = Arc::new(
        AzureBlobObjectStore::new(
            AzureBlobConfig::sas("acmesiemsa", "siem-cold", "sv=2023-11-03&sig=WIRE_SAS_SIG")
                .with_endpoint(&ep)
                .with_prefix("sas"),
        )
        .unwrap(),
    );
    let bearer_store = Arc::new(
        AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acmesiemsa", "siem-cold", "eyJ.wire-azure-entra")
                .with_endpoint(&ep)
                .with_prefix("bearer"),
        )
        .unwrap(),
    );

    tokio::task::spawn_blocking(move || {
        let probe = sk_cfg.probe();
        assert!(probe.enabled && probe.reachable);
        assert_eq!(probe.provider, ColdTierProvider::Azure);

        let sk_store = sk_cfg.build_object_store().unwrap().unwrap();
        assert_wire_object_store_lifecycle(sk_store.as_ref(), "azure-shared-key");
        assert_wire_object_store_lifecycle(sas_store.as_ref(), "azure-sas");
        assert_wire_object_store_lifecycle(bearer_store.as_ref(), "azure-bearer");
        verify_cold_parquet_offload_and_federated_duckdb(&sk_cfg, &sk_store);
    })
    .await
    .unwrap();

    assert!(check.saw_sk.load(Ordering::Relaxed) >= 20);
    assert!(check.saw_sas.load(Ordering::Relaxed) >= 12);
    assert!(check.saw_bearer.load(Ordering::Relaxed) >= 12);
    let _ = tx.send(());
}

// =============================================================================
// 2. REAL LIVE `rustfs/rustfs:latest` Docker Wire E2E Test
// =============================================================================

/// Proves LIVE on the wire against a real `rustfs/rustfs:latest` Docker container:
/// (a) `S3CompatObjectStore` (`provider=rustfs`) put/head/get_all/get_range/put_if_match CAS/list_prefix/delete;
/// (b) Cold Parquet offload + Gear-2 DuckDB federated query (hot NVMe + live RustFS cold Parquet + RBAC);
/// (c) Multi-VM `MultiVmIngestFlusher` -> live RustFS -> `StatelessSearchNode` (`NvmeLruCache`) -> `DistributedCompactorGc`.
#[tokio::test]
#[ignore = "requires live RUSTFS_LIVE_ENDPOINT"]
async fn live_rustfs_docker_wire_e2e_object_store_cold_parquet_and_multivm() {
    let endpoint = std::env::var("RUSTFS_LIVE_ENDPOINT")
        .expect("set RUSTFS_LIVE_ENDPOINT (e.g. http://127.0.0.1:19000) to run live RustFS E2E");
    let access_key = std::env::var("RUSTFS_LIVE_ACCESS_KEY")
        .unwrap_or_else(|_| "rustfsadmin".to_string());
    let secret_key = std::env::var("RUSTFS_LIVE_SECRET_KEY")
        .unwrap_or_else(|_| "rustfsadmin".to_string());
    let bucket = std::env::var("RUSTFS_LIVE_BUCKET")
        .unwrap_or_else(|_| format!("nano-e2e-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]));

    println!(
        "[RustFS Live E2E] endpoint={endpoint} bucket={bucket} access_key={access_key}"
    );

    // Create bucket live on RustFS via SigV4 `PUT /<bucket>`
    let raw_s3 = S3CompatObjectStore::new(S3Config::for_rustfs(
        &endpoint,
        &bucket,
        &access_key,
        &secret_key,
    ))
    .expect("construct S3CompatObjectStore for live RustFS");
    tokio::task::spawn_blocking(move || raw_s3.ensure_bucket())
        .await
        .unwrap()
        .expect("create bucket on live RustFS");

    // -------------------------------------------------------------------------
    // (a) `S3CompatObjectStore` (`provider=rustfs`) live wire conformance + CAS
    // -------------------------------------------------------------------------
    let cold_cfg = ColdTierConfig::rustfs(&endpoint, &bucket, &access_key, &secret_key)
        .with_prefix("e2e-cold")
        .with_hot_days(7);
    let cold_store = cold_cfg.build_object_store().unwrap().unwrap();

    let probe_cfg = cold_cfg.clone();
    let probe = tokio::task::spawn_blocking(move || probe_cfg.probe())
        .await
        .unwrap();
    assert!(probe.enabled && probe.reachable, "live RustFS probe failed: {probe:?}");
    assert_eq!(probe.provider, ColdTierProvider::RustFs);
    println!(
        "[RustFS Live E2E] (a) probe OK: {} ({} ms)",
        probe.message, probe.latency_ms
    );

    let store_a = Arc::clone(&cold_store);
    tokio::task::spawn_blocking(move || {
        assert_wire_object_store_lifecycle(store_a.as_ref(), "live-rustfs");
    })
    .await
    .unwrap();
    println!("[RustFS Live E2E] (a) put/head/get_all/get_range/put_if_match CAS/list_prefix/delete VERIFIED LIVE");

    // -------------------------------------------------------------------------
    // (b) Cold Parquet offload + Gear-2 DuckDB federated query LIVE on RustFS
    // -------------------------------------------------------------------------
    let cfg_b = cold_cfg.clone();
    let store_b = Arc::clone(&cold_store);
    tokio::task::spawn_blocking(move || {
        verify_cold_parquet_offload_and_federated_duckdb(&cfg_b, &store_b);
    })
    .await
    .unwrap();
    println!("[RustFS Live E2E] (b) Cold Parquet offload + Gear-2 DuckDB federated query + RBAC VERIFIED LIVE");

    // -------------------------------------------------------------------------
    // (c) Multi-VM `MultiVmIngestFlusher` -> live RustFS -> `StatelessSearchNode`
    //     (`NvmeLruCache`) -> `DistributedCompactorGc` (L1->L2 + tombstone + orphan)
    // -------------------------------------------------------------------------
    let mv_cfg = ColdTierConfig::rustfs(&endpoint, &bucket, &access_key, &secret_key)
        .with_prefix("e2e-multivm");
    let mv_store = mv_cfg.build_object_store().unwrap().unwrap();
    let uri_base = format!("rustfs://{bucket}/e2e-multivm");
    let catalog = Arc::new(InMemorySegmentCatalog::new());

    let wal1 = tempfile::tempdir().unwrap();
    let wal2 = tempfile::tempdir().unwrap();
    let mut fcfg1 = MultiVmFlusherConfig::new("ingest-live-1", wal1.path());
    fcfg1.uri_base = uri_base.clone();
    fcfg1.format = SegmentFormat::Parquet;
    let mut fcfg2 = MultiVmFlusherConfig::new("ingest-live-2", wal2.path());
    fcfg2.uri_base = uri_base.clone();
    fcfg2.format = SegmentFormat::Parquet;

    let flusher1 = MultiVmIngestFlusher::open(fcfg1, Arc::clone(&mv_store), catalog.clone()).unwrap();
    let flusher2 = MultiVmIngestFlusher::open(fcfg2, Arc::clone(&mv_store), catalog.clone()).unwrap();

    let now_ms = chrono::Utc::now().timestamp_millis();
    let batch1 = vec![
        make_record(now_ms - 6_000, 3002, "okta_auth", "auth-node-1", 100, 101),
        make_record(now_ms - 5_000, 3002, "okta_auth", "auth-node-1", 200, 102),
        make_record(now_ms - 4_000, 3002, "okta_auth", "auth-node-1", 300, 103),
    ];
    let batch2 = vec![
        make_record(now_ms - 3_000, 3002, "okta_auth", "auth-node-2", 400, 104),
        make_record(now_ms - 2_000, 3002, "okta_auth", "auth-node-2", 500, 105),
        make_record(now_ms - 1_000, 3002, "okta_auth", "auth-node-2", 600, 106),
    ];
    assert_eq!(flusher1.ingest_and_flush(batch1).await.unwrap().segments_flushed, 1);
    assert_eq!(flusher2.ingest_and_flush(batch2).await.unwrap().segments_flushed, 1);

    // Plant an unreferenced orphan object directly on live RustFS
    let orphan_key = "segments/node=crashed-live-vm/day=2026-11-27/seg_orphan_live.parquet";
    let mv_store_orphan = Arc::clone(&mv_store);
    tokio::task::spawn_blocking(move || mv_store_orphan.put(orphan_key, b"orphan-live-bytes"))
        .await
        .unwrap()
        .expect("plant orphan object on live RustFS");

    // StatelessSearchNode cold miss -> fetches both L1 Parquet segments from live RustFS into NvmeLruCache
    let cache_dir = tempfile::tempdir().unwrap();
    let nvme_cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 64 * 1024 * 1024).unwrap());
    let search_node = StatelessSearchNode::new(
        "search-live-1",
        catalog.clone(),
        Arc::clone(&mv_store),
        Arc::clone(&nvme_cache),
    );
    let q_cold = search_node
        .query_npl(
            "* | stats count, sum(traffic.bytes) as total_bytes",
            &CatalogFilter::default(),
            &RbacScope::default(),
        )
        .await
        .expect("StatelessSearchNode cold query over live RustFS");
    assert_eq!(q_cold.segments_queried, 2);
    assert_eq!(q_cold.cache_misses, 2);
    assert_eq!(q_cold.cache_hits, 0);
    assert_eq!(q_cold.rows[0]["count"], json!(6));
    assert_eq!(q_cold.rows[0]["total_bytes"], json!(2100.0));

    // Repeat query serves 100% from NvmeLruCache (0 remote RustFS misses!)
    let q_warm = search_node
        .query_npl(
            "* | stats count, sum(traffic.bytes) as total_bytes",
            &CatalogFilter::default(),
            &RbacScope::default(),
        )
        .await
        .expect("StatelessSearchNode warm cache query");
    assert_eq!(q_warm.cache_hits, 2);
    assert_eq!(q_warm.cache_misses, 0);
    assert_eq!(q_warm.rows[0]["count"], json!(6));

    // DistributedCompactorGc: cycle 1 compacts 2 L1 -> 1 L2 on live RustFS
    let scratch = tempfile::tempdir().unwrap();
    let mut comp_cfg = CompactorGcConfig::new("compactor-live-1", scratch.path());
    comp_cfg.uri_base = uri_base;
    comp_cfg.min_segments_to_compact = 2;
    comp_cfg.output_format = SegmentFormat::Parquet;
    comp_cfg.gc_grace_secs = 10;
    comp_cfg.orphan_grace_secs = 60;

    let compactor = DistributedCompactorGc::new(comp_cfg, catalog.clone(), Arc::clone(&mv_store));
    let rep1 = compactor.run_cycle(now_ms + 5_000).await.unwrap();
    assert!(rep1.acquired_leadership);
    assert_eq!(rep1.l1_segments_compacted, 2);
    assert_eq!(rep1.l2_segments_written, 1);
    assert_eq!(rep1.rows_compacted, 6);

    // Cycle 2 past grace windows sweeps BOTH tombstoned L1 objects AND the planted orphan off live RustFS!
    let rep2 = compactor.run_cycle(now_ms + 300_000).await.unwrap();
    assert_eq!(rep2.tombstones_gc_deleted, 2);
    assert_eq!(rep2.orphans_swept, 1);

    // Post-compaction StatelessSearchNode queries the single compacted L2 segment from live RustFS!
    let q_post = search_node
        .query_npl(
            "* | stats count, sum(traffic.bytes) as total_bytes",
            &CatalogFilter::default(),
            &RbacScope::default(),
        )
        .await
        .expect("StatelessSearchNode post-compaction query");
    assert_eq!(q_post.segments_queried, 1);
    assert_eq!(q_post.rows[0]["count"], json!(6));
    assert_eq!(q_post.rows[0]["total_bytes"], json!(2100.0));

    // Clean up remaining live test objects
    let mv_cleanup = Arc::clone(&mv_store);
    tokio::task::spawn_blocking(move || {
        if let Ok(objs) = mv_cleanup.list_prefix("") {
            for o in objs {
                let _ = mv_cleanup.delete(&o.key);
            }
        }
    })
    .await
    .unwrap();

    println!(
        "[RustFS Live E2E] (c) Multi-VM IngestFlusher -> Live RustFS -> StatelessSearchNode (NvmeLruCache) -> DistributedCompactorGc (compacted={} -> l2={}, tombstones_gc={}, orphans_swept={}) VERIFIED LIVE!",
        rep1.l1_segments_compacted,
        rep1.l2_segments_written,
        rep2.tombstones_gc_deleted,
        rep2.orphans_swept,
    );
}
