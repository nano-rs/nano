// SPDX-License-Identifier: AGPL-3.0-or-later

//! R2 C5 fix proof (decision delegated by Dan): an empty `rbac` no longer widens a query to all
//! tenants, and the full catalog listing needs the admin-scope token. TLS on the internal RPC is
//! still open (see FIX-LOG Needs design), so `r2_bug_c5_*` keeps failing on its https check.

#[tokio::test]
async fn r2fix_c5_empty_rbac_is_refused_and_cross_tenant_read_needs_admin_token() {
    use nano_spool::storage::{
        serve_stateless_search_with_tokens, ScopedInternalTokens, InMemorySegmentCatalog, LocalFsObjectStore,
        MultiVmFlusherConfig, MultiVmIngestFlusher, NvmeLruCache, ObjectStore, SegmentFormat,
        StatelessSearchNode, NANO_INTERNAL_TOKEN_HEADER,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use std::sync::Arc;

    let store_dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir.path()).unwrap());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let local = tempfile::tempdir().unwrap();
    let mut cfg = MultiVmFlusherConfig::new("r2g-ingest-1", local.path());
    cfg.uri_base = format!("file://{}", store_dir.path().display());
    cfg.format = SegmentFormat::Seg;
    let flusher = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), catalog.clone()).unwrap();

    let now = chrono::Utc::now().timestamp_millis();
    let mut batch = Vec::new();
    for (t_idx, tenant) in ["tenant-a", "tenant-b"].iter().enumerate() {
        for i in 0..5u64 {
            let ts = now - 60_000 + (i as i64) * 10;
            let payload = serde_json::json!({
                "class_uid": 3002, "category_uid": 3, "activity_id": 1, "status_id": 1,
                "user": {"name": format!("{tenant}-user-{i}")},
                "raw_data": format!("{tenant} secret row {i}")
            });
            let mut rec = OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, (t_idx as u64) * 1000 + i),
                event_time_ms: ts,
                ingest_time_ms: ts + 1,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 12,
                source_type: "okta_auth".to_string(),
                wire_bytes: 64,
                payload,
                matched_rule_ids: Vec::new(),
            };
            rec.stamp_authoritative_tenant_id(tenant);
            batch.push(rec);
        }
    }
    let rep = flusher.ingest_and_flush(batch).await.unwrap();
    println!("flushed segments={} rows={}", rep.segments_flushed, rep.rows_flushed);

    let cache_dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 16 * 1024 * 1024).unwrap());
    let node = Arc::new(StatelessSearchNode::new("r2g-search-1", catalog.clone(), store.clone(), cache));
    let token = "r2g-one-shared-control-token";
    let srv = serve_stateless_search_with_tokens(
        "127.0.0.1:18961".parse().unwrap(),
        Arc::clone(&node),
        ScopedInternalTokens::new(None, Some(token.to_string()), Some("r2fix-admin".to_string()), None),
    )
    .await
    .unwrap();
    let http = reqwest::Client::new();
    let base = srv.base_url();
    println!("search RPC base url (scheme shows transport): {base}");

    // (c) caller-supplied rbac `{}` => all tenants.
    let all: serde_json::Value = http
        .post(format!("{base}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .json(&serde_json::json!({"npl": "* | stats count", "rbac": {}}))
        .send().await.unwrap().json().await.unwrap();
    let scoped_a: serde_json::Value = http
        .post(format!("{base}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .json(&serde_json::json!({"npl": "* | stats count", "rbac": {"tenant_id": "tenant-a"}}))
        .send().await.unwrap().json().await.unwrap();
    let all_count = all["rows"][0]["count"].as_u64().unwrap_or(0);
    let a_count = scoped_a["rows"][0]["count"].as_u64().unwrap_or(0);
    println!("rbac={{}} => count={all_count}; rbac={{tenant_id: tenant-a}} => count={a_count}");

    // (d) catalog listing is not tenant scoped.
    let segs: serde_json::Value = http
        .get(format!("{base}/catalog/segments"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .send().await.unwrap().json().await.unwrap();
    let tenants: std::collections::BTreeSet<String> = segs
        .as_array().cloned().unwrap_or_default().iter()
        .flat_map(|s| s["tenant_ids"].as_array().cloned().unwrap_or_default())
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    println!("/catalog/segments tenants visible to one token: {tenants:?}");

    // (b) the same token passes the admin scope.
    let metrics_status = http
        .get(format!("{base}/metrics"))
        .header(NANO_INTERNAL_TOKEN_HEADER, token)
        .send().await.unwrap().status();
    println!("/metrics (admin scope) with the query token: {metrics_status}");
    let admin_all: serde_json::Value = reqwest::Client::new()
        .post(format!("{base}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, "r2fix-admin")
        .json(&serde_json::json!({"npl": "* | stats count", "rbac": {}, "all_tenants": true}))
        .send().await.unwrap().json().await.unwrap();
    srv.shutdown().await;
    drop(flusher);

    println!("admin all_tenants count = {:?}", admin_all["rows"][0]["count"]);
    assert_eq!(all_count, 0, "empty rbac with the query token must be refused, not read all tenants");
    assert_eq!(a_count, 5);
    assert!(tenants.is_empty(), "the query token must not list the full catalog");
    assert_eq!(admin_all["rows"][0]["count"].as_u64(), Some(10), "explicit admin cross-tenant read");
}
