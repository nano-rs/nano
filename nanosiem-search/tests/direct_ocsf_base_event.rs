// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end verification that OCSF Base Events (`class_uid: 0`) ingested through
//! `POST /v1/direct-ocsf` flow cleanly through `nano-spool` WAL/segments into
//! `nanosiem-search`'s `NanoOcsfBackend` (Gear 1, Gear 2 DuckDB, UUIDv8 `/api/search/log`,
//! and `ScopeSet` RBAC) in BOTH Open and Enterprise (`--features enterprise`) builds.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, SecondsFormat, Utc};
use nano_spool::ingest::{
    serve_with_config, DynamicIngestToken, DynamicIngestTokenStore, EnrichmentGrant,
    FallibleIngestSink, IngestMode, IngestServerConfig, ParserRegistry,
};
use nano_spool::storage::{LiveIngestConfig, LiveIngestPipeline};
use nanosiem_core::auth::{ScopeSet, TokenClaims};
use nanosiem_core::DualPool;
use nanosiem_search::{
    create_router, AuthContext, AuthState, NanoOcsfBackend, SearchConfig, SearchMetrics,
    SearchState,
};
use serde_json::{json, Value};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower::ServiceExt;
use uuid::Uuid;

async fn tcp_http_post(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect ingest server");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    stream.flush().await.expect("flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("HTTP status code");
    let body_json = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    (status, head, body_json)
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fmt_rfc3339(ts_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .expect("valid timestamp")
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn sha256_hex(input: &[u8]) -> String {
    sha2::Sha256::digest(input)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn auth_context(denied_sources: &[&str], signals_view: bool) -> AuthContext {
    let mut permissions = vec!["search:execute".to_string(), "audit:view".to_string()];
    if signals_view {
        permissions.push("detections:view".to_string());
    }
    let mut auth = AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "direct-ocsf-base-test".to_string(),
        aud: "direct-ocsf-base-test".to_string(),
        sub: Uuid::now_v7(),
        roles: vec!["analyst".to_string()],
        permissions,
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "access".to_string(),
    });
    let denied: BTreeSet<String> = denied_sources.iter().map(|s| (*s).to_string()).collect();
    let mut scope = ScopeSet::from_denied(denied);
    if !signals_view {
        scope = scope.with_signals_denied(true);
    }
    auth.denied_sources = scope;
    auth
}

async fn post_search(app: &axum::Router, path: &str, payload: &Value, auth: AuthContext) -> (StatusCode, Value) {
    let bytes = serde_json::to_vec(payload).expect("serialize request");
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(bytes))
        .expect("build request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))));
    req.extensions_mut().insert(auth);

    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("read body");
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_ocsf_base_event_is_searchable_and_rbac_enforced_through_nanosiem_search() {
    let tmp = TempDirGuard::new("direct_ocsf_search_e2e");
    let data_dir = tmp.path().to_path_buf();

    let mut cfg = LiveIngestConfig::new(&data_dir);
    cfg.flush_secs = 1;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    let (store_sink, live_handle) =
        LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled())
            .expect("start LiveIngestPipeline");
    let sink: FallibleIngestSink =
        Arc::new(move |batch| store_sink(batch).map_err(anyhow::Error::msg));

    const DIRECT_TOK: &str = "tenzir-direct-ocsf-base-test-token";
    let tokens = Arc::new(DynamicIngestTokenStore::new());
    tokens
        .replace_tokens(vec![DynamicIngestToken {
            id: "tenzir-direct".to_string(),
            token_hash: sha256_hex(DIRECT_TOK.as_bytes()),
            tenant_id: None, // default tenant (single-tenant NanoOcsfBackend)
            source_type: Some("tenzir_base_feed".to_string()),
            enabled: true,
            ingest_mode: IngestMode::DirectOcsf,
            ..Default::default()
        }])
        .expect("install token");

    let ingest_server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            allow_unauthenticated_ingest: false,
            dynamic_tokens: Some(tokens),
            fallible_sink: Some(sink),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .expect("start ingest server");

    let now_ms = Utc::now().timestamp_millis();
    let base_ev = json!({
        "class_uid": 0,
        "category_uid": 0,
        "activity_id": 0,
        "type_uid": 0,
        "severity_id": 1,
        "time": now_ms - 5_000,
        "device": { "hostname": "tenzir-edge-01" },
        "metadata": { "version": "1.10.0" },
        "message": "tenzir base event visible in search",
        "unmapped": { "pipeline": "tenzir_v6", "raw_tag": "base-tag-99" }
    });
    let auth_ev = json!({
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": 300201,
        "severity_id": 1,
        "time": now_ms - 4_000,
        "metadata": { "version": "1.10.0" },
        "message": "tenzir auth event alongside base",
        "user": { "name": "alice" }
    });
    let ndjson = format!("{base_ev}\n{auth_ev}\n");

    let auth_hdr = format!("Bearer {DIRECT_TOK}");
    let (ingest_status, ingest_head, body) = tcp_http_post(
        ingest_server.addr,
        "/v1/direct-ocsf",
        &[
            ("Authorization", auth_hdr.as_str()),
            ("Content-Type", "application/x-ndjson"),
        ],
        ndjson.as_bytes(),
    )
    .await;
    assert_eq!(ingest_status, 200, "{body}");
    assert!(
        !ingest_head.to_ascii_lowercase().contains("x-nano-rejected-events"),
        "clean batch must not emit X-Nano-Rejected-Events: {ingest_head}"
    );
    assert_eq!(body["accepted"], 2, "{body}");
    assert_eq!(body["rejected"], 0, "{body}");
    assert_eq!(body["unknown_quarantined"], 0, "{body}");

    live_handle.flush_now().expect("flush WAL to segment");

    let dual_pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem")
        .expect("standalone DualPool");
    let backend = Arc::new(NanoOcsfBackend::open(&data_dir).expect("open NanoOcsfBackend"));
    let search_state =
        SearchState::new_standalone(dual_pool, AuthState::disabled(), Arc::clone(&backend)).await;
    let (search_metrics, prometheus_layer) = SearchMetrics::new();
    let search_cfg = SearchConfig {
        port: 0,
        cors_origins: vec!["http://localhost:5173".to_string()],
        nano_ocsf_data_dir: Some(data_dir.clone()),
        nano_ocsf_standalone: true,
        role: Default::default(),
    };
    let app = create_router(search_state, search_metrics, prometheus_layer, &search_cfg);

    let time_range = json!({
        "start": fmt_rfc3339(now_ms - 60_000),
        "end": fmt_rfc3339(now_ms + 60_000),
    });

    // 1. Unrestricted (Open & Enterprise admin): Base Event is visible across class_uid=0,
    //    message, metadata.log_source, unmapped.*, AND Gear-2 DuckDB `eventstats`!
    let mut base_event_id = String::new();
    for (query, require_gear2) in [
        ("class_uid=0", false),
        (r#"message="tenzir base event visible in search""#, false),
        (r#"class_uid=0 metadata.log_source="tenzir_base_feed""#, false),
        (r#"unmapped.raw_tag="base-tag-99""#, false),
        (r#"class_uid=0 | sort -device.hostname | head 10001"#, true),
    ] {
        let (st, res) = post_search(
            &app,
            "/api/search",
            &json!({
                "query": query,
                "time_range": time_range,
                "limit": 20,
                "include_sql": true
            }),
            auth_context(&[], true),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "query `{query}` failed: {res}");
        if require_gear2 {
            assert!(
                res["generated_sql"]
                    .as_str()
                    .is_some_and(|s| s.contains("executed_gear=gear2-duckdb")),
                "expected gear2-duckdb execution for `{query}`: {res}"
            );
        }
        let results = res["results"].as_array().expect("results array");
        assert_eq!(results.len(), 1, "query `{query}` expected 1 Base Event: {res}");
        assert_eq!(results[0]["class_uid"], json!(0), "{res}");
        assert_eq!(results[0]["metadata.log_source"], json!("tenzir_base_feed"), "{res}");
        if base_event_id.is_empty() {
            base_event_id = results[0]["id"].as_str().unwrap_or_default().to_string();
        }
    }
    assert!(!base_event_id.is_empty(), "Base Event must carry a UUIDv8 id");

    // 2. Single-GET UUIDv8 point lookup (`/api/search/log`) resolves the Base Event cleanly.
    let (st_log, log_res) = post_search(
        &app,
        "/api/search/log",
        &json!({ "id": base_event_id, "time_range": time_range }),
        auth_context(&[], true),
    )
    .await;
    assert_eq!(st_log, StatusCode::OK, "{log_res}");
    assert_eq!(log_res["event"]["class_uid"], json!(0), "{log_res}");
    assert_eq!(
        log_res["event"]["message"],
        json!("tenzir base event visible in search"),
        "{log_res}"
    );
    assert_eq!(
        log_res["event"]["unmapped"]["raw_tag"],
        json!("base-tag-99"),
        "{log_res}"
    );

    // 3. Enterprise RBAC: denying a DIFFERENT source AND denying detections:view (`signals_denied`)
    //    MUST NOT hide our `tenzir_base_feed` Base Event!
    let (st_other, res_other) = post_search(
        &app,
        "/api/search",
        &json!({
            "query": "class_uid=0",
            "time_range": time_range,
            "limit": 20
        }),
        auth_context(&["unrelated_secret_source"], false),
    )
    .await;
    assert_eq!(st_other, StatusCode::OK, "{res_other}");
    assert_eq!(
        res_other["results"].as_array().unwrap().len(),
        1,
        "Base Event with named source must remain visible when another source is denied: {res_other}"
    );

    // 4. Enterprise RBAC: denying `tenzir_base_feed` MUST hide the Base Event (and fail-closed on /log).
    let (st_denied, res_denied) = post_search(
        &app,
        "/api/search",
        &json!({
            "query": "class_uid=0",
            "time_range": time_range,
            "limit": 20
        }),
        auth_context(&["tenzir_base_feed"], true),
    )
    .await;
    assert_eq!(st_denied, StatusCode::OK, "{res_denied}");
    assert_eq!(
        res_denied["results"].as_array().unwrap().len(),
        0,
        "Base Event must be hidden when its source is RBAC-denied: {res_denied}"
    );
    let (st_log_denied, log_denied) = post_search(
        &app,
        "/api/search/log",
        &json!({ "id": base_event_id, "time_range": time_range }),
        auth_context(&["tenzir_base_feed"], true),
    )
    .await;
    assert_eq!(st_log_denied, StatusCode::OK, "{log_denied}");
    assert!(
        log_denied["event"].is_null(),
        "UUIDv8 /api/search/log must return event: null for RBAC-blocked Base Event: {log_denied}"
    );

    // 5. Parser health (`siem_health_nano_snapshot`) on REAL live HTTP-ingested direct Base Events:
    //    Send a batch carrying vendor `unmapped._fingerprint` and a Base Event with no `message`,
    //    flush to segments, and confirm `tenzir_base_feed` stays 100% classified and NOT flagged
    //    as an unparsed source.
    let base_with_fp = json!({
        "class_uid": 0,
        "category_uid": 0,
        "activity_id": 0,
        "type_uid": 0,
        "severity_id": 1,
        "time": now_ms - 3_000,
        "metadata": { "version": "1.10.0" },
        "message": "tenzir base event carrying vendor fingerprint",
        "unmapped": { "_fingerprint": "tenzir-upstream-fp-1" }
    });
    let base_no_msg = json!({
        "class_uid": 0,
        "category_uid": 0,
        "activity_id": 0,
        "type_uid": 0,
        "severity_id": 1,
        "time": now_ms - 2_000,
        "metadata": { "version": "1.10.0" },
        "unmapped": { "custom_metric": 42 }
    });
    let health_ndjson = format!("{base_with_fp}\n{base_no_msg}\n");
    let (h_st, _h_head, h_body) = tcp_http_post(
        ingest_server.addr,
        "/v1/direct-ocsf",
        &[
            ("Authorization", auth_hdr.as_str()),
            ("Content-Type", "application/x-ndjson"),
        ],
        health_ndjson.as_bytes(),
    )
    .await;
    assert_eq!((h_st, &h_body["accepted"]), (200, &json!(2)), "{h_body}");
    live_handle.flush_now().expect("flush health Base Events");

    let health = backend
        .siem_health_nano_snapshot(&ScopeSet::unrestricted(), Utc::now())
        .await
        .expect("siem_health_nano_snapshot");
    let cov = health
        .field_coverage
        .iter()
        .find(|c| c.source_type == "tenzir_base_feed")
        .expect("tenzir_base_feed in field_coverage");
    assert!(
        (cov.event_type_filled_pct - 100.0).abs() < 0.01,
        "live HTTP direct Base Events (with _fingerprint & without message) must be 100% classified: {cov:?}"
    );
    assert!(
        !health
            .high_ext_sources
            .iter()
            .any(|s| s.source_type == "tenzir_base_feed"),
        "healthy direct Base Events must not be flagged in high_ext_sources: {:?}",
        health.high_ext_sources
    );
}
