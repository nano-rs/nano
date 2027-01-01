// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5993: Full-Stack Zero-ClickHouse, Zero-Postgres, Zero-Vector HTTP Integration Test Suite.
//!
//! Boots a REAL in-process `nano-spool` Auto-OCSF HTTP ingest + crash-safe NVMe WAL +
//! atomic manifest + Day-1 IPinfo/IOC enricher + prevalence node AND a REAL
//! `nanosiem_search::create_router` backed by `NanoOcsfBackend` + `DualPool::new_lazy_standalone`.
//!
//! Verifies all 9 end-to-end UI contract gates over real HTTP JSON & SSE payloads:
//!   1. `GET /health` & `GET /ready` (`200 OK`, zero ClickHouse)
//!   2. Live HTTP ingest (Sysmon, CloudTrail, Apache, Okta + sensitive source) -> searchable <= 3s
//!   3. Raw `*` search (UUIDv8 `id`, ISO `timestamp`, `source_type`, `histogram`, `total_count`,
//!      pagination), UDM aliases (`src_ip`, `dest_ip`, `user`, `command_line`, `enriched_dest_country`),
//!      native OCSF + virtual ISO-3166 country_name/ASN, Tier-A `header-only`, Tier-B `gear1-rust`
//!      (`top`, `timechart`, `prevalence`), and Gear-2 DuckDB (`eventstats`)
//!   4. `POST /api/search/explain` (`header-only` / `gear1-rust` / `gear2-duckdb`)
//!   5. `POST /api/search/log` (UUIDv8 single-GET lossless OCSF JSON reconstruction)
//!   6. `POST /api/search/field-inventory`, `/api/search/field-stats`, `/api/search/field-values`
//!   7. `POST /api/search/stream` (real SSE stream yielding `started`, `rows`, `metadata`, `completed`, `done`)
//!   8. RBAC `ScopeSet` deny-list enforcement (`0` events, `0` leaked fields, `0` fetch-by-id/stream leaks)
//!   9. Crash-recovery WAL (`kill -9` + torn trailing frame -> `recover_wal_dir` -> 100% searchable)
//!      & L0->L1 compaction with replayed duplicate batches (`0` duplicate counts via `/api/search`)

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, SecondsFormat, Utc};
use nano_spool::ingest::{
    deterministic_source_type_id, serve_with_config, EnrichmentGrant, IngestEnricher,
    IngestServerConfig,
    IngestResponse, ParserRegistry, DEFAULT_PARSERS_DIR,
};
use nano_spool::storage::{
    compact_l0_segments, recover_wal_dir, write_segment_atomic_with_sidecar, LiveIngestConfig,
    LiveIngestPipeline, ManifestCoordinator, ManifestSegmentEntry, WalWriter, WriterConfig,
    TIER_L0, WAL_FRAME_MAGIC,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use nanosiem_core::auth::{ScopeSet, TokenClaims};
use nanosiem_core::DualPool;
use nanosiem_search::{
    create_router, AuthContext, AuthState, NanoOcsfBackend, SearchConfig, SearchMetrics,
    SearchState,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use uuid::Uuid;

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

/// Minimal HTTP/1.1 client over real `tokio::net::TcpStream` (no extra crate deps).
/// Handles both `Content-Length` and `Transfer-Encoding: chunked` (used by SSE & streaming).
const INTERNAL_TOKEN: &str = "nano-ocsf-e2e-internal";

async fn tcp_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to local HTTP server");

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request headers");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write request body");
    }
    stream.flush().await.expect("flush request");

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .expect("read HTTP response");

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header delimiter");
    let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let body_raw = &raw[header_end + 4..];

    let status: u16 = head_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("HTTP status code");

    let is_chunked = head_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let decoded = if is_chunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };

    (status, head_str, decoded)
}

fn decode_chunked_body(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16).unwrap_or(0);
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        let take = chunk_len.min(input.len());
        out.extend_from_slice(&input[..take]);
        input = &input[take..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

async fn http_get_json(addr: SocketAddr, path: &str) -> (u16, Value) {
    let (status, _head, body) = tcp_http_request(addr, "GET", path, None, &[], b"").await;
    let json = serde_json::from_slice(&body).unwrap_or_else(|e| {
        panic!(
            "invalid JSON on GET {path} (status={status}): {e} | body={}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, json)
}

async fn http_post_json(addr: SocketAddr, path: &str, payload: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(payload).expect("serialize JSON request");
    let (status, _head, body) = tcp_http_request(
        addr,
        "POST",
        path,
        Some("application/json"),
        &[],
        &bytes,
    )
    .await;
    let json = serde_json::from_slice(&body).unwrap_or_else(|e| {
        panic!(
            "invalid JSON on POST {path} (status={status}): {e} | body={}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, json)
}

/// Call `create_router` directly via `tower::ServiceExt::oneshot` with an injected
/// `AuthContext` (for RBAC `ScopeSet` deny-list HTTP verification) and loopback `ConnectInfo`.
async fn oneshot_post_with_auth(
    app: &axum::Router,
    path: &str,
    payload: &Value,
    auth: AuthContext,
) -> (StatusCode, Vec<u8>) {
    let bytes = serde_json::to_vec(payload).expect("serialize request body");
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(bytes))
        .expect("build request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    req.extensions_mut().insert(auth);

    let resp = app.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("collect response body")
        .to_vec();
    (status, body)
}

fn scoped_auth_context(denied_sources: &[&str]) -> AuthContext {
    let mut auth = AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "nano-ocsf-e2e".to_string(),
        aud: "nano-ocsf-e2e".to_string(),
        sub: Uuid::now_v7(),
        roles: vec!["analyst".to_string()],
        permissions: vec![
            "search:execute".to_string(),
            "audit:view".to_string(),
            "detections:view".to_string(),
        ],
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "access".to_string(),
    });
    let denied: BTreeSet<String> = denied_sources.iter().map(|s| (*s).to_string()).collect();
    auth.denied_sources = ScopeSet::from_denied(denied);
    auth
}

fn fmt_rfc3339(ts_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .expect("valid timestamp")
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn fmt_apache_ts(ts_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .expect("valid timestamp")
        .format("%d/%b/%Y:%H:%M:%S +0000")
        .to_string()
}

fn make_direct_ocsf_record(
    class_uid: u32,
    event_time_ms: i64,
    source_type: &str,
    hostname: &str,
    raw_marker: &str,
    extra_unmapped: Option<(&str, &str)>,
    seq: u64,
) -> OcsfRecord {
    let source_type_id = deterministic_source_type_id(source_type);
    let id = mint_uuidv8(event_time_ms, class_uid, 0, seq);
    let uid = Uuid::from_bytes(id).to_string();
    let mut unmapped = serde_json::Map::new();
    if let Some((k, v)) = extra_unmapped {
        unmapped.insert(k.to_string(), Value::String(v.to_string()));
    }
    let payload = json!({
        "class_uid": class_uid,
        "category_uid": class_uid / 1000,
        "activity_id": 1,
        "type_uid": class_uid * 100 + 1,
        "severity_id": 1,
        "status_id": 1,
        "time": event_time_ms,
        "message": raw_marker,
        "raw_data": raw_marker,
        "device": { "hostname": hostname },
        "metadata": {
            "version": "1.9.0",
            "uid": uid,
            "log_source": source_type,
            "product": { "name": source_type, "vendor_name": "NanoTest" }
        },
        "unmapped": Value::Object(unmapped)
    });
    let wire_bytes = payload.to_string().len();
    OcsfRecord {
        id,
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

/// Full-stack end-to-end HTTP verification against REAL `nano-spool` ingest +
/// WAL + manifest + enricher + prevalence AND REAL `nanosiem_search::create_router`
/// with ZERO ClickHouse, ZERO Postgres, and ZERO Vector.
#[tokio::test]
async fn full_stack_zero_clickhouse_http_ui_e2e() {
    let tmp = TempDirGuard::new("nano_ocsf_full_e2e");
    let data_dir = tmp.path().to_path_buf();

    // -------------------------------------------------------------------------
    // Boot real in-process nano-spool ingest + WAL + manifest + enricher + prevalence
    // -------------------------------------------------------------------------
    let (registry, load_report) =
        ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR).expect("load real OCSF VRL parsers");
    assert!(
        load_report.compiled_ok >= 63,
        "expected >= 63 compiled real OCSF parsers, got {}",
        load_report.compiled_ok
    );
    let registry = Arc::new(registry);
    let enricher = Arc::new(IngestEnricher::demo_builtin());
    let grant = EnrichmentGrant::all_enabled();

    let mut ingest_cfg = LiveIngestConfig::new(&data_dir);
    ingest_cfg.flush_secs = 1; // periodic flush every 1s so live events appear in <= 3s
    ingest_cfg.wal_enabled = true;
    ingest_cfg.compact_threshold = 8;

    let (sink, live_handle) =
        LiveIngestPipeline::start(ingest_cfg, Some(Arc::clone(&enricher)), grant)
            .expect("start LiveIngestPipeline");

    let ingest_server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&registry),
        Some(sink),
        IngestServerConfig {
            shard_id: 0,
            enricher: Some(Arc::clone(&enricher)),
            enrichment_grant: grant,
            allow_unauthenticated_ingest: true,
            internal_control_token: Some(INTERNAL_TOKEN.to_string()),
            ..IngestServerConfig::default()
        },
    )
    .await
    .expect("bind ingest HTTP front door");
    let ingest_addr = ingest_server.addr;

    // -------------------------------------------------------------------------
    // Boot real nanosiem_search::create_router (ZERO ClickHouse, ZERO Postgres, ZERO Vector)
    // -------------------------------------------------------------------------
    let dual_pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem")
        .expect("create lazy standalone DualPool");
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

    let search_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral nanosiem-search listener");
    let search_addr = search_listener.local_addr().expect("search local addr");
    let (search_shutdown_tx, search_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let app_for_serve = app.clone();
    let search_server_task = tokio::spawn(async move {
        let make_svc = app_for_serve.into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(search_listener, make_svc)
            .with_graceful_shutdown(async move {
                let _ = search_shutdown_rx.await;
            })
            .await;
    });

    // =========================================================================
    // 1. GET /health & GET /ready — 200 OK with ZERO ClickHouse!
    // =========================================================================
    let (health_status, health_json) = http_get_json(search_addr, "/health").await;
    assert_eq!(health_status, 200, "GET /health must return 200 OK");
    assert_eq!(health_json["status"], "ok");
    assert!(
        health_json["nano_ocsf"].is_object(),
        "GET /health should report nano_ocsf store summary: {health_json}"
    );

    let (ready_status, ready_json) = http_get_json(search_addr, "/ready").await;
    assert_eq!(ready_status, 200, "GET /ready must return 200 OK");
    assert_eq!(ready_json["ready"], true);

    let (ingest_health_status, ingest_health_json) = http_get_json(ingest_addr, "/health").await;
    assert_eq!(ingest_health_status, 200);
    assert_eq!(ingest_health_json["status"], "ok");

    // =========================================================================
    // 2. Live Ingest -> Searchable in <= 3s via LiveOcsfStore::refresh_if_changed()
    // =========================================================================
    let now_ms = Utc::now().timestamp_millis();
    // Spread events across 3 distinct 1-minute buckets in the recent past.
    let t0 = now_ms - 180_000; // -3m
    let t1 = now_ms - 120_000; // -2m
    let t2 = now_ms - 30_000; // -30s

    let window_start = fmt_rfc3339(now_ms - 3_600_000);
    let window_end = fmt_rfc3339(now_ms + 300_000);
    let ui_time_range = json!({ "start": window_start, "end": window_end });

    // (a) Real Sysmon ProcessCreate (1007) + Sysmon NetworkConnect (4001) + CloudTrail (6003)
    //     sent via `POST /ingest` JSON array (Vector transport)
    let sysmon_proc_1 = json!({
        "event_id": 1,
        "record_id": 50001,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-ALPHA",
        "timestamp": fmt_rfc3339(t0 + 1_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoP -enc SQBFAFgA-beacon-alpha",
            "ProcessId": "4100",
            "ProcessGuid": "{aaaa-0001}",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentProcessId": "1200",
            "User": "CORP\\alice"
        }
    });
    let sysmon_proc_2 = json!({
        "event_id": 1,
        "record_id": 50002,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-ALPHA",
        "timestamp": fmt_rfc3339(t1 + 2_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -Command Get-Process",
            "ProcessId": "4101",
            "ProcessGuid": "{aaaa-0002}",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentProcessId": "1200",
            "User": "CORP\\alice"
        }
    });
    let sysmon_proc_3 = json!({
        "event_id": 1,
        "record_id": 50003,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-BETA",
        "timestamp": fmt_rfc3339(t2 + 3_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd.exe /c whoami /all",
            "ProcessId": "4102",
            "ProcessGuid": "{aaaa-0003}",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentProcessId": "1201",
            "User": "CORP\\bob"
        }
    });
    let sysmon_net_google_1 = json!({
        "event_id": 3,
        "record_id": 50004,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-ALPHA",
        "timestamp": fmt_rfc3339(t0 + 4_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\curl.exe",
            "ProcessId": "4200",
            "Protocol": "tcp",
            "SourceIp": "10.10.1.50",
            "SourcePort": "51234",
            "SourceHostname": "WKS-ALPHA",
            "DestinationIp": "8.8.8.8",
            "DestinationPort": "443",
            "DestinationHostname": "dns.google",
            "User": "CORP\\alice"
        }
    });
    let sysmon_net_google_2 = json!({
        "event_id": 3,
        "record_id": 50005,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-BETA",
        "timestamp": fmt_rfc3339(t1 + 5_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\curl.exe",
            "ProcessId": "4201",
            "Protocol": "tcp",
            "SourceIp": "10.10.1.51",
            "SourcePort": "51235",
            "SourceHostname": "WKS-BETA",
            "DestinationIp": "8.8.8.8",
            "DestinationPort": "443",
            "DestinationHostname": "dns.google",
            "User": "CORP\\bob"
        }
    });
    let sysmon_net_cf = json!({
        "event_id": 3,
        "record_id": 50006,
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "computer": "WKS-ALPHA",
        "timestamp": fmt_rfc3339(t2 + 6_000),
        "event_data": {
            "Image": "C:\\Windows\\System32\\curl.exe",
            "ProcessId": "4202",
            "Protocol": "tcp",
            "SourceIp": "10.10.1.50",
            "SourcePort": "51236",
            "SourceHostname": "WKS-ALPHA",
            "DestinationIp": "1.1.1.1",
            "DestinationPort": "443",
            "DestinationHostname": "one.one.one.one",
            "User": "CORP\\alice"
        }
    });
    let cloudtrail_1 = json!({
        "eventVersion": "1.08",
        "eventTime": fmt_rfc3339(t1 + 7_000),
        "eventSource": "iam.amazonaws.com",
        "eventName": "AssumeRole",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "52.10.20.30",
        "userAgent": "aws-cli/2.15",
        "recipientAccountId": "123456789012",
        "userIdentity": {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/secops/charlie"
        },
        "requestID": "REQ-E2E-1",
        "eventID": "EVT-E2E-1",
        "readOnly": false
    });
    let cloudtrail_2 = json!({
        "eventVersion": "1.08",
        "eventTime": fmt_rfc3339(t2 + 8_000),
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "52.10.20.30",
        "userAgent": "aws-cli/2.15",
        "recipientAccountId": "123456789012",
        "userIdentity": {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/secops/charlie"
        },
        "requestID": "REQ-E2E-2",
        "eventID": "EVT-E2E-2",
        "readOnly": true
    });

    // Direct OCSF restricted HR payroll source (2 events) for RBAC ScopeSet deny-list verification
    let hr_payroll_1 = json!({
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1,
        "type_uid": 600301,
        "severity_id": 2,
        "status_id": 1,
        "time": t1 + 9_000,
        "message": "HR executive payroll export accessed",
        "raw_data": "HR executive payroll export accessed by payroll-svc",
        "device": { "hostname": "hr-vault-01" },
        "actor": { "user": { "name": "payroll-svc" } },
        "api": { "operation": "ExportCompensation" },
        "metadata": {
            "version": "1.9.0",
            "log_source": "hr_payroll",
            "product": { "name": "Workday", "vendor_name": "HRCorp" }
        },
        "unmapped": {
            "salary_band": "L9-EXEC",
            "cost_center": "EXEC-001"
        }
    });
    let hr_payroll_2 = json!({
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1,
        "type_uid": 600301,
        "severity_id": 2,
        "status_id": 1,
        "time": t2 + 9_500,
        "message": "HR bonus sheet viewed",
        "raw_data": "HR bonus sheet viewed by payroll-svc",
        "device": { "hostname": "hr-vault-01" },
        "actor": { "user": { "name": "payroll-svc" } },
        "api": { "operation": "ViewBonusSheet" },
        "metadata": {
            "version": "1.9.0",
            "log_source": "hr_payroll",
            "product": { "name": "Workday", "vendor_name": "HRCorp" }
        },
        "unmapped": {
            "salary_band": "L8-VP",
            "cost_center": "EXEC-002"
        }
    });

    let ingest_t0 = Instant::now();
    let vector_batch = json!([
        sysmon_proc_1,
        sysmon_proc_2,
        sysmon_proc_3,
        sysmon_net_google_1,
        sysmon_net_google_2,
        sysmon_net_cf,
        cloudtrail_1,
        cloudtrail_2
    ]);
    let (st1, r1_val) = http_post_json(ingest_addr, "/ingest", &vector_batch).await;
    assert_eq!(st1, 200);
    let r1: IngestResponse = serde_json::from_value(r1_val).expect("IngestResponse");
    assert_eq!(r1.accepted, 8);
    assert_eq!(r1.unknown_quarantined, 0);

    // Ready-made OCSF is only taken from a caller with the internal token.
    let (st_hr, _, hr_body) = tcp_http_request(
        ingest_addr,
        "POST",
        "/ingest",
        Some("application/json"),
        &[("x-nano-internal-token", INTERNAL_TOKEN)],
        &serde_json::to_vec(&json!([hr_payroll_1, hr_payroll_2])).unwrap(),
    )
    .await;
    assert_eq!(st_hr, 200);
    let r_hr: IngestResponse = serde_json::from_slice(&hr_body).expect("IngestResponse");
    assert_eq!(r_hr.accepted, 2);
    assert_eq!(r_hr.unknown_quarantined, 0);

    // (b) Real Apache Combined access logs sent via Splunk HEC (`POST /services/collector/event`)
    let apache_1 = format!(
        r#"8.8.8.8 - dave [{}] "GET /api/v1/login HTTP/1.1" 200 512 "-" "curl/8.5.0""#,
        fmt_apache_ts(t0 + 10_000)
    );
    let apache_2 = format!(
        r#"1.1.1.1 - dave [{}] "POST /api/v1/token HTTP/1.1" 401 128 "-" "curl/8.5.0""#,
        fmt_apache_ts(t2 + 11_000)
    );
    let hec_body = format!(
        "{}\n{}\n",
        json!({ "time": (t0 + 10_000) as f64 / 1000.0, "event": apache_1 }),
        json!({ "time": (t2 + 11_000) as f64 / 1000.0, "event": apache_2 }),
    );
    let (st2, _, r2_bytes) = tcp_http_request(
        ingest_addr,
        "POST",
        "/services/collector/event",
        Some("application/json"),
        &[("Authorization", "Splunk e2e-test-token")],
        hec_body.as_bytes(),
    )
    .await;
    assert_eq!(st2, 200);
    let r2: IngestResponse = serde_json::from_slice(&r2_bytes).expect("HEC IngestResponse");
    assert_eq!(r2.accepted, 2);

    // (c) Real Okta SSO authentication logs sent via Tenzir raw NDJSON (`POST /`)
    let okta_1 = json!({
        "uuid": "e192d3c8-90a4-9911-f465-8aca249a888a",
        "published": fmt_rfc3339(t0 + 12_000),
        "eventType": "user.authentication.sso",
        "version": "0",
        "severity": "INFO",
        "displayMessage": "User single sign on to app",
        "actor": {
            "id": "00u1a2b3c4d5e6f7g8h9",
            "type": "User",
            "alternateId": "jane.doe@example.com",
            "displayName": "Jane Doe"
        },
        "client": {
            "userAgent": {
                "rawUserAgent": "Mozilla/5.0 Chrome/126.0.0.0",
                "os": "Mac OS X",
                "browser": "CHROME"
            },
            "ipAddress": "8.8.8.8"
        },
        "outcome": { "result": "SUCCESS" },
        "authenticationContext": {
            "credentialType": "SAML",
            "externalSessionId": "102Yz1aBcDeFgHiJkLmNoPqRs"
        },
        "target": [{
            "id": "0oa1a2b3c4d5e6f7g8h9",
            "type": "AppInstance",
            "alternateId": "Salesforce",
            "displayName": "Salesforce"
        }],
        "transaction": { "type": "WEB", "id": "FhG5pXqR6s7t8u9v" }
    });
    let okta_2 = json!({
        "uuid": "8b3c7d62-3a4e-33aa-9e9f-2464ce342224",
        "published": fmt_rfc3339(t1 + 13_000),
        "eventType": "user.authentication.auth_via_mfa",
        "version": "0",
        "severity": "INFO",
        "displayMessage": "Authentication of user via MFA",
        "actor": {
            "id": "00u1a2b3c4d5e6f7g8h9",
            "type": "User",
            "alternateId": "jane.doe@example.com",
            "displayName": "Jane Doe"
        },
        "client": {
            "userAgent": {
                "rawUserAgent": "Okta Verify/6.1.0",
                "os": "iOS",
                "browser": "UNKNOWN"
            },
            "ipAddress": "1.1.1.1"
        },
        "outcome": { "result": "SUCCESS" },
        "authenticationContext": {
            "authenticationProvider": "FACTOR_PROVIDER",
            "credentialType": "OTP",
            "externalSessionId": "102Yz1aBcDeFgHiJkLmNoPqRs"
        },
        "target": [{
            "id": "opf1a2b3c4d5e6f7g8h9",
            "type": "AuthenticatorEnrollment",
            "alternateId": "unknown",
            "displayName": "Okta Verify"
        }],
        "transaction": { "type": "WEB", "id": "YvT1kQpZ2m3n4o5p" }
    });
    let tenzir_body = format!(
        "{}\n{}\n",
        json!({ "message": okta_1.to_string(), "timestamp": fmt_rfc3339(t0 + 12_000), "source_type": "okta" }),
        json!({ "message": okta_2.to_string(), "timestamp": fmt_rfc3339(t1 + 13_000), "source_type": "okta" }),
    );
    let (st3, _, r3_bytes) = tcp_http_request(
        ingest_addr,
        "POST",
        "/",
        Some("application/x-ndjson"),
        &[],
        tenzir_body.as_bytes(),
    )
    .await;
    assert_eq!(st3, 200);
    let r3: IngestResponse = serde_json::from_slice(&r3_bytes).expect("Tenzir IngestResponse");
    assert_eq!(r3.accepted, 2);

    let expected_live_total: u64 = 14; // 6 Sysmon + 2 CloudTrail + 2 HR + 2 Apache + 2 Okta

    // Poll POST /api/search until all 14 events are visible automatically (must be <= 3s!).
    let mut visible_latency = Duration::MAX;
    let mut initial_search = Value::Null;
    while ingest_t0.elapsed() <= Duration::from_secs(3) {
        let (st, resp) = http_post_json(
            search_addr,
            "/api/search",
            &json!({
                "query": "*",
                "time_range": ui_time_range,
                "limit": 5,
                "offset": 0,
                "include_sql": true
            }),
        )
        .await;
        assert_eq!(st, 200, "POST /api/search failed: {resp}");
        if resp["total_count"].as_u64() == Some(expected_live_total) {
            visible_latency = ingest_t0.elapsed();
            initial_search = resp;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        visible_latency <= Duration::from_secs(3),
        "live ingested events were not searchable within 3s (last resp={initial_search})"
    );
    eprintln!(
        "[E2E Step 2] Live ingest -> searchable in {:.0} ms ({expected_live_total} events)",
        visible_latency.as_secs_f64() * 1000.0
    );

    // =========================================================================
    // 3. All Real UI Search Queries & Shapes
    // =========================================================================
    // 3a. Raw `*` search shape + histogram + pagination (limit=5, offset=0 vs offset=5)
    assert_eq!(initial_search["total_count"].as_u64(), Some(expected_live_total));
    let page1_rows = initial_search["results"].as_array().expect("results array");
    assert_eq!(page1_rows.len(), 5, "limit=5 should return 5 rows");
    let mut page1_ids = BTreeSet::new();
    for row in page1_rows {
        let id_str = row["id"].as_str().expect("row must have id");
        let parsed_uuid = Uuid::parse_str(id_str).expect("id must be valid UUID");
        assert_eq!(
            parsed_uuid.get_version_num(),
            8,
            "raw search row id must be RFC 9562 UUIDv8, got {id_str}"
        );
        page1_ids.insert(id_str.to_string());
        assert!(
            DateTime::parse_from_rfc3339(row["timestamp"].as_str().expect("timestamp")).is_ok(),
            "timestamp must be ISO-8601 RFC3339: {row}"
        );
        assert!(
            row["source_type"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "source_type must be non-empty: {row}"
        );
    }

    let hist = initial_search["histogram"]
        .as_array()
        .expect("histogram buckets must be populated on page 1");
    assert!(!hist.is_empty(), "histogram must have buckets");
    let hist_sum: u64 = hist
        .iter()
        .filter_map(|b| b["count"].as_u64())
        .sum();
    assert_eq!(
        hist_sum, expected_live_total,
        "histogram bucket counts must sum to total_count"
    );
    assert!(
        initial_search["fields"]
            .as_array()
            .is_some_and(|f| !f.is_empty()),
        "inline fields summary should be populated"
    );

    let (st_p2, page2_json) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "*",
            "time_range": ui_time_range,
            "limit": 5,
            "offset": 5
        }),
    )
    .await;
    assert_eq!(st_p2, 200);
    assert_eq!(page2_json["total_count"].as_u64(), Some(expected_live_total));
    let page2_rows = page2_json["results"].as_array().expect("page 2 results");
    assert_eq!(page2_rows.len(), 5);
    for row in page2_rows {
        let id_str = row["id"].as_str().expect("page 2 id");
        assert!(
            !page1_ids.contains(id_str),
            "page 2 must not overlap page 1 id {id_str}"
        );
    }

    // 3b. Native OCSF 1.9+ queries (no UDM aliases emitted on rows)
    for row in page2_rows {
        assert!(row.get("src_ip").is_none(), "pure OCSF row must not emit UDM src_ip: {row}");
        assert!(row.get("process_name").is_none(), "pure OCSF row must not emit UDM process_name: {row}");
        assert!(row.get("event_time_ms").is_none(), "internal event_time_ms must not leak: {row}");
    }

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "src_endpoint.ip=\"10.10.1.50\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res["total_count"].as_u64(), Some(2), "src_endpoint.ip=10.10.1.50: {res}");

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "dst_endpoint.ip=\"8.8.8.8\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res["total_count"].as_u64(), Some(2), "dst_endpoint.ip=8.8.8.8: {res}");

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "user.name=\"jane.doe@example.com\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        res["total_count"].as_u64(),
        Some(2),
        "native OCSF user.name must match Okta 3002 rows: {res}"
    );

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "process.cmd_line=*powershell*", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        res["total_count"].as_u64(),
        Some(2),
        "native OCSF process.cmd_line wildcard must match 2 PowerShell rows: {res}"
    );

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "dst_endpoint.location.country=\"US\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        res["total_count"].as_u64(),
        Some(3),
        "native OCSF dst_endpoint.location.country=US must match 3 enriched Sysmon net rows: {res}"
    );

    // 3c. Native OCSF virtual ISO-3166 `dst_endpoint.location.country_name` + ASN aggregation
    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "dst_endpoint.location.country_name=\"United States\" | stats count by dst_endpoint.autonomous_system.name | sort -count",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    let asn_rows = res["results"].as_array().expect("ASN agg results");
    assert_eq!(asn_rows.len(), 2, "expected Google LLC + Cloudflare, Inc.: {res}");
    assert_eq!(asn_rows[0]["dst_endpoint.autonomous_system.name"], "Google LLC");
    assert_eq!(asn_rows[0]["count"].as_u64(), Some(2));
    assert_eq!(
        asn_rows[1]["dst_endpoint.autonomous_system.name"],
        "Cloudflare, Inc."
    );
    assert_eq!(asn_rows[1]["count"].as_u64(), Some(1));

    // 3d. Tier-A `header-only`: `* | stats count by class_uid`
    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "* | stats count by class_uid | sort -count",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        res["generated_sql"]
            .as_str()
            .is_some_and(|s| s.contains("executed_gear=header-only")),
        "expected Tier-A header-only gear: {res}"
    );
    let class_sum: u64 = res["results"]
        .as_array()
        .expect("class_uid stats")
        .iter()
        .filter_map(|r| r["count"].as_u64())
        .sum();
    assert_eq!(class_sum, expected_live_total);

    // 3e. Tier-B `gear1-rust`: `top 5 process.name`, `timechart span=1m count`, `prevalence`
    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "* | top 5 process.name",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        res["generated_sql"]
            .as_str()
            .is_some_and(|s| s.contains("executed_gear=gear1-rust")),
        "expected gear1-rust for top: {res}"
    );
    let top_procs = res["results"].as_array().expect("top process.name results");
    assert!(!top_procs.is_empty(), "top 5 process.name should return rows");
    assert!(
        top_procs.iter().any(|r| {
            r["process.name"]
                .as_str()
                .is_some_and(|p| p.eq_ignore_ascii_case("powershell.exe") || p.eq_ignore_ascii_case("curl.exe"))
        }),
        "expected powershell.exe or curl.exe in top results: {top_procs:?}"
    );

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "* | timechart span=1m count",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        res["generated_sql"]
            .as_str()
            .is_some_and(|s| s.contains("executed_gear=gear1-rust")),
        "expected gear1-rust for timechart: {res}"
    );
    let tc_rows = res["results"].as_array().expect("timechart results");
    assert!(tc_rows.len() >= 2, "expected multiple 1m timechart buckets: {tc_rows:?}");
    let tc_sum: u64 = tc_rows.iter().filter_map(|r| r["count"].as_u64()).sum();
    assert_eq!(tc_sum, expected_live_total);

    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "* | prevalence",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        res["generated_sql"]
            .as_str()
            .is_some_and(|s| s.contains("executed_gear=gear1-rust")),
        "expected gear1-rust for prevalence: {res}"
    );
    assert!(
        res["results"].as_array().is_some_and(|r| !r.is_empty()),
        "* | prevalence should return rows: {res}"
    );

    // Bonus: live `/api/search/prevalence-artifacts` backed by auto-flushed `prevalence.snap`
    let (st, scatter) = http_post_json(
        search_addr,
        "/api/search/prevalence-artifacts",
        &json!({ "query": "*", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        scatter["ip_points"]
            .as_array()
            .is_some_and(|pts| pts.iter().any(|p| p["artifact"] == "8.8.8.8")),
        "live prevalence-artifacts should include 8.8.8.8 from sidecar fold: {scatter}"
    );

    // 3f. `* | eventstats count by device.hostname`
    let (st, res) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "* | eventstats count by device.hostname",
            "time_range": ui_time_range,
            "include_sql": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        res["generated_sql"]
            .as_str()
            .is_some_and(|s| s.contains("executed_gear=gear1-rust")),
        "expected gear1-rust for eventstats: {res}"
    );
    assert!(
        res["results"].as_array().is_some_and(|r| !r.is_empty()),
        "eventstats should return rows: {res}"
    );

    // =========================================================================
    // 4. POST /api/search/explain — verifies header-only / gear1-rust / gear2-duckdb
    // =========================================================================
    for (query, expected_gear) in [
        ("* | stats count by class_uid", "header-only"),
        ("* | top 5 process.name", "gear1-rust"),
        ("* | eventstats count by device.hostname", "gear1-rust"),
        ("* | sort -device.hostname | head 10001", "gear2-duckdb"),
    ] {
        let (st, exp) = http_post_json(
            search_addr,
            "/api/search/explain",
            &json!({ "query": query, "time_range": ui_time_range }),
        )
        .await;
        assert_eq!(st, 200, "explain failed for `{query}`: {exp}");
        assert_eq!(
            exp["executed_gear"].as_str(),
            Some(expected_gear),
            "wrong executed_gear for `{query}`: {exp}"
        );
        assert!(exp["segment_count"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(exp["total_rows"].as_u64(), Some(expected_live_total));
    }

    // =========================================================================
    // 5. POST /api/search/log — UUIDv8 single-GET lossless OCSF JSON reconstruction
    // =========================================================================
    let (st, ps_search) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "process.cmd_line=*beacon-alpha*",
            "time_range": ui_time_range
        }),
    )
    .await;
    assert_eq!(st, 200);
    let ps_rows = ps_search["results"].as_array().expect("ps rows");
    assert_eq!(ps_rows.len(), 1, "expected 1 beacon-alpha row: {ps_search}");
    let ps_id = ps_rows[0]["id"].as_str().expect("UUIDv8 id").to_string();

    let (st, fetched_log) = http_post_json(
        search_addr,
        "/api/search/log",
        &json!({ "id": ps_id, "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    let fetched_row = &fetched_log["event"];
    assert!(fetched_row.is_object(), "POST /api/search/log must return full event: {fetched_log}");
    assert_eq!(fetched_row["id"].as_str(), Some(ps_id.as_str()));
    assert_eq!(fetched_row["class_uid"].as_u64(), Some(1007));
    // Nested OCSF record is wrapped under `event` so UI `expandEventLeaves` flattens every leaf cleanly
    assert!(fetched_row.get("process").is_none(), "nested OCSF objects must live under `event`, not top-level: {fetched_row}");
    let ocsf_event = &fetched_row["event"];
    assert!(
        ocsf_event["process"]["cmd_line"]
            .as_str()
            .is_some_and(|s| s.contains("beacon-alpha")),
        "lossless OCSF JSON must reconstruct nested event.process.cmd_line: {fetched_row}"
    );
    assert_eq!(
        ocsf_event["device"]["hostname"].as_str(),
        Some("wks-alpha"),
        "windows_sysmon VRL normalizes device.hostname to lowercase"
    );

    // Also fetch one hr_payroll UUIDv8 ID for the RBAC deny check in Step 8
    let (st, hr_search) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "source_type=hr_payroll", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(hr_search["total_count"].as_u64(), Some(2));
    let hr_id = hr_search["results"][0]["id"]
        .as_str()
        .expect("hr_payroll UUIDv8")
        .to_string();

    // =========================================================================
    // 6. POST /api/search/field-inventory (extended + spill), /field-stats, /field-values
    // =========================================================================
    let (st, inv) = http_post_json(
        search_addr,
        "/api/search/field-inventory",
        &json!({ "query": "*", "start": window_start, "end": window_end, "bucket": "extended" }),
    )
    .await;
    assert_eq!(st, 200);
    let inv_names: Vec<&str> = inv["names"]
        .as_array()
        .expect("inventory names")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(inv_names.contains(&"process.name"), "missing process.name: {inv_names:?}");
    assert!(inv_names.contains(&"dst_endpoint.ip"), "missing dst_endpoint.ip: {inv_names:?}");
    assert!(inv_names.contains(&"device.hostname"), "missing device.hostname: {inv_names:?}");

    // Default (omitted bucket) == spill (`unmapped.*` bare keys ONLY — never OCSF schema columns!)
    let (st, spill_inv) = http_post_json(
        search_addr,
        "/api/search/field-inventory",
        &json!({ "query": "*", "start": window_start, "end": window_end }),
    )
    .await;
    assert_eq!(st, 200);
    let spill_names: Vec<&str> = spill_inv["names"]
        .as_array()
        .expect("spill names")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !spill_names.contains(&"process.name") && !spill_names.contains(&"device.hostname"),
        "default spill inventory must not leak OCSF columns as unmapped: {spill_names:?}"
    );

    let (st, fstats) = http_post_json(
        search_addr,
        "/api/search/field-stats",
        &json!({
            "query": "*",
            "start": window_start,
            "end": window_end,
            "columns": ["process.name", "dst_endpoint.ip", "source_type"]
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(fstats["total_events"].as_u64(), Some(expected_live_total));
    let stats_fields = fstats["fields"].as_array().expect("field-stats fields");
    assert!(
        stats_fields.iter().any(|f| f["name"] == "process.name" && f["count"].as_u64().unwrap_or(0) >= 3),
        "field-stats should report accurate process.name count: {stats_fields:?}"
    );

    let (st, fvals) = http_post_json(
        search_addr,
        "/api/search/field-values",
        &json!({
            "field": "dst_endpoint.ip",
            "query": "*",
            "start": window_start,
            "end": window_end,
            "limit": 10
        }),
    )
    .await;
    assert_eq!(st, 200);
    let vals = fvals["values"].as_array().expect("field-values list");
    assert_eq!(vals[0]["value"], "8.8.8.8");
    assert_eq!(vals[0]["count"].as_u64(), Some(2));

    // =========================================================================
    // 7. POST /api/search/stream — real SSE stream yields started + rows + metadata + completed + done
    // =========================================================================
    let stream_req_bytes = serde_json::to_vec(&json!({
        "query": "*",
        "time_range": ui_time_range,
        "limit": 10
    }))
    .unwrap();
    let (stream_status, stream_headers, stream_body_bytes) = tcp_http_request(
        search_addr,
        "POST",
        "/api/search/stream",
        Some("application/json"),
        &[],
        &stream_req_bytes,
    )
    .await;
    assert_eq!(stream_status, 200, "POST /api/search/stream must return 200");
    assert!(
        stream_headers.to_ascii_lowercase().contains("text/event-stream"),
        "expected text/event-stream header: {stream_headers}"
    );
    let sse_text = String::from_utf8(stream_body_bytes).expect("UTF-8 SSE payload");
    assert!(sse_text.contains("event: started"), "missing SSE started event: {sse_text}");
    assert!(sse_text.contains("event: rows"), "missing SSE rows event: {sse_text}");
    assert!(sse_text.contains("event: metadata"), "missing SSE metadata event: {sse_text}");
    assert!(sse_text.contains("event: completed"), "missing SSE completed event: {sse_text}");
    assert!(sse_text.contains("event: done"), "missing SSE done event: {sse_text}");

    // =========================================================================
    // 8. RBAC `ScopeSet` Deny-List Enforcement (`hr_payroll` denied)
    // =========================================================================
    let restricted_auth = scoped_auth_context(&["hr_payroll"]);

    // 8a. Direct filter for denied source -> 0 events
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search",
        &json!({ "query": "source_type=hr_payroll", "time_range": ui_time_range }),
        restricted_auth.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["total_count"].as_u64(), Some(0), "denied source must return 0 events: {v}");
    assert!(v["results"].as_array().unwrap().is_empty());

    // 8b. Broad `*` search excludes all 2 `hr_payroll` rows (14 - 2 = 12)
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search",
        &json!({ "query": "*", "time_range": ui_time_range, "limit": 50 }),
        restricted_auth.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["total_count"].as_u64(), Some(expected_live_total - 2));
    for row in v["results"].as_array().unwrap() {
        assert_ne!(row["source_type"], "hr_payroll", "denied row leaked in *: {row}");
    }

    // 8c. Field inventory leaks 0 fields unique to `hr_payroll` (`salary_band`, `cost_center`)
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search/field-inventory",
        &json!({ "query": "*", "start": window_start, "end": window_end }),
        restricted_auth.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let inv_denied: Value = serde_json::from_slice(&body).unwrap();
    let denied_names: Vec<&str> = inv_denied["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !denied_names
            .iter()
            .any(|n| n.contains("salary_band") || n.contains("cost_center")),
        "denied source fields leaked into field-inventory: {denied_names:?}"
    );

    // 8d. Field values for `source_type` does not reveal `hr_payroll`
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search/field-values",
        &json!({
            "field": "source_type",
            "query": "*",
            "start": window_start,
            "end": window_end,
            "limit": 50
        }),
        restricted_auth.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fv_denied: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        !fv_denied["values"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["value"] == "hr_payroll"),
        "hr_payroll leaked in field-values: {fv_denied}"
    );

    // 8e. Direct UUIDv8 fetch-by-id of a denied row returns event: null
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search/log",
        &json!({ "id": hr_id, "time_range": ui_time_range }),
        restricted_auth.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let log_denied: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        log_denied["event"].is_null(),
        "denied row must not be fetchable via /api/search/log: {log_denied}"
    );

    // 8f. SSE stream for denied source returns 0 rows + done
    let (st, body) = oneshot_post_with_auth(
        &app,
        "/api/search/stream",
        &json!({ "query": "source_type=hr_payroll", "time_range": ui_time_range }),
        restricted_auth,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let denied_sse = String::from_utf8(body).expect("UTF-8 denied SSE");
    assert!(!denied_sse.contains("event: rows"), "denied SSE leaked rows: {denied_sse}");
    assert!(denied_sse.contains("event: done"));

    // Shut down live ingest pipeline cleanly before running simulated crash & compaction proof
    ingest_server.shutdown().await;
    let ingest_summary = live_handle.shutdown().expect("clean LiveIngestPipeline shutdown");
    assert_eq!(ingest_summary.total_rows, expected_live_total);

    // =========================================================================
    // 9. Crash-Recovery WAL + L0->L1 Compaction Proof (verified over real HTTP `/api/search`)
    // =========================================================================
    // 9a. Write 3 committed WAL batches (15 events) + append torn frame (simulating `kill -9`),
    //     DROP writer without flushing, then recover via `recover_wal_dir`.
    let wal_ts_base = now_ms - 60_000;
    {
        let wal = WalWriter::open(&data_dir).expect("open WalWriter");
        for batch_idx in 0..3u64 {
            let batch: Vec<OcsfRecord> = (0..5u64)
                .map(|i| {
                    let seq = batch_idx * 10 + i + 1;
                    make_direct_ocsf_record(
                        1007,
                        wal_ts_base + (seq as i64) * 100,
                        "wal_crash_proof",
                        "wal-crash-host",
                        &format!("wal-crash-event-{seq}"),
                        None,
                        10_000 + seq,
                    )
                })
                .collect();
            wal.append_batch(&batch).expect("fsync WAL batch");
        }
        // Append a torn trailing frame simulating mid-write SIGKILL
        let wal_path = wal.current_wal_path();
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&WAL_FRAME_MAGIC).unwrap();
        f.write_all(&(4096u32).to_le_bytes()).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]).unwrap();
        f.sync_data().unwrap();
        // Drop `wal` WITHOUT flushing any .seg file!
    }

    // Before recovery: 0 rows for wal-crash-host
    let (st, pre_rec) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "device.hostname=\"wal-crash-host\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pre_rec["total_count"].as_u64(), Some(0));

    // Recover WAL on simulated restart
    let recovery = recover_wal_dir(&data_dir).expect("recover_wal_dir");
    assert_eq!(recovery.records_recovered, 15, "all 15 committed WAL records must recover");
    assert_eq!(
        recovery.truncated_tail_frames, 1,
        "torn trailing frame must be tolerated & counted"
    );
    assert!(recovery.segments_written >= 1);

    // Live `create_router` picks up recovered `.seg` automatically via `refresh_if_changed()`
    let (st, post_rec) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "device.hostname=\"wal-crash-host\"",
            "time_range": ui_time_range,
            "limit": 50
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        post_rec["total_count"].as_u64(),
        Some(15),
        "100% of committed WAL events must be searchable via POST /api/search after crash recovery"
    );

    // 9b. Write 8 L0 segments for `compact_dedup_proof` where 4 segments replay exact duplicates
    //     (40 unique + 40 replayed duplicates = 80 raw L0 rows), then trigger L0->L1 compaction
    //     and verify 0 duplicate counts over real HTTP `/api/search`!
    let coord = ManifestCoordinator::open(&data_dir).expect("open ManifestCoordinator");
    let compact_ts_base = now_ms - 90_000;
    let unique_40: Vec<OcsfRecord> = (0..40u64)
        .map(|i| {
            make_direct_ocsf_record(
                4003,
                compact_ts_base + (i as i64) * 50,
                "compact_dedup_proof",
                "compact-host",
                &format!("dns-query-unique-{i}.example.net"),
                None,
                50_000 + i,
            )
        })
        .collect();

    // Commit 8 L0 segments: segments 0..4 hold the 40 unique rows; segments 4..8 replay the exact 40 rows
    // with freshly minted UUIDv8s and `unmapped._nano_replay = true` (matching `X-Nano-Replay: true`).
    for seg_idx in 0..8usize {
        let chunk_idx = seg_idx % 4;
        let is_replay = seg_idx >= 4;
        let slice: Vec<OcsfRecord> = unique_40[chunk_idx * 10..(chunk_idx + 1) * 10]
            .iter()
            .enumerate()
            .map(|(j, rec)| {
                let mut cloned = rec.clone();
                if is_replay {
                    cloned.id = mint_uuidv8(
                        cloned.event_time_ms,
                        cloned.class_uid,
                        0,
                        90_000 + (seg_idx as u64) * 100 + j as u64,
                    );
                    if let Some(root) = cloned.payload.as_object_mut() {
                        let unmapped = root
                            .entry("unmapped".to_string())
                            .or_insert_with(|| json!({}));
                        if let Some(u_obj) = unmapped.as_object_mut() {
                            u_obj.insert("_nano_replay".to_string(), json!(true));
                        }
                    }
                }
                cloned
            })
            .collect();
        let seg_id = format!("e2e_l0_c4003_{seg_idx:02}");
        let file_name = format!("{seg_id}.seg");
        let seg_path = data_dir.join(&file_name);
        let cfg = WriterConfig {
            segment_id: seg_id,
            tenant_id: "default".to_string(),
            logical_path: Some(seg_path.to_string_lossy().into_owned()),
            ..WriterConfig::default()
        };
        let (meta, _) = write_segment_atomic_with_sidecar(&seg_path, slice, cfg)
            .expect("write L0 segment");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None)
            .expect("commit L0 manifest entry");
    }

    // Before compaction: 80 rows (40 unique + 40 replayed duplicates)
    let (st, pre_compact) = http_post_json(
        search_addr,
        "/api/search",
        &json!({ "query": "device.hostname=\"compact-host\"", "time_range": ui_time_range }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pre_compact["total_count"].as_u64(), Some(80));

    // Trigger L0->L1 compaction (threshold 8)
    let compact_report = compact_l0_segments(&data_dir, 8).expect("compact_l0_segments");
    assert!(compact_report.groups_compacted >= 1);
    assert_eq!(compact_report.l0_segments_removed, 8);
    assert_eq!(compact_report.l1_segments_written, 1);
    assert_eq!(compact_report.duplicates_removed, 40);
    assert_eq!(compact_report.output_rows, 40);

    // After compaction: live `create_router` atomically drops the 8 L0 segs & opens the 1 L1 seg -> EXACT 40 (0 dupes!)
    let (st, post_compact_raw) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "device.hostname=\"compact-host\"",
            "time_range": ui_time_range,
            "limit": 100
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        post_compact_raw["total_count"].as_u64(),
        Some(40),
        "L0->L1 compaction must deduplicate replayed batches to exact 40: {post_compact_raw}"
    );
    assert_eq!(post_compact_raw["results"].as_array().unwrap().len(), 40);

    let (st, post_compact_stats) = http_post_json(
        search_addr,
        "/api/search",
        &json!({
            "query": "device.hostname=\"compact-host\" | stats count",
            "time_range": ui_time_range
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        post_compact_stats["results"][0]["count"].as_u64(),
        Some(40),
        "stats count after compaction must be exact 40"
    );

    // Clean shutdown of search server
    let _ = search_shutdown_tx.send(());
    let _ = search_server_task.await;
}
