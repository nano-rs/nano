// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-2042: `/metrics` is a private service route. Served over real TCP;
//! the peer address is injected with `MockConnectInfo` to model a caller on
//! the pod / container network.

use super::SearchMetrics;
use axum::extract::connect_info::MockConnectInfo;
use nanosiem_core::auth::service_credential::ServiceCredential;
use std::net::SocketAddr;
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The Prometheus recorder is process-global: build it once per test binary.
fn metrics() -> &'static SearchMetrics {
    static METRICS: OnceLock<SearchMetrics> = OnceLock::new();
    METRICS.get_or_init(|| SearchMetrics::new().0)
}

async fn status(credential: ServiceCredential, peer: &str, authorization: &[&str]) -> u16 {
    let peer: SocketAddr = peer.parse().unwrap();
    let app = metrics()
        .metrics_router_with(credential)
        .layer(MockConnectInfo(peer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut request = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for value in authorization {
        request.push_str(&format!("Authorization: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    server.abort();
    response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("HTTP status line")
}

fn token() -> ServiceCredential {
    ServiceCredential::new(Some("svc-token".into()), None)
}

#[tokio::test]
async fn pod_network_caller_without_credential_gets_401() {
    assert_eq!(status(ServiceCredential::default(), "10.42.0.9:40000", &[]).await, 401);
    assert_eq!(status(token(), "10.42.0.9:40000", &[]).await, 401);
    assert_eq!(status(token(), "10.42.0.9:40000", &["Bearer wrong"]).await, 401);
}

#[tokio::test]
async fn service_credential_admits_remote_scraper() {
    assert_eq!(status(token(), "10.42.0.9:40000", &["Bearer svc-token"]).await, 200);
}

#[tokio::test]
async fn repeated_authorization_header_is_refused() {
    assert_eq!(
        status(token(), "10.42.0.9:40000", &["Bearer svc-token", "Bearer svc-token"]).await,
        401
    );
}

#[tokio::test]
async fn search_listener_requires_the_token_even_from_loopback() {
    // P2-6: a same-host reverse proxy makes remote requests arrive from
    // loopback, so the search listener never admits tokenless loopback.
    assert_eq!(status(ServiceCredential::default(), "127.0.0.1:40000", &[]).await, 401);
    assert_eq!(status(token(), "127.0.0.1:40000", &[]).await, 401);
    assert_eq!(status(token(), "127.0.0.1:40000", &["Bearer svc-token"]).await, 200);
}

#[tokio::test]
async fn metrics_endpoint_exposes_nanostore_peer_cache_and_disk_pressure_counters() {
    use chrono::Utc;
    use nano_spool::storage::{
        CatalogSegmentRecord, CatalogTier, ColdTierConfig, InMemoryObjectStore,
        InMemorySegmentCatalog, SegmentCatalog, SegmentFormat,
    };
    use nano_spool::types::OcsfVersion;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use uuid::Uuid;

    let tmp = std::env::temp_dir().join(format!("nan6210_metrics_{}", Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let nano = Arc::new(
        crate::nano_ocsf::NanoOcsfBackend::open_with_multi_vm(
            &tmp,
            catalog.clone(),
            Arc::new(InMemoryObjectStore::new()),
            ColdTierConfig::default(),
        )
        .unwrap(),
    );

    // Bootstrap empty catalog view, then register two freshly published L1 segments (known class
    // 3002 + unknown class 999999 -> bounded "other" label) and trigger a metadata refresh so
    // per-class freshness gauges & histogram samples appear on `/metrics`.
    let _ = nano.metadata_snapshot().unwrap();
    let now_ms = Utc::now().timestamp_millis();
    for (seg_id, class_uid) in [("seg_m_3002", 3002u32), ("seg_m_custom", 999_999u32)] {
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: seg_id.to_string(),
                node_id: "ing-1".to_string(),
                object_key: format!("segments/{seg_id}.seg"),
                object_uri: format!("mem://segments/{seg_id}.seg"),
                format: SegmentFormat::Seg,
                sha256: "c".repeat(64),
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 500,
                max_event_time_ms: now_ms - 100,
                row_count: 4,
                bytes: 256,
                raw_wire_bytes: 512,
                source_type_ids: vec![1],
                source_type_names: BTreeMap::new(),
                source_type_counts: BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: now_ms - 40,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
    }
    let _ = nano.metadata_snapshot().unwrap();

    let peer: SocketAddr = "10.42.0.9:40000".parse().unwrap();
    let app = metrics()
        .metrics_router_with_nano_ocsf(token(), Some(nano))
        .layer(MockConnectInfo(peer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer svc-token\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    server.abort();
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    for metric in [
        "nanostore_search_peer_cache_hits_total",
        "nanostore_search_peer_cache_misses_total",
        "nanostore_search_peer_cache_fallbacks_total",
        "nanostore_search_peer_ring_size",
        "nanostore_range_cache_disk_pressure_evictions_total",
        "nanostore_range_cache_enospc_evictions_total",
        "nanostore_search_catalog_notify_wakeups_total",
        "nanostore_search_catalog_commit_to_visible_ms{class_uid=\"3002\"}",
        "nanostore_search_catalog_commit_to_visible_ms{class_uid=\"other\"}",
        "nanostore_search_catalog_event_to_visible_ms{class_uid=\"3002\"}",
        "nanostore_search_catalog_commit_to_visible_duration_ms_count{class_uid=\"3002\"} 1",
    ] {
        assert!(
            response.contains(metric),
            "expected /metrics body to contain {metric}; got:\n{response}"
        );
    }
    assert!(
        !response.contains("class_uid=\"999999\""),
        "unknown class_uid must collapse to bounded 'other' label"
    );
}
