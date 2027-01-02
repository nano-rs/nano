// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal peer NVMe range-cache endpoint on `nanosiem-search` (NAN-6210).
//!
//! Serves `GET /internal/cache/range?key=...&etag=...&offset=...&len=...&size=...` between
//! peer Multi-VM search pods participating in the consistent-hash (HRW) NVMe cache mesh.
//!
//! Security & linearizability invariants:
//! - Edge nginx blocks `/internal` and `/internal/*` with `404` across every Compose and Helm
//!   topology.
//! - Requires a single `X-Nano-Internal-Token` header matching `NANO_INTERNAL_CONTROL_TOKEN`
//!   via constant-time comparison (fail-closed `401` when unset, empty, missing, duplicated,
//!   or mismatched) BEFORE query parsing.
//! - Rejects duplicate or `> 1` `X-Nano-Peer-Hop` headers (`400` / `508`) and self-calls whose
//!   `X-Nano-Peer-Node-Id` matches this node (`508 Loop Detected`) BEFORE entering
//!   `spawn_blocking` / singleflight.
//! - Rejects invalid/traversal object keys via `validate_object_key`, oversize ranges
//!   (`len == 0 || len > 32 MiB`), invalid bounds (`offset + len > size`), non-`.seg` keys,
//!   and keys absent from the active segment catalog or with mismatched `(etag, size)` (`404`).
//! - Preserves `P0-04` GDPR linearizability: performs a TTL-throttled catalog refresh so idle
//!   owners observe tombstones and returns `410 Gone` whenever `key` has been retired in
//!   `NvmeRangeCache` (before, after catalog refresh, and after local/ObjectStore read).
//! - Guaranteed **zero hop loops**: the owner handler constructs `CachedObjectSource` WITHOUT
//!   `peer_mesh` (`local RAM -> local NVMe -> singleflight ObjectStore GET -> populate owner
//!   NVMe + RAM`).

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, Request, State};
use axum::http::header::{HeaderName, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use nano_spool::storage::{
    normalize_etag, process_peer_node_id, validate_object_key, CachedObjectSource, ObjectMeta,
    SegmentByteSource, StorageError, MAX_PEER_CACHE_RANGE_BYTES, NANO_CACHE_STATUS_HEADER,
    NANO_PEER_HOP_HEADER, NANO_PEER_NODE_ID_HEADER,
};
use nanosiem_core::auth::service_credential::constant_time_eq;
use serde::Deserialize;

use crate::internal_observability::INTERNAL_CONTROL_TOKEN_HEADER;
use crate::nano_ocsf::NanoOcsfBackend;

const SMALL_FULL_SEG_CACHE_BYTES: u64 = 512 * 1024;
const MAX_ETAG_BYTES: usize = 512;

/// Query parameters for `GET /internal/cache/range`.
#[derive(Debug, Deserialize)]
pub struct InternalCacheRangeQuery {
    pub key: String,
    pub etag: String,
    pub offset: u64,
    pub len: usize,
    pub size: u64,
}

#[derive(Clone)]
struct InternalCacheState {
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    expected_token: Option<Arc<str>>,
}

/// Build the internal peer range-cache router using `NANO_INTERNAL_CONTROL_TOKEN` from env.
pub fn router(nano_ocsf: Option<Arc<NanoOcsfBackend>>) -> Router {
    let expected = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    router_with_token(nano_ocsf, expected)
}

/// Build the internal peer range-cache router with an explicit token (tests).
pub fn router_with_token(
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    expected_token: Option<String>,
) -> Router {
    let state = InternalCacheState {
        nano_ocsf,
        expected_token: expected_token
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Arc::from),
    };
    Router::new()
        .route("/internal/cache/range", get(handle_cache_range))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            internal_token_auth_middleware,
        ))
        .layer(nanosiem_api_lib::panic_isolation::catch_panic_layer())
        .layer(axum::middleware::from_fn(
            nanosiem_api_lib::api_cache_control::api_default_cache_control,
        ))
        .with_state(state)
}

/// Fail-closed constant-time internal control token guard running BEFORE query extraction.
async fn internal_token_auth_middleware(
    State(state): State<InternalCacheState>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(status) = verify_internal_token(request.headers(), state.expected_token.as_deref()) {
        return (status, "unauthorized").into_response();
    }
    next.run(request).await
}

fn verify_internal_token(headers: &HeaderMap, expected: Option<&str>) -> Result<(), StatusCode> {
    let Some(expected) = expected.filter(|s| !s.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let mut values = headers.get_all(INTERNAL_CONTROL_TOKEN_HEADER).iter();
    let presented = match (values.next(), values.next()) {
        (Some(v), None) => v.to_str().ok().map(str::trim).filter(|s| !s.is_empty()),
        _ => None,
    };
    match presented {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn handle_cache_range(
    State(state): State<InternalCacheState>,
    headers: HeaderMap,
    query: Result<Query<InternalCacheRangeQuery>, QueryRejection>,
) -> Response {
    // P1-3: Reject duplicate or >1 `X-Nano-Peer-Hop` headers (defense-in-depth alongside
    // `peer_mesh = None` below).
    let mut hop_vals = headers.get_all(NANO_PEER_HOP_HEADER).iter();
    match (hop_vals.next(), hop_vals.next()) {
        (None, None) => {}
        (Some(hop_val), None) => {
            let valid = hop_val
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .is_some_and(|h| h <= 1);
            if !valid {
                return (StatusCode::LOOP_DETECTED, "peer cache hop limit exceeded")
                    .into_response();
            }
        }
        _ => {
            return (StatusCode::BAD_REQUEST, "duplicate X-Nano-Peer-Hop header").into_response();
        }
    }

    // P0-3: Fail-fast accidental self-calls BEFORE entering `spawn_blocking` / singleflight.
    let local_node_id = state
        .nano_ocsf
        .as_ref()
        .and_then(|n| n.multi_vm_peer_mesh())
        .map(|m| m.node_id().to_string())
        .unwrap_or_else(|| process_peer_node_id().to_string());
    let mut node_vals = headers.get_all(NANO_PEER_NODE_ID_HEADER).iter();
    match (node_vals.next(), node_vals.next()) {
        (None, None) => {}
        (Some(node_val), None) => {
            if node_val.to_str().ok().map(str::trim) == Some(local_node_id.as_str()) {
                return (
                    StatusCode::LOOP_DETECTED,
                    "peer cache self-call loop detected",
                )
                    .into_response();
            }
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "duplicate X-Nano-Peer-Node-Id header",
            )
                .into_response();
        }
    }

    let Query(q) = match query {
        Ok(q) => q,
        Err(rej) => return (StatusCode::BAD_REQUEST, rej.body_text()).into_response(),
    };

    let key = match validate_object_key(&q.key) {
        Ok(k) => k,
        Err(err) => return (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
    };
    let etag = normalize_etag(&q.etag);
    if etag.is_empty() || etag.len() > MAX_ETAG_BYTES {
        return (StatusCode::BAD_REQUEST, "invalid etag").into_response();
    }
    if q.len == 0 || q.len > MAX_PEER_CACHE_RANGE_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            "len must be between 1 and 33554432 bytes",
        )
            .into_response();
    }
    if q.size == 0 || q.offset.checked_add(q.len as u64).is_none_or(|end| end > q.size) {
        return (StatusCode::BAD_REQUEST, "byte range out of object bounds").into_response();
    }

    // P0-2: Restrict strictly to `.seg` objects registered in the active segment catalog.
    if !key.ends_with(".seg") {
        return (StatusCode::NOT_FOUND, "object is not an active segment").into_response();
    }

    let Some(nano_ref) = state.nano_ocsf.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "nanostore backend unavailable",
        )
            .into_response();
    };
    let Some((object_store, range_cache)) = nano_ref.multi_vm_range_cache_parts() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "multi-VM range cache unavailable",
        )
            .into_response();
    };
    let nano = Arc::clone(nano_ref);

    // P0-04 GDPR / tombstone retirement check BEFORE touching local cache or ObjectStore.
    if range_cache.is_key_retired_since(&key, 0) {
        return (StatusCode::GONE, "object retired").into_response();
    }

    let offset = q.offset;
    let len = q.len;
    let size = q.size;
    let key_for_log = key.clone();

    let blocking_res = tokio::task::spawn_blocking(move || {
        // P0-1 + P0-2: TTL-throttled catalog lookup refreshes idle owners (invoking
        // `range_cache.invalidate_object` on newly tombstoned segments) AND verifies
        // `(key, etag == sha256, size == bytes)` against the active segment catalog.
        let active_meta = nano.lookup_active_multi_vm_seg(&key);

        // Check GDPR retirement IMMEDIATELY AFTER catalog refresh (BEFORE checking
        // `active_meta.is_none()`) so an idle owner that just discovered a tombstone returns
        // `410 Gone` rather than `404 Not Found`!
        if range_cache.is_key_retired_since(&key, 0) {
            return Err((StatusCode::GONE, "object retired".to_string()));
        }
        let Some((expected_sha256, expected_bytes)) = active_meta else {
            return Err((
                StatusCode::NOT_FOUND,
                "segment not found in active catalog".to_string(),
            ));
        };
        if normalize_etag(&expected_sha256) != etag || expected_bytes != size {
            return Err((
                StatusCode::NOT_FOUND,
                "segment metadata mismatch".to_string(),
            ));
        }

        let source_epoch = range_cache.invalidation_epoch();

        // Zero hop loops: owner handler ALWAYS constructs `CachedObjectSource` WITHOUT
        // `peer_mesh` (local RAM -> local NVMe -> singleflight ObjectStore GET -> owner NVMe+RAM).
        let src = CachedObjectSource::from_meta_with_epoch(
            object_store,
            Some(Arc::clone(&range_cache)),
            ObjectMeta {
                key: key.clone(),
                size,
                etag,
                last_modified_ms: None,
            },
            source_epoch,
        );

        match src.try_read_range_cached(offset, len) {
            Ok(Some(bytes)) => {
                if range_cache.is_key_retired_since(&key, 0) {
                    return Err((StatusCode::GONE, "object retired".to_string()));
                }
                return Ok((bytes, "HIT"));
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    key = %key,
                    offset,
                    len,
                    error = %format!("{err:#}"),
                    "Owner local range-cache lookup failed; falling back to ObjectStore"
                );
            }
        }

        let read_res = if offset == 0 && (len as u64) == size && size <= SMALL_FULL_SEG_CACHE_BYTES
        {
            src.read_full_segment_cached()
        } else {
            src.read_range(offset, len)
        };

        match read_res {
            Ok(bytes) => {
                if range_cache.is_key_retired_since(&key, 0) {
                    return Err((StatusCode::GONE, "object retired".to_string()));
                }
                Ok((bytes, "MISS"))
            }
            Err(StorageError::NotFound { .. }) => {
                Err((StatusCode::NOT_FOUND, "object not found".to_string()))
            }
            Err(StorageError::InvalidKey { detail, .. }) => Err((StatusCode::BAD_REQUEST, detail)),
            Err(err) => {
                tracing::warn!(
                    key = %key,
                    offset,
                    len,
                    error = %format!("{err:#}"),
                    "Owner /internal/cache/range ObjectStore read failed"
                );
                Err((
                    StatusCode::BAD_GATEWAY,
                    "upstream object store read failed".to_string(),
                ))
            }
        }
    })
    .await;

    match blocking_res {
        Ok(Ok((bytes, cache_status))) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "application/octet-stream"),
                (
                    HeaderName::from_static(NANO_CACHE_STATUS_HEADER),
                    cache_status,
                ),
            ],
            bytes,
        )
            .into_response(),
        Ok(Err((status, msg))) => (status, msg).into_response(),
        Err(join_err) => {
            tracing::error!(
                key = %key_for_log,
                offset,
                len,
                error = %format!("{:#}", anyhow::Error::new(join_err)),
                "Internal peer cache range worker panicked"
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::Utc;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        sha256, CatalogSegmentRecord, CatalogTier, ColdTierConfig, InMemoryObjectStore,
        InMemorySegmentCatalog, ObjectStore, PeerCacheConfig, PeerOwner, PeerRangeCacheClient,
        PeerRing, SegmentCatalog, SegmentFormat, SegmentWriter, SimulatedS3Store, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_core::{SearchRequest, TimeRangeInput};
    use serde_json::json;
    use std::collections::BTreeMap;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn hex_sha256(bytes: &[u8]) -> String {
        let digest = sha256(bytes);
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn build_test_segment(segment_id: &str, host: &str, ts_ms: i64) -> Vec<u8> {
        let mut records = Vec::with_capacity(16);
        for i in 0..16u64 {
            let payload = json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "type_uid": 100701,
                "time": ts_ms + (i as i64) * 1000,
                "metadata": { "log_source": "edr_sysmon", "version": "1.9.0" },
                "device": { "hostname": host },
                "process": { "name": "powershell.exe", "cmd_line": format!("echo peer-cache-{i}") },
                "actor": { "user": { "name": "alice" } },
                "message": format!("peer cache mesh probe {host} row {i}")
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            records.push(OcsfRecord {
                id: mint_uuidv8(ts_ms + (i as i64) * 1000, 1007, 1, i + 1),
                event_time_ms: ts_ms + (i as i64) * 1000,
                ingest_time_ms: ts_ms + (i as i64) * 1000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id("edr_sysmon"),
                source_type: "edr_sysmon".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        let (bytes, _meta) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: segment_id.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        bytes
    }

    #[tokio::test]
    async fn internal_cache_enforces_auth_validation_gdpr_retirement_and_loop_guard() {
        let tmp = std::env::temp_dir().join(format!("nan6210_int_cache_sec_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(
            SimulatedS3Store::new(
                Arc::new(InMemoryObjectStore::new()),
                std::time::Duration::ZERO,
            )
            .with_real_sleep(false),
        );
        let payload = vec![0x42u8; 4096];
        let key = "segments/day=2026-12-26/sec_test.seg";
        let seg_sha = hex_sha256(&payload);
        store.put(key, &payload).unwrap();
        // Put non-.seg and unregistered .seg blobs in ObjectStore to prove P0-2 blocks them.
        let secret_blob = b"internal-entity-directory-bytes";
        let secret_sha = hex_sha256(secret_blob);
        store
            .put("entity_directory/snapshot.bin", secret_blob)
            .unwrap();
        store
            .put("segments/day=2026-12-26/other.parquet", secret_blob)
            .unwrap();
        store
            .put("segments/day=2026-12-26/unregistered.seg", &payload)
            .unwrap();

        let now_ms = Utc::now().timestamp_millis();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "sec-test-seg".into(),
                node_id: "ingest-1".into(),
                object_key: key.into(),
                object_uri: format!("memory://bucket/{key}"),
                format: SegmentFormat::Seg,
                sha256: seg_sha.clone(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms - 10_000,
                max_event_time_ms: now_ms,
                row_count: 1,
                bytes: payload.len() as u64,
                raw_wire_bytes: payload.len() as u64,
                source_type_ids: vec![],
                source_type_names: BTreeMap::new(),
                source_type_counts: BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let nano = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &tmp,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        // 1. Fail-closed 401 when token unset on server.
        let unconfigured = router_with_token(Some(Arc::clone(&nano)), None);
        let uri = format!(
            "/internal/cache/range?key={key}&etag={seg_sha}&offset=0&len=64&size={}",
            payload.len()
        );
        let resp = unconfigured
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Missing, wrong, and duplicated tokens rejected with 401 BEFORE query parsing.
        let app = router_with_token(Some(Arc::clone(&nano)), Some("secret-tok".into()));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/cache/range?bad=params")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "wrong-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Traversal key, oversize len (> 32 MiB), zero len, and out-of-bounds rejected with 400.
        for bad_uri in [
            "/internal/cache/range?key=../etc/passwd&etag=e1&offset=0&len=16&size=100",
            "/internal/cache/range?key=/abs/path.seg&etag=e1&offset=0&len=16&size=100",
            "/internal/cache/range?key=segments/a.seg&etag=e1&offset=0&len=0&size=100",
            "/internal/cache/range?key=segments/a.seg&etag=e1&offset=0&len=33554433&size=67108864",
            "/internal/cache/range?key=segments/a.seg&etag=e1&offset=90&len=20&size=100",
            "/internal/cache/range?key=segments/a.seg&etag=&offset=0&len=10&size=100",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(bad_uri)
                        .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }

        // 4. Hop loop protection + P0-3 self-call node-id guard + P1-3 duplicate header rejection.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::LOOP_DETECTED);

        let resp_dup_hop = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dup_hop.status(), StatusCode::BAD_REQUEST);

        let resp_self_node = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .header(NANO_PEER_NODE_ID_HEADER, process_peer_node_id())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_self_node.status(), StatusCode::LOOP_DETECTED);

        let resp_dup_node = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_NODE_ID_HEADER, "peer-a")
                    .header(NANO_PEER_NODE_ID_HEADER, "peer-b")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dup_node.status(), StatusCode::BAD_REQUEST);

        // 4b. P0-2: Non-.seg objects, unregistered .seg keys, forged etag, and forged size MUST be 404
        //     with ZERO ObjectStore reads!
        for rejected_uri in [
            format!(
                "/internal/cache/range?key=entity_directory/snapshot.bin&etag={secret_sha}&offset=0&len=8&size={}",
                secret_blob.len()
            ),
            format!(
                "/internal/cache/range?key=segments/day=2026-12-26/other.parquet&etag={secret_sha}&offset=0&len=8&size={}",
                secret_blob.len()
            ),
            format!(
                "/internal/cache/range?key=segments/day=2026-12-26/unregistered.seg&etag={seg_sha}&offset=0&len=64&size={}",
                payload.len()
            ),
            format!(
                "/internal/cache/range?key={key}&etag=forged-etag-0000&offset=0&len=64&size={}",
                payload.len()
            ),
            format!(
                "/internal/cache/range?key={key}&etag={seg_sha}&offset=0&len=64&size={}",
                payload.len() - 1
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&rejected_uri)
                        .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                        .header(NANO_PEER_HOP_HEADER, "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "expected 404 for {rejected_uri}"
            );
        }
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            0,
            "rejected non-.seg / unregistered / forged metadata requests must issue 0 ObjectStore GETs"
        );

        // 5. Valid cold read returns 200 OK with X-Nano-Cache: MISS, second read returns HIT!
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1
                .headers()
                .get(NANO_CACHE_STATUS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        let body1 = axum::body::to_bytes(resp1.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(&body1[..], &payload[..64]);

        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            resp2
                .headers()
                .get(NANO_CACHE_STATUS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(store.snapshot().range_gets + store.snapshot().full_gets, 1);

        // 6. P0-1 GDPR / tombstone retirement on an IDLE owner: tombstoning in the catalog
        //    (without any local search query or manual cache invalidation!) refreshes inside
        //    `/internal/cache/range`, invalidates the cached NVMe range, and returns 410 Gone!
        catalog
            .tombstone_segments(&["sec-test-seg".to_string()], Utc::now().timestamp_millis())
            .await
            .unwrap();
        let resp_gone = app
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .header(NANO_PEER_HOP_HEADER, "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_gone.status(), StatusCode::GONE);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn two_node_in_process_axum_peer_nvme_cache_mesh_achieves_1x_object_store_get() {
        let tmp_a = std::env::temp_dir().join(format!("nan6210_node_a_{}", Uuid::now_v7()));
        let tmp_b = std::env::temp_dir().join(format!("nan6210_node_b_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&tmp_a).unwrap();
        std::fs::create_dir_all(&tmp_b).unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(
            SimulatedS3Store::new(
                Arc::new(InMemoryObjectStore::new()),
                std::time::Duration::ZERO,
            )
            .with_real_sleep(false),
        );

        let node_a = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &tmp_a,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &tmp_b,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let token = "mesh-shared-secret".to_string();
        let app_a = router_with_token(Some(Arc::clone(&node_a)), Some(token.clone()));
        let app_b = router_with_token(Some(Arc::clone(&node_b)), Some(token.clone()));

        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap().to_string();
        let srv_a = tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_a).await;
        });

        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap().to_string();
        let srv_b = tokio::spawn(async move {
            let _ = axum::serve(listener_b, app_b).await;
        });

        let mesh_a = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some(addr_a.clone()),
            static_peers: vec![addr_a.clone(), addr_b.clone()],
            internal_token: token.clone(),
            node_id: Some("node-a".into()),
            ..Default::default()
        })
        .unwrap();
        let mesh_b = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some(addr_b.clone()),
            static_peers: vec![addr_a.clone(), addr_b.clone()],
            internal_token: token.clone(),
            node_id: Some("node-b".into()),
            ..Default::default()
        })
        .unwrap();
        node_a.set_multi_vm_peer_mesh(Some(Arc::clone(&mesh_a)));
        node_b.set_multi_vm_peer_mesh(Some(Arc::clone(&mesh_b)));

        // Pick a segment key deterministically owned by Node A in the 2-node HRW ring.
        let ring = PeerRing::from_addrs([addr_a.as_str(), addr_b.as_str()], Some(&addr_b));
        let key_owned_by_a = (0..1000)
            .map(|i| format!("segments/day=2026-12-26/seg_mesh_{i:04}.seg"))
            .find(|k| ring.resolve_owner(k) == PeerOwner::Remote(addr_a.clone()))
            .expect("find key owned by node A");

        let now = Utc::now();
        let ts_ms = (now - chrono::Duration::minutes(5)).timestamp_millis();
        let seg_bytes = build_test_segment("seg-mesh-a", "ws-peer-01", ts_ms);
        let seg_sha = hex_sha256(&seg_bytes);
        let seg_sha_for_checks = seg_sha.clone();
        store.put(&key_owned_by_a, &seg_bytes).unwrap();

        let st_id = deterministic_source_type_id("edr_sysmon");
        let mut st_names = BTreeMap::new();
        st_names.insert(st_id, "edr_sysmon".to_string());
        let mut st_counts = BTreeMap::new();
        st_counts.insert(st_id, 16u64);
        let rec = CatalogSegmentRecord {
            segment_id: "seg-mesh-a".into(),
            node_id: "ingest-1".into(),
            object_key: key_owned_by_a.clone(),
            object_uri: format!("memory://bucket/{key_owned_by_a}"),
            format: SegmentFormat::Seg,
            sha256: seg_sha,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: ts_ms,
            max_event_time_ms: ts_ms + 20_000,
            row_count: 16,
            bytes: seg_bytes.len() as u64,
            raw_wire_bytes: 4096,
            source_type_ids: vec![st_id],
            source_type_names: st_names,
            source_type_counts: st_counts,
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: ts_ms,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        catalog.register_segment(rec).await.unwrap();

        let search_req = SearchRequest {
            query: "class_uid=1007 device.hostname=\"ws-peer-01\"".into(),
            time_range: TimeRangeInput::new(
                now - chrono::Duration::hours(1),
                now + chrono::Duration::minutes(5),
            ),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        // 1. Node B (NON-owner!) runs the very first query:
        //    -> routes range GET through Node A (`/internal/cache/range`)
        //    -> Node A fetches 1× from ObjectStore and caches on Node A's NVMe
        //    -> Node B writes 0 bytes to Node B's NVMe!
        let resp_b = node_b
            .execute_search(&search_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(resp_b.total_count, 16);
        let gets_after_b = store.snapshot().range_gets + store.snapshot().full_gets;
        assert_eq!(
            gets_after_b, 1,
            "first query from non-owner Node B must issue exactly 1 ObjectStore GET via owner Node A"
        );
        assert_eq!(
            node_b.multi_vm_range_cache().unwrap().metrics().bytes_written,
            0,
            "non-owner Node B MUST write 0 bytes to its local NVMe disk"
        );
        assert!(
            node_a.multi_vm_range_cache().unwrap().metrics().bytes_written > 0,
            "owner Node A MUST populate its local NVMe disk"
        );
        assert_eq!(mesh_b.metrics().misses, 1);

        // 2. Now Node A (owner!) runs the exact same query:
        //    -> hits Node A's already-warm local NVMe cache -> 0 additional ObjectStore GETs!
        let resp_a = node_a
            .execute_search(&search_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(resp_a.total_count, 16);
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            1,
            "owner Node A must serve from NVMe warmed by Node B with 0 additional ObjectStore GETs (1× total across 2 nodes!)"
        );

        // 3. Verify Prometheus exposition on Node B includes all peer-cache + disk-pressure metrics.
        let prom = node_b.render_cache_prometheus_metrics();
        assert!(prom.contains("nanostore_search_peer_cache_hits_total"));
        assert!(prom.contains("nanostore_search_peer_cache_misses_total 1"));
        assert!(prom.contains("nanostore_search_peer_cache_fallbacks_total 0"));
        assert!(prom.contains("nanostore_search_peer_ring_size 2"));
        assert!(prom.contains("nanostore_range_cache_disk_pressure_evictions_total"));
        assert!(prom.contains("nanostore_range_cache_enospc_evictions_total"));

        // 4. P0-3: Explicit self-call from Node A to Node A returns 508 -> Fallback immediately
        //    with ZERO deadlock and ZERO additional ObjectStore GETs.
        let self_outcome = mesh_a
            .fetch_range_async(
                &addr_a,
                &key_owned_by_a,
                &seg_sha_for_checks,
                0,
                64,
                seg_bytes.len() as u64,
            )
            .await;
        assert!(
            matches!(self_outcome, nano_spool::storage::PeerFetchOutcome::Fallback),
            "self-call must fail fast via 508 Loop Detected -> Fallback, got {self_outcome:?}"
        );
        assert_eq!(store.snapshot().range_gets + store.snapshot().full_gets, 1);

        // 5. P0-1: GDPR tombstone on catalog -> idle owner Node A observes tombstone inside
        //    `/internal/cache/range` and returns 410 Gone -> Node B receives `Retired` (NOT
        //    `Fallback`), invalidates its local cache, and returns `NotFound` without touching S3!
        catalog
            .tombstone_segments(&["seg-mesh-a".to_string()], Utc::now().timestamp_millis())
            .await
            .unwrap();
        let retired_outcome = mesh_b
            .fetch_range_async(
                &addr_a,
                &key_owned_by_a,
                &seg_sha_for_checks,
                0,
                64,
                seg_bytes.len() as u64,
            )
            .await;
        assert!(
            matches!(retired_outcome, nano_spool::storage::PeerFetchOutcome::Retired),
            "tombstoned segment on idle owner must return PeerFetchOutcome::Retired, got {retired_outcome:?}"
        );
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            1,
            "GDPR retirement MUST NOT fall back to ObjectStore"
        );

        srv_a.abort();
        srv_b.abort();
        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
    }

    #[tokio::test]
    async fn r2_p0_1_small_segment_fast_path_propagates_peer_410_without_object_store_fallback_or_reader_cache(
    ) {
        let tmp_a = std::env::temp_dir().join(format!("nan6210_r2p01_a_{}", Uuid::now_v7()));
        let tmp_b = std::env::temp_dir().join(format!("nan6210_r2p01_b_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&tmp_a).unwrap();
        std::fs::create_dir_all(&tmp_b).unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(
            SimulatedS3Store::new(
                Arc::new(InMemoryObjectStore::new()),
                std::time::Duration::ZERO,
            )
            .with_real_sleep(false),
        );

        let node_a = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &tmp_a,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &tmp_b,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let token = "r2-p01-shared-secret".to_string();
        let app_a = router_with_token(Some(Arc::clone(&node_a)), Some(token.clone()));
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap().to_string();
        let srv_a = tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_a).await;
        });

        let addr_b = "127.0.0.1:39999".to_string();
        let mesh_a = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some(addr_a.clone()),
            static_peers: vec![addr_a.clone(), addr_b.clone()],
            internal_token: token.clone(),
            node_id: Some("r2-node-a".into()),
            ..Default::default()
        })
        .unwrap();
        let mesh_b = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some(addr_b.clone()),
            static_peers: vec![addr_a.clone(), addr_b.clone()],
            internal_token: token.clone(),
            node_id: Some("r2-node-b".into()),
            ..Default::default()
        })
        .unwrap();
        node_a.set_multi_vm_peer_mesh(Some(Arc::clone(&mesh_a)));
        node_b.set_multi_vm_peer_mesh(Some(Arc::clone(&mesh_b)));

        let ring = PeerRing::from_addrs([addr_a.as_str(), addr_b.as_str()], Some(&addr_b));
        let key_owned_by_a = (0..1000)
            .map(|i| format!("segments/day=2026-12-26/r2_p01_small_{i:04}.seg"))
            .find(|k| ring.resolve_owner(k) == PeerOwner::Remote(addr_a.clone()))
            .expect("find key owned by node A");

        let now = Utc::now();
        let ts_ms = (now - chrono::Duration::minutes(5)).timestamp_millis();
        let seg_bytes = build_test_segment("seg-r2-p01", "ws-gdpr-01", ts_ms);
        assert!(
            (seg_bytes.len() as u64) <= SMALL_FULL_SEG_CACHE_BYTES,
            "test segment must trigger the <= 512 KiB L1 inline fast path"
        );
        let seg_sha = hex_sha256(&seg_bytes);
        // Leave the blob present in ObjectStore (simulating pre-GC S3 after catalog GDPR tombstone!).
        store.put(&key_owned_by_a, &seg_bytes).unwrap();

        let st_id = deterministic_source_type_id("edr_sysmon");
        let rec = CatalogSegmentRecord {
            segment_id: "seg-r2-p01".into(),
            node_id: "ingest-1".into(),
            object_key: key_owned_by_a.clone(),
            object_uri: format!("memory://bucket/{key_owned_by_a}"),
            format: SegmentFormat::Seg,
            sha256: seg_sha,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: ts_ms,
            max_event_time_ms: ts_ms + 20_000,
            row_count: 16,
            bytes: seg_bytes.len() as u64,
            raw_wire_bytes: 4096,
            source_type_ids: vec![st_id],
            source_type_names: BTreeMap::from([(st_id, "edr_sysmon".to_string())]),
            source_type_counts: BTreeMap::from([(st_id, 16u64)]),
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: ts_ms,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        catalog.register_segment(rec.clone()).await.unwrap();

        // Prime both Pod A and Pod B catalog mirrors pre-tombstone (Pod B has warm catalog record
        // `rec` but has NOT opened the segment into `cached_readers` yet).
        let (a_found, b_found) = {
            let na = Arc::clone(&node_a);
            let nb = Arc::clone(&node_b);
            let k = key_owned_by_a.clone();
            tokio::task::spawn_blocking(move || {
                (
                    na.lookup_active_multi_vm_seg(&k).is_some(),
                    nb.lookup_active_multi_vm_seg(&k).is_some(),
                )
            })
            .await
            .unwrap()
        };
        assert!(a_found);
        assert!(b_found);
        assert_eq!(node_b.multi_vm_cached_reader_count(), 0);
        let gets_before = store.snapshot().range_gets + store.snapshot().full_gets;
        assert_eq!(gets_before, 0);

        // GDPR tombstone on catalog: Pod A will observe the tombstone inside `/internal/cache/range`
        // and return 410 Gone, while Pod B still holds the pre-tombstone `rec`!
        catalog
            .tombstone_segments(&["seg-r2-p01".to_string()], Utc::now().timestamp_millis())
            .await
            .unwrap();

        let node_b_cl = Arc::clone(&node_b);
        let rec_cl = rec.clone();
        let open_res = tokio::task::spawn_blocking(move || {
            node_b_cl.open_multi_vm_segment_range_cached_for_test(&rec_cl)
        })
        .await
        .unwrap();
        assert!(
            open_res.is_err(),
            "<= 512 KiB L1 fast path MUST propagate peer 410 Gone (NotFound) instead of falling through to open_source"
        );
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            gets_before,
            "peer 410 Gone on <= 512 KiB fast path MUST issue 0 ObjectStore GETs"
        );
        assert_eq!(
            node_b.multi_vm_cached_reader_count(),
            0,
            "peer 410 Gone MUST NOT populate Pod B cached_readers"
        );
        assert!(
            node_b
                .multi_vm_range_cache()
                .unwrap()
                .is_key_retired_since(&key_owned_by_a, 0),
            "peer 410 Gone MUST retire the object key in Pod B's local range cache"
        );

        srv_a.abort();
        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
    }
}
