// SPDX-License-Identifier: AGPL-3.0-or-later

//! Oracle Cloud (OCI) Object Storage cold tier: wire contract through the S3 Compatibility API
//! (NAN-6501).
//!
//! One contract ([`assert_store_contract`]) runs against:
//! - an in-process server that accepts only what OCI accepts: path-style URLs and a SigV4 scope
//!   signed for the OCI region (always on);
//! - a real bucket, opt-in, because it needs an OCI tenancy:
//!
//! ```text
//! NANO_COLD_TIER_PROVIDER=oci NANO_COLD_TIER_OCI_NAMESPACE=<namespace> \
//! NANO_COLD_TIER_REGION=us-ashburn-1 NANO_COLD_TIER_BUCKET=<bucket> \
//! NANO_COLD_TIER_ACCESS_KEY_ID=<key> NANO_COLD_TIER_SECRET_ACCESS_KEY=<secret> \
//! cargo test -p nano-spool --test oci_object_storage -- --ignored --nocapture
//! ```

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use nano_spool::storage::{
    verify_conditional_writes, ColdTierConfig, ColdTierProvider, ConditionalWriteSupport,
    InMemoryObjectStore, ObjectStore, S3CompatObjectStore, S3Config, StorageError,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const REGION: &str = "us-ashburn-1";
const ACCESS_KEY: &str = "oci-customer-access-key";
const SECRET_KEY: &str = "oci-customer-secret-key";
const PAGE_SIZE: usize = 2;

#[derive(Clone, Default)]
struct MockOci {
    store: Arc<InMemoryObjectStore>,
    uploads: Arc<Mutex<HashMap<String, BTreeMap<u32, Vec<u8>>>>>,
    requests: Arc<Mutex<Vec<String>>>,
    ignore_conditional_headers: bool,
}

impl MockOci {
    fn saw(&self, needle: &str) -> bool {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains(needle))
    }
}

/// OCI accepts SigV4 only, scoped to the region of the endpoint.
fn signed_for_region(headers: &HeaderMap) -> bool {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/"))
        && auth.contains(&format!("/{REGION}/s3/aws4_request"))
        && headers.contains_key("x-amz-date")
        && headers.contains_key("x-amz-content-sha256")
}

fn signature_error() -> Response {
    (
        StatusCode::FORBIDDEN,
        "<Error><Code>SignatureDoesNotMatch</Code></Error>",
    )
        .into_response()
}

async fn handle_bucket(
    State(mock): State<MockOci>,
    AxumPath(bucket): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !signed_for_region(&headers) {
        return signature_error();
    }
    mock.requests.lock().unwrap().push(format!("LIST /{bucket}"));
    let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
    let start: usize = params
        .get("continuation-token")
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    let all = mock.store.list_prefix(prefix).unwrap();
    let end = (start + PAGE_SIZE).min(all.len());
    let truncated = end < all.len();
    let mut xml = format!("<ListBucketResult><IsTruncated>{truncated}</IsTruncated>");
    if truncated {
        xml.push_str(&format!(
            "<NextContinuationToken>{end}</NextContinuationToken>"
        ));
    }
    for item in &all[start..end] {
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><Size>{}</Size><ETag>&quot;{}&quot;</ETag></Contents>",
            item.key, item.size, item.etag
        ));
    }
    xml.push_str("</ListBucketResult>");
    (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
}

fn stored(result: nano_spool::storage::Result<nano_spool::storage::ObjectMeta>) -> Response {
    match result {
        Ok(meta) => (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))]).into_response(),
        Err(StorageError::CasConflict { .. }) => StatusCode::PRECONDITION_FAILED.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_object(
    State(mock): State<MockOci>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !signed_for_region(&headers) {
        return signature_error();
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let (if_none_match, if_match) = (header("if-none-match"), header("if-match"));
    let condition = match (&if_none_match, &if_match) {
        (Some(v), _) => format!(" If-None-Match={v}"),
        (_, Some(_)) => " If-Match".to_string(),
        _ => String::new(),
    };
    let upload_id = params.get("uploadId").cloned();
    let multipart = if params.contains_key("uploads") {
        " uploads"
    } else if upload_id.is_some() {
        " uploadId"
    } else {
        ""
    };
    mock.requests
        .lock()
        .unwrap()
        .push(format!("{method} /{bucket}/{key}{multipart}{condition}"));

    match (method, upload_id) {
        (Method::POST, None) => {
            let id = format!("upload-{}", mock.uploads.lock().unwrap().len());
            mock.uploads
                .lock()
                .unwrap()
                .insert(id.clone(), BTreeMap::new());
            format!("<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>")
                .into_response()
        }
        (Method::PUT, Some(id)) => {
            let part: u32 = params["partNumber"].parse().unwrap();
            mock.uploads
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .insert(part, body.to_vec());
            (StatusCode::OK, [("etag", format!("\"part-{part}\""))]).into_response()
        }
        (Method::POST, Some(id)) => {
            let parts = mock.uploads.lock().unwrap().remove(&id).unwrap();
            let meta = mock.store.put(&key, &parts.into_values().flatten().collect::<Vec<u8>>());
            format!(
                "<CompleteMultipartUploadResult><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
                meta.unwrap().etag
            )
            .into_response()
        }
        (Method::PUT, None) if mock.ignore_conditional_headers => {
            stored(mock.store.put(&key, &body))
        }
        (Method::PUT, None) if if_none_match.is_some() => {
            stored(mock.store.put_if_match(&key, &body, None))
        }
        (Method::PUT, None) if if_match.is_some() => {
            stored(mock.store.put_if_match(&key, &body, if_match.as_deref()))
        }
        (Method::PUT, None) => stored(mock.store.put(&key, &body)),
        (Method::HEAD, _) => match mock.store.head(&key) {
            Ok(meta) => (
                StatusCode::OK,
                [
                    ("content-length", meta.size.to_string()),
                    ("etag", format!("\"{}\"", meta.etag)),
                ],
            )
                .into_response(),
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        },
        (Method::GET, _) => match (mock.store.get_all(&key), header("range")) {
            (Ok(bytes), Some(range)) => {
                let (from, to) = range
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                    .unwrap();
                let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
                let to = to.min(bytes.len() - 1);
                (
                    StatusCode::PARTIAL_CONTENT,
                    [("content-range", format!("bytes {from}-{to}/{}", bytes.len()))],
                    bytes[from..=to].to_vec(),
                )
                    .into_response()
            }
            (Ok(bytes), None) => bytes.into_response(),
            (Err(_), _) => StatusCode::NOT_FOUND.into_response(),
        },
        (Method::DELETE, _) => {
            let _ = mock.store.delete(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn spawn_mock(mock: MockOci) -> String {
    let app = Router::new()
        .route("/{bucket}", any(handle_bucket))
        .route("/{bucket}/{*key}", any(handle_object))
        .layer(DefaultBodyLimit::disable())
        .with_state(mock);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

fn config_for(endpoint: &str) -> ColdTierConfig {
    let env = HashMap::from([
        ("NANO_COLD_TIER_PROVIDER", "oci"),
        ("NANO_COLD_TIER_ENDPOINT", endpoint),
        ("NANO_COLD_TIER_REGION", REGION),
        ("NANO_COLD_TIER_BUCKET", "nano-cold"),
        ("NANO_COLD_TIER_PREFIX", "nanostore"),
        ("NANO_COLD_TIER_ACCESS_KEY_ID", ACCESS_KEY),
        ("NANO_COLD_TIER_SECRET_ACCESS_KEY", SECRET_KEY),
    ]);
    ColdTierConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap()
}

/// Every object-store behavior nano/spool relies on. `multipart_len` must be above the store's
/// multipart threshold.
fn assert_store_contract(store: &dyn ObjectStore, multipart_len: usize) {
    // Put, head, full get, range get.
    let key = "contract/segments/a.seg";
    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    store.put(key, &payload).expect("put");
    let head = store.head(key).expect("head");
    assert_eq!(head.size, payload.len() as u64);
    assert!(!head.etag.is_empty(), "HEAD must return an ETag");
    assert_eq!(store.get_all(key).expect("get"), payload);
    assert_eq!(
        store.get_range(key, 100, 50).expect("range get"),
        payload[100..150]
    );

    // Missing objects are `NotFound`, never a generic failure.
    for missing in [
        store.head("contract/missing").map(|_| ()),
        store.get_all("contract/missing").map(|_| ()),
    ] {
        assert!(matches!(missing, Err(StorageError::NotFound { .. })));
    }

    // Conditional writes: create-only, stale ETag, current ETag.
    let manifest = "contract/manifest.json";
    store.put_if_match(manifest, b"v1", None).expect("create");
    assert!(
        matches!(
            store.put_if_match(manifest, b"v1-again", None),
            Err(StorageError::CasConflict { .. })
        ),
        "If-None-Match: * must refuse a second create"
    );
    let etag = store.head(manifest).unwrap().etag;
    store
        .put_if_match(manifest, b"v2", Some(&etag))
        .expect("update with the current ETag");
    assert!(
        matches!(
            store.put_if_match(manifest, b"v3", Some(&etag)),
            Err(StorageError::CasConflict { .. })
        ),
        "If-Match must refuse a stale ETag"
    );
    assert_eq!(store.get_all(manifest).unwrap(), b"v2");
    assert_eq!(
        verify_conditional_writes(store).unwrap(),
        ConditionalWriteSupport::Enforced
    );

    // Multipart upload.
    let big_key = "contract/segments/b-multipart.seg";
    let big: Vec<u8> = (0..multipart_len).map(|i| (i % 253) as u8).collect();
    assert_eq!(store.put(big_key, &big).expect("multipart").size, big.len() as u64);
    assert_eq!(store.head(big_key).unwrap().size, big.len() as u64);
    assert!(store.get_all(big_key).unwrap() == big, "multipart content");

    // List: sorted, scoped to the prefix, and complete.
    let keys = |prefix: &str| -> Vec<String> {
        store
            .list_prefix(prefix)
            .expect("list")
            .into_iter()
            .map(|o| o.key)
            .collect()
    };
    assert_eq!(keys("contract/"), [manifest, key, big_key]);
    assert_eq!(keys("contract/segments/"), [key, big_key]);

    // Delete is idempotent and leaves nothing behind.
    for k in [key, manifest, big_key, key] {
        store.delete(k).expect("delete");
    }
    assert!(keys("contract/").is_empty());
}

#[tokio::test]
async fn oci_config_meets_the_store_contract_over_the_wire() {
    let mock = MockOci::default();
    let endpoint = spawn_mock(mock.clone()).await;
    let cfg = config_for(&endpoint);
    assert_eq!(cfg.provider, ColdTierProvider::Oci);

    tokio::task::spawn_blocking(move || {
        let probe = cfg.probe();
        assert!(probe.enabled && probe.reachable, "{probe:?}");
        // Below the 64 MiB production threshold here; multipart has its own test.
        assert_store_contract(cfg.build_object_store().unwrap().unwrap().as_ref(), 8192);
    })
    .await
    .unwrap();

    assert!(mock.saw("LIST /nano-cold"), "bucket must be in the path");
    assert!(mock.saw("PUT /nano-cold/nanostore/contract/segments/a.seg"));
    assert!(mock.saw("contract/manifest.json If-None-Match=*"));
    assert!(mock.saw("contract/manifest.json If-Match"));
}

#[tokio::test]
async fn oci_multipart_upload_meets_the_store_contract() {
    let mock = MockOci::default();
    let endpoint = spawn_mock(mock.clone()).await;
    let mut cfg = S3Config::for_oci("acmens", REGION, "nano-cold", ACCESS_KEY, SECRET_KEY)
        .unwrap()
        .with_multipart_threshold_bytes(8192)
        .with_multipart_part_size_bytes(3000);
    assert!(cfg.force_path_style);
    cfg.endpoint = endpoint;

    tokio::task::spawn_blocking(move || {
        assert_store_contract(&S3CompatObjectStore::new(cfg).unwrap(), 10_000);
    })
    .await
    .unwrap();

    assert!(mock.saw("POST /nano-cold/contract/segments/b-multipart.seg uploads"));
    assert!(mock.saw("PUT /nano-cold/contract/segments/b-multipart.seg uploadId"));
    assert!(mock.uploads.lock().unwrap().is_empty(), "upload completed");
}

#[tokio::test]
async fn a_store_that_ignores_conditional_headers_is_reported() {
    let mock = MockOci {
        ignore_conditional_headers: true,
        ..MockOci::default()
    };
    let cfg = config_for(&spawn_mock(mock.clone()).await);
    let support = tokio::task::spawn_blocking(move || {
        verify_conditional_writes(cfg.build_object_store().unwrap().unwrap().as_ref())
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(&support, ConditionalWriteSupport::Ignored(why) if why.contains("If-None-Match")),
        "{support:?}"
    );
    assert_eq!(mock.store.object_count(), 0, "the check object is deleted");
}

#[tokio::test]
async fn a_request_signed_for_another_region_is_refused() {
    let mut cfg = config_for(&spawn_mock(MockOci::default()).await);
    cfg.region = "eu-frankfurt-1".to_string();
    let probe = tokio::task::spawn_blocking(move || cfg.probe())
        .await
        .unwrap();
    assert!(!probe.reachable);
    assert!(probe.message.contains("403"), "{}", probe.message);
}

/// Live check against the bucket named by `NANO_COLD_TIER_*`. It works under a unique prefix and
/// deletes what it writes.
#[test]
#[ignore = "requires a live OCI bucket (NANO_COLD_TIER_PROVIDER=oci and credentials)"]
fn live_oci_bucket_meets_the_store_contract() {
    let mut cfg = ColdTierConfig::from_env().expect("NANO_COLD_TIER_* configuration");
    assert_eq!(cfg.provider, ColdTierProvider::Oci);
    cfg.prefix = format!("nano-live-check/{}", uuid::Uuid::new_v4());
    let probe = cfg.probe();
    assert!(probe.reachable, "{}", probe.message);
    let store = cfg.build_object_store().unwrap().unwrap();
    // 65 MiB is above the 64 MiB production threshold: five 16 MiB parts.
    assert_store_contract(store.as_ref(), 65 * 1024 * 1024);
    println!("live contract passed: {} ({})", cfg.object_uri(""), probe.message);
}
