// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end loopback `hyper` mock-server tests for NAN-6104 Workstream 1:
//! - AWS STS AssumeRole + SQS + S3 drivers (`aws_sqs`, `aws_s3`)
//! - CrowdStrike FDR driver (`crowdstrike_fdr`: manifest, SHA-256 verify, `fdrv2-*` drop, `start_from`)
//! - GCP Pub/Sub driver (`gcp_pubsub`: OAuth2 RS256 JWT + GCE metadata + `:pull` + `:acknowledge`)
//! - Strict end-to-end durability (`200 OK` vs `429`/`503` backpressure)
//! - SigV4 determinism, CloudTrail `Records` splitting, gzip/zstd/zip-bomb, SNS unwrap,
//!   `s3:TestEvent` safe deletion, `split_azure_records_batch` 10,000 cap + truncation marker,
//!   SSRF safety, and graceful shutdown.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io::Write as _;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::{digest, rsa, signature};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nano_connector::cloud_pull::{
    AZURE_RECORDS_CAP, AwsAuthConfig, AwsCredentials, AwsCredentialsProvider, AwsS3Config,
    AwsS3Driver, AwsSqsConfig, AwsSqsDriver, BatchProgressRecorder, CloudPullHecConfig,
    CloudPullHecEmitter, CloudPullRouter, CrowdstrikeFdrConfig, CrowdstrikeFdrDriver,
    FDR_CURSOR_KEY, FDR_START_CUTOFF_KEY, FdrChecksumMode, FdrStartFrom, GcpPubSubConfig,
    GcpPubSubDriver, GcpTokenProvider, PulledEvent, S3Notification, SignOptions,
    parse_s3_notification, sign_aws_request, sign_aws_request_with_options,
    split_azure_records_batch, split_s3_object_lines, split_s3_object_lines_with_cap,
    validate_aws_endpoint,
};
use nano_connector::kafka_pull::MemoryCheckpointStore;
use nano_connector::service::feed::Secret;
use nanosiem_core::source_configs::types::RoutingRule;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;
use uuid::Uuid;

// ============================================================================
// Mock `nanostore` HEC Server (`/services/collector/event`)
// ============================================================================

#[derive(Clone)]
struct MockNanostore {
    base_url: String,
    status_sequence: Arc<Mutex<VecDeque<u16>>>,
    default_status: Arc<AtomicU16>,
    events: Arc<Mutex<Vec<Value>>>,
    tenants_seen: Arc<Mutex<Vec<Option<String>>>>,
    request_count: Arc<AtomicUsize>,
}

impl MockNanostore {
    async fn start(token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let status_sequence = Arc::new(Mutex::new(VecDeque::new()));
        let default_status = Arc::new(AtomicU16::new(200));
        let events = Arc::new(Mutex::new(Vec::new()));
        let tenants_seen = Arc::new(Mutex::new(Vec::new()));
        let request_count = Arc::new(AtomicUsize::new(0));
        let expected_auth = format!("Splunk {token}");

        let ss = status_sequence.clone();
        let ds = default_status.clone();
        let evs = events.clone();
        let ts = tenants_seen.clone();
        let rc = request_count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let (ss, ds, evs, ts, rc, expected_auth) = (
                    ss.clone(),
                    ds.clone(),
                    evs.clone(),
                    ts.clone(),
                    rc.clone(),
                    expected_auth.clone(),
                );
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let (ss, ds, evs, ts, rc, expected_auth) = (
                            ss.clone(),
                            ds.clone(),
                            evs.clone(),
                            ts.clone(),
                            rc.clone(),
                            expected_auth.clone(),
                        );
                        async move {
                            rc.fetch_add(1, Ordering::SeqCst);
                            let path = req.uri().path().to_string();
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let tenant = req
                                .headers()
                                .get("x-tenant-id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();

                            if path != "/services/collector/event" {
                                return Ok::<_, Infallible>(
                                    hyper::Response::builder()
                                        .status(404)
                                        .body(Full::new(Bytes::from("not found")))
                                        .unwrap(),
                                );
                            }
                            if auth != expected_auth {
                                return Ok(hyper::Response::builder()
                                    .status(401)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(
                                        r#"{"text":"Invalid token","code":4}"#,
                                    )))
                                    .unwrap());
                            }

                            let code = ss
                                .lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or_else(|| ds.load(Ordering::SeqCst));

                            if code == 429 || code == 503 {
                                return Ok(hyper::Response::builder()
                                    .status(code)
                                    .header("retry-after", "1")
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(
                                        r#"{"text":"Server is busy","code":9}"#,
                                    )))
                                    .unwrap());
                            }
                            if code != 200 {
                                return Ok(hyper::Response::builder()
                                    .status(code)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(
                                        r#"{"text":"Error","code":8}"#,
                                    )))
                                    .unwrap());
                            }

                            ts.lock().unwrap().push(tenant);
                            let text = String::from_utf8_lossy(&body);
                            let mut accepted = 0usize;
                            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                                let v: Value = serde_json::from_str(line).unwrap();
                                evs.lock().unwrap().push(v);
                                accepted += 1;
                            }

                            let resp = json!({
                                "text": "Success",
                                "code": 0,
                                "accepted": accepted,
                                "unknown_quarantined": 0,
                                "malformed_events": 0,
                                "oversize_rejected_events": 0
                            });
                            Ok(hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(resp.to_string())))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        Self {
            base_url,
            status_sequence,
            default_status,
            events,
            tenants_seen,
            request_count,
        }
    }

    fn set_default_status(&self, code: u16) {
        self.default_status.store(code, Ordering::SeqCst);
    }

    fn push_statuses(&self, codes: &[u16]) {
        let mut q = self.status_sequence.lock().unwrap();
        for &c in codes {
            q.push_back(c);
        }
    }

    fn received_events(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }
}

// ============================================================================
// Mock AWS Server (STS AssumeRole + SQS + S3)
// ============================================================================

#[derive(Clone)]
struct MockSqsItem {
    id: String,
    receipt: String,
    body: String,
    sent_timestamp_ms: Option<i64>,
    string_attrs: HashMap<String, String>,
    binary_attrs: HashMap<String, String>,
}

#[derive(Clone)]
struct MockAwsState {
    queue_messages: Arc<Mutex<Vec<MockSqsItem>>>,
    deleted_receipts: Arc<Mutex<Vec<String>>>,
    visibility_changes: Arc<Mutex<Vec<(String, u32)>>>,
    receive_forms: Arc<Mutex<Vec<HashMap<String, String>>>>,
    receive_delay_ms: Arc<AtomicUsize>,
    s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>>, // "/bucket/key" -> bytes
    s3_gets: Arc<Mutex<Vec<String>>>,
    s3_auth_headers: Arc<Mutex<Vec<(String, String)>>>, // (decoded_path, authorization)
    sts_calls: Arc<Mutex<Vec<HashMap<String, String>>>>,
    auth_headers_seen: Arc<Mutex<Vec<(String, Option<String>)>>>, // (authorization, security_token)
}

struct MockAws {
    base_url: String,
    state: MockAwsState,
}

impl MockAws {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let state = MockAwsState {
            queue_messages: Arc::new(Mutex::new(Vec::new())),
            deleted_receipts: Arc::new(Mutex::new(Vec::new())),
            visibility_changes: Arc::new(Mutex::new(Vec::new())),
            receive_forms: Arc::new(Mutex::new(Vec::new())),
            receive_delay_ms: Arc::new(AtomicUsize::new(0)),
            s3_objects: Arc::new(Mutex::new(HashMap::new())),
            s3_gets: Arc::new(Mutex::new(Vec::new())),
            s3_auth_headers: Arc::new(Mutex::new(Vec::new())),
            sts_calls: Arc::new(Mutex::new(Vec::new())),
            auth_headers_seen: Arc::new(Mutex::new(Vec::new())),
        };
        let st = state.clone();

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let st = st.clone();
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_string();
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let sec_tok = req
                                .headers()
                                .get("x-amz-security-token")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            st.auth_headers_seen.lock().unwrap().push((auth.clone(), sec_tok));

                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();

                            if method == hyper::Method::GET {
                                // S3 GetObject (path-style: /bucket/key)
                                let decoded_path = percent_encoding::percent_decode_str(&path)
                                    .decode_utf8_lossy()
                                    .into_owned();
                                st.s3_gets.lock().unwrap().push(decoded_path.clone());
                                st.s3_auth_headers
                                    .lock()
                                    .unwrap()
                                    .push((decoded_path.clone(), auth));
                                if let Some(bytes) = st.s3_objects.lock().unwrap().get(&decoded_path)
                                {
                                    return Ok::<_, Infallible>(
                                        hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(Bytes::from(bytes.clone())))
                                            .unwrap(),
                                    );
                                }
                                return Ok(hyper::Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::from(
                                        "<Error><Code>NoSuchKey</Code><Message>Not found</Message></Error>",
                                    )))
                                    .unwrap());
                            }

                            // POST form query: STS or SQS
                            let form: HashMap<String, String> =
                                url::form_urlencoded::parse(&body)
                                    .into_owned()
                                    .collect();
                            let action = form.get("Action").map(String::as_str).unwrap_or("");

                            match action {
                                "AssumeRole" => {
                                    st.sts_calls.lock().unwrap().push(form);
                                    let xml = r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                                      <AssumeRoleResult>
                                        <Credentials>
                                          <AccessKeyId>ASIATEMPKEY123456</AccessKeyId>
                                          <SecretAccessKey>temp-secret-key-not-logged</SecretAccessKey>
                                          <SessionToken>temp-sts-session-token-xyz</SessionToken>
                                          <Expiration>2099-01-01T00:00:00Z</Expiration>
                                        </Credentials>
                                      </AssumeRoleResult>
                                    </AssumeRoleResponse>"#;
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "text/xml")
                                        .body(Full::new(Bytes::from(xml)))
                                        .unwrap())
                                }
                                "ReceiveMessage" => {
                                    let delay_ms = st.receive_delay_ms.load(Ordering::SeqCst);
                                    if delay_ms > 0 {
                                        tokio::time::sleep(Duration::from_millis(delay_ms as u64))
                                            .await;
                                    }
                                    let want_attrs = form
                                        .get("MessageAttributeName.1")
                                        .map(String::as_str)
                                        == Some("All");
                                    st.receive_forms.lock().unwrap().push(form);

                                    // Return all non-deleted messages currently in the queue.
                                    let deleted = st.deleted_receipts.lock().unwrap().clone();
                                    let msgs: Vec<_> = st
                                        .queue_messages
                                        .lock()
                                        .unwrap()
                                        .iter()
                                        .filter(|m| !deleted.contains(&m.receipt))
                                        .cloned()
                                        .collect();

                                    let mut xml = String::from(
                                        r#"<ReceiveMessageResponse><ReceiveMessageResult>"#,
                                    );
                                    for m in msgs {
                                        xml.push_str("<Message>");
                                        xml.push_str(&format!(
                                            "<MessageId>{}</MessageId>",
                                            xml_escape(&m.id)
                                        ));
                                        xml.push_str(&format!(
                                            "<ReceiptHandle>{}</ReceiptHandle>",
                                            xml_escape(&m.receipt)
                                        ));
                                        xml.push_str(&format!("<Body>{}</Body>", xml_escape(&m.body)));
                                        if let Some(ts_ms) = m.sent_timestamp_ms {
                                            xml.push_str(&format!(
                                                "<Attribute><Name>SentTimestamp</Name><Value>{ts_ms}</Value></Attribute>"
                                            ));
                                        }
                                        if want_attrs {
                                            for (k, v) in &m.string_attrs {
                                                xml.push_str(&format!(
                                                    "<MessageAttribute><Name>{}</Name><Value><DataType>String</DataType><StringValue>{}</StringValue></Value></MessageAttribute>",
                                                    xml_escape(k),
                                                    xml_escape(v),
                                                ));
                                            }
                                            for (k, v) in &m.binary_attrs {
                                                xml.push_str(&format!(
                                                    "<MessageAttribute><Name>{}</Name><Value><DataType>Binary</DataType><BinaryValue>{}</BinaryValue></Value></MessageAttribute>",
                                                    xml_escape(k),
                                                    xml_escape(v),
                                                ));
                                            }
                                        }
                                        xml.push_str("</Message>");
                                    }
                                    xml.push_str("</ReceiveMessageResult></ReceiveMessageResponse>");

                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "text/xml")
                                        .body(Full::new(Bytes::from(xml)))
                                        .unwrap())
                                }
                                "DeleteMessage" => {
                                    if let Some(rh) = form.get("ReceiptHandle") {
                                        st.deleted_receipts.lock().unwrap().push(rh.clone());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "text/xml")
                                        .body(Full::new(Bytes::from(
                                            "<DeleteMessageResponse/>",
                                        )))
                                        .unwrap())
                                }
                                "ChangeMessageVisibility" => {
                                    if let (Some(rh), Some(vt)) = (
                                        form.get("ReceiptHandle"),
                                        form.get("VisibilityTimeout")
                                            .and_then(|s| s.parse::<u32>().ok()),
                                    ) {
                                        st.visibility_changes
                                            .lock()
                                            .unwrap()
                                            .push((rh.clone(), vt));
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "text/xml")
                                        .body(Full::new(Bytes::from(
                                            "<ChangeMessageVisibilityResponse/>",
                                        )))
                                        .unwrap())
                                }
                                _ => Ok(hyper::Response::builder()
                                    .status(400)
                                    .body(Full::new(Bytes::from(
                                        "<Error><Code>InvalidAction</Code></Error>",
                                    )))
                                    .unwrap()),
                            }
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        Self { base_url, state }
    }

    fn enqueue(&self, id: &str, receipt: &str, body: &str) {
        self.state.queue_messages.lock().unwrap().push(MockSqsItem {
            id: id.to_string(),
            receipt: receipt.to_string(),
            body: body.to_string(),
            sent_timestamp_ms: None,
            string_attrs: HashMap::new(),
            binary_attrs: HashMap::new(),
        });
    }

    fn enqueue_with_meta(
        &self,
        id: &str,
        receipt: &str,
        body: &str,
        sent_timestamp_ms: Option<i64>,
        string_attrs: HashMap<String, String>,
        binary_attrs: HashMap<String, String>,
    ) {
        self.state.queue_messages.lock().unwrap().push(MockSqsItem {
            id: id.to_string(),
            receipt: receipt.to_string(),
            body: body.to_string(),
            sent_timestamp_ms,
            string_attrs,
            binary_attrs,
        });
    }

    fn put_s3(&self, bucket: &str, key: &str, bytes: Vec<u8>) {
        // Preserve leading `/` in S3 keys (`"/foo"` -> `"/bucket//foo"`).
        self.state
            .s3_objects
            .lock()
            .unwrap()
            .insert(format!("/{bucket}/{key}"), bytes);
    }

    fn deleted_receipts(&self) -> Vec<String> {
        self.state.deleted_receipts.lock().unwrap().clone()
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, data).as_ref())
}

fn rule(
    priority: i32,
    match_field: &str,
    match_type: &str,
    match_value: Option<&str>,
    target: &str,
) -> RoutingRule {
    RoutingRule {
        id: Uuid::new_v4(),
        source_configuration_id: Uuid::new_v4(),
        priority,
        match_field: match_field.to_string(),
        match_type: match_type.to_string(),
        match_value: match_value.map(str::to_string),
        target_source_type: target.to_string(),
        created_at: Utc::now(),
        fires_24h: None,
        last_fired_at: None,
    }
}

// ============================================================================
// Mock GCP OAuth2 + Pub/Sub + GCE Metadata Server
// ============================================================================

#[derive(Clone)]
struct MockGcpState {
    expected_pub_key_der: Option<Vec<u8>>,
    oauth_calls: Arc<AtomicUsize>,
    oauth_forms: Arc<Mutex<Vec<HashMap<String, String>>>>,
    metadata_calls: Arc<AtomicUsize>,
    pull_messages: Arc<Mutex<Vec<Value>>>,
    acked_ids: Arc<Mutex<Vec<String>>>,
    modify_ack_calls: Arc<Mutex<Vec<(Vec<String>, u64)>>>,
}

struct MockGcp {
    base_url: String,
    state: MockGcpState,
}

impl MockGcp {
    async fn start(expected_pub_key_der: Option<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let state = MockGcpState {
            expected_pub_key_der,
            oauth_calls: Arc::new(AtomicUsize::new(0)),
            oauth_forms: Arc::new(Mutex::new(Vec::new())),
            metadata_calls: Arc::new(AtomicUsize::new(0)),
            pull_messages: Arc::new(Mutex::new(Vec::new())),
            acked_ids: Arc::new(Mutex::new(Vec::new())),
            modify_ack_calls: Arc::new(Mutex::new(Vec::new())),
        };
        let st = state.clone();

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let st = st.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let metadata_flavor = req
                                .headers()
                                .get("metadata-flavor")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();

                            if path == "/token" {
                                st.oauth_calls.fetch_add(1, Ordering::SeqCst);
                                let form: HashMap<String, String> =
                                    url::form_urlencoded::parse(&body).into_owned().collect();
                                st.oauth_forms.lock().unwrap().push(form.clone());
                                match form.get("grant_type").map(String::as_str) {
                                    Some("urn:ietf:params:oauth:grant-type:jwt-bearer") => {
                                        let assertion =
                                            form.get("assertion").expect("missing JWT assertion");
                                        let parts: Vec<&str> = assertion.split('.').collect();
                                        assert_eq!(
                                            parts.len(),
                                            3,
                                            "JWT must have 3 dot-separated parts"
                                        );

                                        // Cryptographically verify the RS256 signature!
                                        if let Some(ref pub_der) = st.expected_pub_key_der {
                                            let signing_input = format!("{}.{}", parts[0], parts[1]);
                                            let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
                                            let verifier = signature::UnparsedPublicKey::new(
                                                &signature::RSA_PKCS1_2048_8192_SHA256,
                                                pub_der,
                                            );
                                            verifier
                                                .verify(signing_input.as_bytes(), &sig)
                                                .expect("mock OAuth2 server verified RS256 JWT signature");
                                        }
                                    }
                                    Some("refresh_token") => {
                                        assert!(
                                            form.get("client_id").is_some_and(|v| !v.is_empty()),
                                            "refresh_token grant requires client_id"
                                        );
                                        assert!(
                                            form.get("client_secret").is_some_and(|v| !v.is_empty()),
                                            "refresh_token grant requires client_secret"
                                        );
                                        assert!(
                                            form.get("refresh_token").is_some_and(|v| !v.is_empty()),
                                            "refresh_token grant requires refresh_token"
                                        );
                                    }
                                    other => panic!("unexpected OAuth2 grant_type: {other:?}"),
                                }

                                return Ok::<_, Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(
                                            r#"{"access_token":"ya29.mock-gcp-token","expires_in":3600,"token_type":"Bearer"}"#,
                                        )))
                                        .unwrap(),
                                );
                            }

                            if path == "/computeMetadata/v1/instance/service-accounts/default/token"
                            {
                                assert_eq!(metadata_flavor, "Google");
                                st.metadata_calls.fetch_add(1, Ordering::SeqCst);
                                return Ok(hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(
                                        r#"{"access_token":"ya29.gce-metadata-token","expires_in":3600}"#,
                                    )))
                                    .unwrap());
                            }

                            if !auth.starts_with("Bearer ya29.") {
                                return Ok(hyper::Response::builder()
                                    .status(401)
                                    .body(Full::new(Bytes::from(r#"{"error":{"message":"unauthorized"}}"#)))
                                    .unwrap());
                            }

                            if path.ends_with(":pull") {
                                let acked = st.acked_ids.lock().unwrap().clone();
                                let remaining: Vec<Value> = st
                                    .pull_messages
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .filter(|m| {
                                        let id = m["ackId"].as_str().unwrap_or("");
                                        !acked.iter().any(|a| a == id)
                                    })
                                    .cloned()
                                    .collect();
                                let resp = json!({ "receivedMessages": remaining });
                                return Ok(hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(resp.to_string())))
                                    .unwrap());
                            }

                            if path.ends_with(":modifyAckDeadline") {
                                let req_json: Value = serde_json::from_slice(&body).unwrap();
                                let ids: Vec<String> = req_json["ackIds"]
                                    .as_array()
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|v| v.as_str().map(str::to_string))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let deadline = req_json["ackDeadlineSeconds"]
                                    .as_u64()
                                    .unwrap_or(0);
                                st.modify_ack_calls.lock().unwrap().push((ids, deadline));
                                return Ok(hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from("{}")))
                                    .unwrap());
                            }

                            if path.ends_with(":acknowledge") {
                                let req_json: Value = serde_json::from_slice(&body).unwrap();
                                if let Some(ids) = req_json["ackIds"].as_array() {
                                    let mut guard = st.acked_ids.lock().unwrap();
                                    for id in ids {
                                        if let Some(s) = id.as_str() {
                                            guard.push(s.to_string());
                                        }
                                    }
                                }
                                return Ok(hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from("{}")))
                                    .unwrap());
                            }

                            Ok(hyper::Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from("not found")))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        Self { base_url, state }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn aws_sqs_with_sts_assume_role_and_backpressure_durability() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("test-hec-token").await;

    aws.enqueue(
        "msg-1",
        "rh-sqs-1",
        r#"{"eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}"#,
    );

    // Posture 2: static keys chaining into STS AssumeRole + ExternalId!
    let creds_json = json!({
        "access_key_id": "AKIASTATICBASE",
        "secret_access_key": "static-base-secret-never-logged",
        "assume_role_arn": "arn:aws:iam::111122223333:role/NanoIngestRole",
        "external_id": "ext-tenant-42"
    });
    let auth_cfg = AwsAuthConfig::from_source_creds(Some(&creds_json), "us-east-1", "prod sqs!")
        .with_loopback_for_tests(Some(aws.base_url.clone()));
    let creds = AwsCredentialsProvider::new(auth_cfg).unwrap();

    let sqs_cfg = AwsSqsConfig::from_connection_config(
        "prod-sqs",
        &json!({
            "queue_url": format!("{}/111122223333/logs-queue", aws.base_url),
            "region": "us-east-1",
            "poll_secs": 1,
            "client_concurrency": 2,
            "visibility_timeout_secs": 60
        }),
        Some("tenant-alpha".into()),
    )
    .unwrap()
    .with_loopback_for_tests();

    let router = CloudPullRouter::compile(
        &[rule(
            1,
            "message",
            "contains",
            Some("iam.amazonaws.com"),
            "aws_cloudtrail",
        )],
        Some("aws_generic".into()),
    )
    .unwrap();

    let mut hec_cfg =
        CloudPullHecConfig::new(&nanostore.base_url, Secret::new("test-hec-token"), "aws_sqs");
    hec_cfg.tenant_id = Some("tenant-alpha".into());
    let emitter = CloudPullHecEmitter::new(hec_cfg).unwrap();

    let driver = AwsSqsDriver::new(sqs_cfg, creds, router, emitter).unwrap();

    // 1. Backpressure (429): SQS DeleteMessage MUST NOT be called!
    nanostore.set_default_status(429);
    let bp = driver.poll_once().await.unwrap();
    assert_eq!(bp.messages_received, 1);
    assert_eq!(bp.messages_deleted, 0);
    assert!(bp.backpressured);
    assert!(aws.deleted_receipts().is_empty(), "SQS message must NOT be deleted on 429");
    assert!(nanostore.received_events().is_empty());

    // Verify STS AssumeRole was called ONCE (cached!) with ExternalId & sanitized RoleSessionName.
    {
        let sts_calls = aws.state.sts_calls.lock().unwrap();
        assert_eq!(sts_calls.len(), 1);
        assert_eq!(
            sts_calls[0].get("RoleArn").map(String::as_str),
            Some("arn:aws:iam::111122223333:role/NanoIngestRole")
        );
        assert_eq!(
            sts_calls[0].get("ExternalId").map(String::as_str),
            Some("ext-tenant-42")
        );
        assert_eq!(
            sts_calls[0].get("RoleSessionName").map(String::as_str),
            Some("nano-prod-sqs")
        );
    }

    // 2. Subsequent 200 OK retry: event lands with routed sourcetype + tenant header, AND SQS message IS deleted!
    nanostore.set_default_status(200);
    let ok = driver.poll_once().await.unwrap();
    assert_eq!(ok.messages_received, 1);
    assert_eq!(ok.messages_deleted, 1);
    assert_eq!(ok.events_emitted, 1);
    assert!(!ok.backpressured);
    assert_eq!(aws.deleted_receipts(), vec!["rh-sqs-1"]);

    // Verify STS credentials were cached (still only 1 AssumeRole call) and session token sent on SQS calls!
    assert_eq!(aws.state.sts_calls.lock().unwrap().len(), 1);
    assert!(
        aws.state
            .auth_headers_seen
            .lock()
            .unwrap()
            .iter()
            .any(|(auth, tok)| auth.contains("ASIATEMPKEY123456")
                && tok.as_deref() == Some("temp-sts-session-token-xyz"))
    );

    let events = nanostore.received_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["sourcetype"], "aws_cloudtrail");
    assert!(events[0]["event"].as_str().unwrap().contains("CreateAccessKey"));
    assert_eq!(
        nanostore.tenants_seen.lock().unwrap()[0].as_deref(),
        Some("tenant-alpha")
    );
}

#[tokio::test]
async fn aws_s3_sns_unwrap_cloudtrail_zstd_test_event_and_503_durability() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("hec-s3-tok").await;

    // 1. Gzipped CloudTrail Records envelope with URL-encoded spaces & `+` in key
    let ct_json = r#"{"Records":[{"eventName":"ConsoleLogin","user":"alice"},{"eventName":"StopLogging","user":"bob"}]}"#;
    aws.put_s3(
        "sec-logs",
        "AWSLogs/my folder/ct+1.json.gz",
        gzip_bytes(ct_json.as_bytes()),
    );

    // 2. Zstd-compressed NDJSON object
    let ndjson = "{\"src\":\"10.1.2.3\",\"action\":\"ALLOW\"}\n\n{\"src\":\"10.1.2.4\",\"action\":\"DROP\"}\n";
    aws.put_s3(
        "sec-logs",
        "vpc/flow.ndjson.zst",
        zstd::stream::encode_all(ndjson.as_bytes(), 3).unwrap(),
    );

    // Enqueue: (a) s3:TestEvent, (b) SNS-wrapped CloudTrail notification, (c) direct zstd notification
    aws.enqueue(
        "test-ev",
        "rh-test-ev",
        r#"{"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":"sec-logs"}"#,
    );
    let sns_wrapped = json!({
        "Type": "Notification",
        "Message": json!({
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "s3": {
                    "bucket": { "name": "sec-logs" },
                    "object": { "key": "AWSLogs/my+folder/ct%2B1.json.gz" }
                }
            }]
        }).to_string()
    })
    .to_string();
    aws.enqueue("sns-ct", "rh-sns-ct", &sns_wrapped);

    let direct_zst = json!({
        "Records": [{
            "eventName": "ObjectCreated:Put",
            "s3": {
                "bucket": { "name": "sec-logs" },
                "object": { "key": "vpc/flow.ndjson.zst" }
            }
        }]
    })
    .to_string();
    aws.enqueue("direct-zst", "rh-zst", &direct_zst);

    let auth_cfg = AwsAuthConfig::static_keys(
        "AKIATEST",
        Secret::new("secret-test-key"),
        None,
        "us-west-2",
        "s3-prod",
    )
    .with_loopback_for_tests(None);
    let creds = AwsCredentialsProvider::new(auth_cfg).unwrap();

    let s3_cfg = AwsS3Config::from_connection_config(
        "s3-prod",
        &json!({
            "sqs_queue_url": format!("{}/123456789012/s3-events", aws.base_url),
            "region": "us-west-2",
            "endpoint": aws.base_url,
            "poll_secs": 1,
            "client_concurrency": 1,
            "visibility_timeout_secs": 60
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();

    let router = CloudPullRouter::compile(
        &[
            rule(1, "key", "prefix", Some("AWSLogs/"), "aws_cloudtrail"),
            rule(2, "object", "prefix", Some("vpc/"), "aws_vpc_flow"),
        ],
        Some("aws_s3_default".into()),
    )
    .unwrap();

    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-s3-tok"),
        "aws_s3",
    ))
    .unwrap();

    let driver = AwsS3Driver::new(s3_cfg, creds, router, emitter).unwrap();

    // First poll under 503 backpressure:
    // - `s3:TestEvent` IS safely deleted (no HEC emit required)
    // - Real object notifications MUST NOT be deleted!
    nanostore.set_default_status(503);
    let bp = driver.poll_once().await.unwrap();
    assert_eq!(bp.messages_received, 3);
    assert!(bp.backpressured);
    assert_eq!(bp.messages_skipped, 1);
    assert_eq!(aws.deleted_receipts(), vec!["rh-test-ev"]);
    assert!(nanostore.received_events().is_empty());

    // Second poll under 200 OK: both S3 objects ingested and BOTH remaining SQS receipts deleted!
    nanostore.set_default_status(200);
    let ok = driver.poll_once().await.unwrap();
    assert_eq!(ok.messages_received, 2);
    assert_eq!(ok.messages_deleted, 2);
    assert_eq!(ok.events_emitted, 4);
    assert!(!ok.backpressured);

    let deleted = aws.deleted_receipts();
    assert!(deleted.contains(&"rh-test-ev".to_string()));
    assert!(deleted.contains(&"rh-sns-ct".to_string()));
    assert!(deleted.contains(&"rh-zst".to_string()));

    let events = nanostore.received_events();
    assert_eq!(events.len(), 4);
    let ct_count = events
        .iter()
        .filter(|e| e["sourcetype"] == "aws_cloudtrail")
        .count();
    let vpc_count = events
        .iter()
        .filter(|e| e["sourcetype"] == "aws_vpc_flow")
        .count();
    assert_eq!(ct_count, 2);
    assert_eq!(vpc_count, 2);
}

#[tokio::test]
async fn crowdstrike_fdr_verify_checksum_lookup_drop_start_from_and_backpressure() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("hec-fdr-tok").await;

    let good_ndjson = "{\"event_simpleName\":\"ProcessRollup2\",\"aid\":\"a1\"}\n{\"event_simpleName\":\"DnsRequest\",\"aid\":\"a2\"}\n";
    let good_gz = gzip_bytes(good_ndjson.as_bytes());
    let good_sha = sha256_hex(&good_gz);

    let corrupt_gz = gzip_bytes(b"{\"event_simpleName\":\"Tampered\"}\n");

    aws.put_s3("fdr-bucket", "cid/data/2026/part-000.gz", good_gz.clone());
    aws.put_s3("fdr-bucket", "cid/data/2026/bad-part.gz", corrupt_gz.clone());

    // 1. Lookup snapshot (`fdrv2-aidmaster`) -> MUST be dropped & deleted without S3 GET!
    let lookup_manifest = json!({
        "bucket": "fdr-bucket",
        "pathPrefix": "cid/fdrv2-aidmaster/2026/05/01",
        "timestamp": 1_800_000_000_000i64,
        "files": [{
            "path": "cid/fdrv2-aidmaster/2026/05/01/part-000.gz",
            "size": 100,
            "checksum": "unused"
        }]
    })
    .to_string();
    aws.enqueue("fdr-lookup", "rh-fdr-lookup", &lookup_manifest);

    // 2. Old manifest before `start_from` cutoff -> MUST be skipped & deleted without S3 GET!
    let old_manifest = json!({
        "bucket": "fdr-bucket",
        "pathPrefix": "cid/data/2020/01/01",
        "timestamp": 1_577_836_800_000i64, // 2020-01-01T00:00:00Z
        "files": [{
            "path": "cid/data/2020/01/01/old.gz",
            "size": 50,
            "checksum": "unused"
        }]
    })
    .to_string();
    aws.enqueue("fdr-old", "rh-fdr-old", &old_manifest);

    // 3. Corrupt checksum manifest -> MUST fail WITHOUT deleting SQS message!
    let bad_manifest = json!({
        "bucket": "fdr-bucket",
        "pathPrefix": "cid/data/2026",
        "timestamp": 1_800_000_000_000i64,
        "files": [{
            "path": "cid/data/2026/bad-part.gz",
            "size": corrupt_gz.len(),
            "checksum": "0000000000000000000000000000000000000000000000000000000000000000"
        }]
    })
    .to_string();
    aws.enqueue("fdr-bad", "rh-fdr-bad", &bad_manifest);

    // 4. Good manifest -> verifies SHA-256, gunzips, routes to `crowdstrike_falcon`, deletes on 200 OK!
    let good_manifest = json!({
        "bucket": "fdr-bucket",
        "pathPrefix": "cid/data/2026",
        "timestamp": 1_800_000_000_000i64,
        "files": [{
            "path": "cid/data/2026/part-000.gz",
            "size": good_gz.len(),
            "checksum": good_sha
        }]
    })
    .to_string();
    aws.enqueue("fdr-good", "rh-fdr-good", &good_manifest);

    let auth_cfg = AwsAuthConfig::static_keys(
        "AKIAFDR",
        Secret::new("fdr-secret-key"),
        None,
        "us-west-2",
        "cs-fdr",
    )
    .with_loopback_for_tests(None);
    let creds = AwsCredentialsProvider::new(auth_cfg).unwrap();

    let fdr_cfg = CrowdstrikeFdrConfig::from_connection_config(
        "cs-fdr",
        &json!({
            "queue_url": format!("{}/123456789012/fdr-queue", aws.base_url),
            "region": "us-west-2",
            "endpoint": aws.base_url,
            "start_from": "2025-01-01T00:00:00Z",
            "checksum": "verify",
            "file_concurrency": 4,
            "max_inflight_manifests": 4,
            "visibility_timeout_secs": 120,
            "max_hold_secs": 600,
            "max_inflight_bytes": 16_777_216
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();
    assert_eq!(fdr_cfg.checksum, FdrChecksumMode::Verify);
    assert!(matches!(fdr_cfg.start_from, FdrStartFrom::At(_)));

    let router = CloudPullRouter::compile(&[], None).unwrap();
    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-fdr-tok"),
        "crowdstrike_fdr",
    ))
    .unwrap();
    let driver = CrowdstrikeFdrDriver::new(fdr_cfg, creds, router, emitter).unwrap();

    // First poll under 503 backpressure:
    // - lookup & old manifests are skipped & deleted
    // - bad checksum & good manifest are NOT deleted!
    nanostore.set_default_status(503);
    let bp = driver.poll_once().await.unwrap();
    assert_eq!(bp.messages_received, 4);
    assert!(bp.backpressured);
    assert_eq!(bp.messages_skipped, 2);
    let deleted_after_bp = aws.deleted_receipts();
    assert!(deleted_after_bp.contains(&"rh-fdr-lookup".to_string()));
    assert!(deleted_after_bp.contains(&"rh-fdr-old".to_string()));
    assert!(!deleted_after_bp.contains(&"rh-fdr-good".to_string()));
    assert!(!deleted_after_bp.contains(&"rh-fdr-bad".to_string()));

    // Verify neither the lookup file nor the old file was downloaded from S3!
    let s3_gets = aws.state.s3_gets.lock().unwrap().clone();
    assert!(!s3_gets.iter().any(|p| p.contains("fdrv2-aidmaster")));
    assert!(!s3_gets.iter().any(|p| p.contains("old.gz")));

    // Second poll under 200 OK:
    // - good manifest succeeds, emits 2 `crowdstrike_falcon` events, deletes `rh-fdr-good`
    // - bad checksum manifest STILL fails and is NOT deleted!
    nanostore.set_default_status(200);
    let ok = driver.poll_once().await.unwrap();
    assert_eq!(ok.messages_received, 2);
    assert_eq!(ok.messages_deleted, 1);
    assert_eq!(ok.events_emitted, 2);

    let deleted_final = aws.deleted_receipts();
    assert!(deleted_final.contains(&"rh-fdr-good".to_string()));
    assert!(
        !deleted_final.contains(&"rh-fdr-bad".to_string()),
        "corrupt checksum FDR manifest must NOT be deleted"
    );

    let events = nanostore.received_events();
    assert_eq!(events.len(), 2);
    for ev in &events {
        assert_eq!(ev["sourcetype"], "crowdstrike_falcon");
    }
}

#[tokio::test]
async fn gcp_pubsub_oauth2_rs256_routing_partial_ack_and_backpressure_durability() {
    // Generate real ephemeral RSA-2048 keypair via aws-lc-rs
    let kp = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
    let pkcs8_der = kp.as_der().unwrap();
    let pub_der = kp.public_key().as_ref().to_vec();
    let pkcs8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(pkcs8_der.as_ref())
    );

    let gcp = MockGcp::start(Some(pub_der)).await;
    let nanostore = MockNanostore::start("hec-gcp-tok").await;

    // Queue 2 Pub/Sub messages with base64 data and routing attributes
    gcp.state.pull_messages.lock().unwrap().push(json!({
        "ackId": "ack-msg-1",
        "message": {
            "data": STANDARD.encode(r#"{"protoPayload":{"methodName":"SetIamPolicy"}}"#),
            "attributes": { "source_type": "gcp_audit" },
            "messageId": "m-1"
        }
    }));
    gcp.state.pull_messages.lock().unwrap().push(json!({
        "ackId": "ack-msg-2",
        "message": {
            "data": STANDARD.encode(r#"{"connection":{"dest_ip":"8.8.8.8"}}"#),
            "attributes": { "source_type": "gcp_vpc_flow" },
            "messageId": "m-2"
        }
    }));

    let sa_json = json!({
        "type": "service_account",
        "client_email": "ingest@demo-project.iam.gserviceaccount.com",
        "private_key": pkcs8_pem,
        "private_key_id": "test-kid-1",
        "token_uri": format!("{}/token", gcp.base_url)
    })
    .to_string();

    let token_provider = GcpTokenProvider::for_tests(Some(&sa_json), None).unwrap();

    let cfg = GcpPubSubConfig::from_connection_config(
        "gcp-audit-pull",
        &json!({
            "project": "demo-project",
            "subscription": "projects/demo-project/subscriptions/audit-events",
            "ack_deadline_secs": 300,
            "endpoint": gcp.base_url
        }),
        Some("tenant-gcp".into()),
    )
    .unwrap()
    .with_loopback_for_tests();
    assert_eq!(cfg.subscription, "audit-events");

    let router = CloudPullRouter::compile(
        &[
            rule(1, "attributes.source_type", "exact", Some("gcp_audit"), "gcp_cloud_audit"),
            rule(2, "attributes.source_type", "exact", Some("gcp_vpc_flow"), "gcp_vpc_flow"),
        ],
        Some("gcp_default".into()),
    )
    .unwrap();

    // Use max_batch_events = 1 to ALSO prove partial batch ack semantics!
    let mut hec_cfg = CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-gcp-tok"),
        "gcp_pubsub",
    );
    hec_cfg.max_batch_events = 1;
    let emitter = CloudPullHecEmitter::new(hec_cfg).unwrap();

    let driver = GcpPubSubDriver::new(cfg, token_provider, router, emitter).unwrap();

    // 1. Full backpressure (503 on first batch): ZERO messages acknowledged!
    nanostore.set_default_status(503);
    let bp = driver.poll_once().await.unwrap();
    assert_eq!(bp.messages_received, 2);
    assert_eq!(bp.messages_acked, 0);
    assert!(bp.backpressured);
    assert!(gcp.state.acked_ids.lock().unwrap().is_empty());

    // 2. Partial backpressure (batch 1 -> 200 OK, batch 2 -> 429): ONLY ack-msg-1 is acknowledged!
    nanostore.push_statuses(&[200, 429]);
    let partial = driver.poll_once().await.unwrap();
    assert_eq!(partial.messages_received, 2);
    assert_eq!(partial.events_emitted, 1);
    assert_eq!(partial.messages_acked, 1);
    assert!(partial.backpressured);
    assert_eq!(*gcp.state.acked_ids.lock().unwrap(), vec!["ack-msg-1"]);

    // 3. Final retry under 200 OK: only unacked msg-2 is pulled, lands, and ack-msg-2 is acknowledged!
    nanostore.set_default_status(200);
    let ok = driver.poll_once().await.unwrap();
    assert_eq!(ok.messages_received, 1);
    assert_eq!(ok.events_emitted, 1);
    assert_eq!(ok.messages_acked, 1);
    assert!(!ok.backpressured);
    assert_eq!(
        *gcp.state.acked_ids.lock().unwrap(),
        vec!["ack-msg-1", "ack-msg-2"]
    );

    // OAuth2 token was exchanged ONCE and cached across all 3 poll cycles!
    assert_eq!(gcp.state.oauth_calls.load(Ordering::SeqCst), 1);

    let events = nanostore.received_events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["sourcetype"], "gcp_cloud_audit");
    assert_eq!(events[1]["sourcetype"], "gcp_vpc_flow");
}

#[tokio::test]
async fn gcp_metadata_server_fallback_and_graceful_cancel() {
    let gcp = MockGcp::start(None).await;
    let nanostore = MockNanostore::start("hec-meta-tok").await;

    let token_provider =
        GcpTokenProvider::for_tests(None, Some(gcp.base_url.clone())).unwrap();
    let cfg = GcpPubSubConfig::from_connection_config(
        "gcp-meta",
        &json!({
            "project": "gce-proj",
            "subscription": "gce-sub",
            "endpoint": gcp.base_url
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();
    let router = CloudPullRouter::with_default(Some("gcp_audit".into()));
    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-meta-tok"),
        "gcp_pubsub",
    ))
    .unwrap();
    let driver = Arc::new(GcpPubSubDriver::new(cfg, token_provider, router, emitter).unwrap());

    let (tx, rx) = watch::channel(false);
    let d = Arc::clone(&driver);
    let handle = tokio::spawn(async move { d.run(rx).await });

    tokio::time::sleep(Duration::from_millis(120)).await;
    tx.send(true).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("driver must shut down promptly on cancel")
        .unwrap();
    assert!(res.is_ok());
    assert_eq!(gcp.state.metadata_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn sigv4_determinism_s3_compression_cloudtrail_sns_azure_cap_and_ssrf() {
    // 1. AWS SigV4 canonical signature determinism (including AWS get-vanilla test vector)
    let url = Url::parse("https://example.amazonaws.com/").unwrap();
    let creds = AwsCredentials::new(
        "AKIDEXAMPLE",
        Secret::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        None,
        None,
    );
    let ts = DateTime::parse_from_rfc3339("2015-08-30T12:36:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let hs = sign_aws_request_with_options(
        "GET",
        &url,
        &[],
        b"",
        "us-east-1",
        "service",
        &creds,
        ts,
        SignOptions {
            include_content_sha256: false,
            double_encode_path: true,
        },
    );
    let auth = &hs.iter().find(|(k, _)| k == "Authorization").unwrap().1;
    assert_eq!(
        auth,
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );

    // Deterministic regardless of query parameter ordering
    let q1 = Url::parse("https://sqs.us-east-1.amazonaws.com/123/q?b=2&a=1").unwrap();
    let q2 = Url::parse("https://sqs.us-east-1.amazonaws.com/123/q?a=1&b=2").unwrap();
    assert_eq!(
        sign_aws_request("POST", &q1, &[], b"Action=ReceiveMessage", "us-east-1", "sqs", &creds, ts),
        sign_aws_request("POST", &q2, &[], b"Action=ReceiveMessage", "us-east-1", "sqs", &creds, ts),
    );

    // 2. CloudTrail `Records` splitting + gzip & zstd decompression + zip-bomb cap rejection
    let ct = r#"{"Records":[{"eventID":"1"},{"eventID":"2"},{"eventID":"3"}]}"#;
    let gz = gzip_bytes(ct.as_bytes());
    let ct_lines = split_s3_object_lines(&gz, "cloudtrail.json.gz", None).unwrap();
    assert_eq!(ct_lines.len(), 3);

    let zst = zstd::stream::encode_all(&b"line1\n\nline2\r\n"[..], 3).unwrap();
    let zst_lines = split_s3_object_lines(&zst, "events.log.zst", None).unwrap();
    assert_eq!(zst_lines, vec!["line1", "line2"]);

    let bomb = gzip_bytes(&vec![b'Z'; 16_384]);
    let bomb_err = split_s3_object_lines_with_cap(&bomb, "bomb.gz", None, 4096).unwrap_err();
    assert!(bomb_err.contains("exceeds cap"));

    // 3. SNS-wrapped S3 notification & s3:TestEvent parsing
    let sns = json!({
        "Type": "Notification",
        "Message": r#"{"Records":[{"eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"b"},"object":{"key":"a+b%20c.gz"}}}]}"#
    })
    .to_string();
    match parse_s3_notification(&sns).unwrap() {
        S3Notification::Objects(objs) => {
            assert_eq!(objs.len(), 1);
            assert_eq!(objs[0].bucket, "b");
            assert_eq!(objs[0].key, "a b c.gz");
        }
        other => panic!("expected Objects, got {other:?}"),
    }
    assert_eq!(
        parse_s3_notification(r#"{"Event":"s3:TestEvent"}"#).unwrap(),
        S3Notification::TestEvent
    );

    // 4. `split_azure_records_batch` cap at 10,000 + exact truncation marker
    let total = AZURE_RECORDS_CAP + 42;
    let recs: Vec<Value> = (0..total).map(|i| json!({"idx": i})).collect();
    let payload = json!({ "records": recs }).to_string();
    let split = split_azure_records_batch(&payload);
    assert_eq!(split.len(), AZURE_RECORDS_CAP + 1);
    assert_eq!(
        split.last().unwrap(),
        &format!(
            r#"{{"nano_pull_error":"azure_records_truncated","records_total":{total},"records_kept":{AZURE_RECORDS_CAP}}}"#
        )
    );
    assert!(split_azure_records_batch(r#"{"records":[]}"#).is_empty());
    assert_eq!(split_azure_records_batch(r#"{"x":1}"#), vec![r#"{"x":1}"#]);
    assert_eq!(split_azure_records_batch("plain text"), vec!["plain text"]);

    // 5. SSRF protection & host/path-injection defense in production mode
    assert!(validate_aws_endpoint("http://169.254.169.254/latest/meta-data/", false).is_err());
    assert!(validate_aws_endpoint("http://127.0.0.1:4566/000/q", false).is_err());
    assert!(validate_aws_endpoint("https://10.1.2.3/bucket", false).is_err());

    // Host-injection via crafted AWS region must be rejected
    let bad_region_cfg = AwsAuthConfig::static_keys(
        "AKIA",
        Secret::new("secret"),
        None,
        "us-east-1.evil.com#",
        "src",
    );
    assert!(AwsCredentialsProvider::new(bad_region_cfg).is_err());
}

#[tokio::test]
async fn hec_auth_error_never_leaks_secret_and_imds_v2_caches_and_gcp_blocks_traversal() {
    use nano_connector::cloud_pull::{EmitError, PulledEvent, S3Client};

    // 1. HEC 401 returns EmitError::Auth and never leaks the token
    let nanostore = MockNanostore::start("expected-token").await;
    let bad_secret = "super-secret-hec-token-do-not-leak-999";
    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new(bad_secret),
        "aws_sqs",
    ))
    .unwrap();
    let err = emitter.emit(&[PulledEvent::new("hello")]).await.unwrap_err();
    assert!(matches!(err, EmitError::Auth { status: 401 }));
    assert!(!err.to_string().contains(bad_secret));
    assert!(!format!("{emitter:?}").contains(bad_secret));
    assert_eq!(nanostore.request_count.load(Ordering::SeqCst), 1);

    // 2. S3 client rejects crafted bucket names
    let creds = AwsCredentialsProvider::new(
        AwsAuthConfig::static_keys("AKIA", Secret::new("secret"), None, "us-east-1", "s3")
            .with_loopback_for_tests(None),
    )
    .unwrap();
    let s3 = S3Client::new("us-east-1", None, creds, false).unwrap();
    assert!(s3.object_url("evil@host", "k").is_err());
    assert!(s3.object_url("a/../b", "k").is_err());
    assert!(s3.object_url("good-bucket", "logs/a.gz").is_ok());

    // 3. GCP Pub/Sub rejects path-traversal or query-injection in project/subscription
    let tp = GcpTokenProvider::for_tests(None, Some("http://127.0.0.1:9".into())).unwrap();
    let bad_gcp_cfg = GcpPubSubConfig {
        source_name: "bad".into(),
        project: "proj/../evil".into(),
        subscription: "sub".into(),
        ack_deadline_secs: 60,
        endpoint: "http://127.0.0.1:9".into(),
        max_messages: 10,
        empty_poll_delay_ms: 50,
        include_backlog: false,
        point_forward_cutoff_ms: None,
        tenant_id: None,
        allow_loopback_for_tests: true,
    };
    let ok_emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("expected-token"),
        "gcp_pubsub",
    ))
    .unwrap();
    assert!(
        GcpPubSubDriver::new(
            bad_gcp_cfg,
            tp,
            CloudPullRouter::with_default(None),
            ok_emitter
        )
        .is_err()
    );

    // 4. EC2 IMDSv2 mock flow (PUT token -> GET role -> GET credentials, cached!)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imds_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let imds_token_calls = Arc::new(AtomicUsize::new(0));
    let tc = imds_token_calls.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let tc = tc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let tc = tc.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let imds_hdr = req
                            .headers()
                            .get("x-aws-ec2-metadata-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if method == hyper::Method::PUT && path == "/latest/api/token" {
                            tc.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from("imds-v2-session-tok")))
                                    .unwrap(),
                            );
                        }
                        if imds_hdr != "imds-v2-session-tok" {
                            return Ok(hyper::Response::builder()
                                .status(401)
                                .body(Full::new(Bytes::from("missing IMDSv2 token")))
                                .unwrap());
                        }
                        if path == "/latest/meta-data/iam/security-credentials/" {
                            return Ok(hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from("nano-runner-role")))
                                .unwrap());
                        }
                        if path == "/latest/meta-data/iam/security-credentials/nano-runner-role" {
                            let body = json!({
                                "AccessKeyId": "ASIAIMDSV2KEY",
                                "SecretAccessKey": "imds-secret-never-logged",
                                "Token": "imds-session-token",
                                "Expiration": "2099-01-01T00:00:00Z"
                            })
                            .to_string();
                            return Ok(hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }
                        Ok(hyper::Response::builder()
                            .status(404)
                            .body(Full::new(Bytes::from("not found")))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Build ambient-identity AwsAuthConfig with mock IMDSv2 base URL (only if env AWS keys unset)
    if std::env::var("AWS_ACCESS_KEY_ID").is_err()
        && std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE").is_err()
        && std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").is_err()
        && std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI").is_err()
    {
        // Wave 6C (C3): ambient identity is opt-in at runtime; this test is about IMDSv2
        // caching, so it opts in the way an operator would (NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM).
        let mut imds_cfg = AwsAuthConfig::from_source_creds(None, "us-east-1", "ambient-imds")
            .with_ambient_credentials_allowed(true)
            .with_loopback_for_tests(None);
        imds_cfg.imds_base_url = Some(imds_url);
        let imds_provider = AwsCredentialsProvider::new(imds_cfg).unwrap();
        let c1 = imds_provider.credentials().await.unwrap();
        let c2 = imds_provider.credentials().await.unwrap();
        assert_eq!(c1.access_key_id(), "ASIAIMDSV2KEY");
        assert_eq!(c2.session_token(), Some("imds-session-token"));
        assert_eq!(imds_token_calls.load(Ordering::SeqCst), 1, "IMDSv2 creds must be cached");
    }
}

struct CountingProgress(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl BatchProgressRecorder for CountingProgress {
    async fn record_events(&self, events: usize) {
        self.0.fetch_add(events, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn aws_sqs_message_attributes_routing_and_progress_callback() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("hec-attr-tok").await;

    aws.enqueue_with_meta(
        "m-attr-1",
        "rh-attr-1",
        r#"{"src":"10.0.0.1","action":"ALLOW"}"#,
        Some(Utc::now().timestamp_millis()),
        HashMap::from([("source_type".into(), "vpc_flow_prod".into())]),
        HashMap::from([("bin_tag".into(), "YmluLXRhZw==".into())]),
    );
    aws.enqueue_with_meta(
        "m-attr-2",
        "rh-attr-2",
        r#"{"finding":"GuardDuty"}"#,
        Some(Utc::now().timestamp_millis()),
        HashMap::new(),
        HashMap::from([("lane".into(), "Z2Q=".into())]),
    );

    let creds = AwsCredentialsProvider::new(
        AwsAuthConfig::static_keys("AKIAATTR", Secret::new("secret"), None, "us-east-1", "sqs-attr")
            .with_loopback_for_tests(None),
    )
    .unwrap();
    let cfg = AwsSqsConfig::from_connection_config(
        "sqs-attr",
        &json!({
            "queue_url": format!("{}/111122223333/attr-q", aws.base_url),
            "region": "us-east-1",
            "poll_secs": 1
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();

    let router = CloudPullRouter::compile(
        &[
            rule(1, "attributes.source_type", "contains", Some("vpc_flow"), "aws_vpc_flow"),
            rule(2, "attributes.lane", "exact", Some("Z2Q="), "aws_guardduty"),
        ],
        Some("aws_default".into()),
    )
    .unwrap();
    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-attr-tok"),
        "aws_sqs",
    ))
    .unwrap();

    let progress_count = Arc::new(AtomicUsize::new(0));
    let driver = AwsSqsDriver::new(cfg, creds, router, emitter)
        .unwrap()
        .with_progress_recorder(Arc::new(CountingProgress(progress_count.clone())));

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.messages_received, 2);
    assert_eq!(out.messages_deleted, 2);
    assert_eq!(out.events_emitted, 2);
    assert_eq!(progress_count.load(Ordering::SeqCst), 2);

    // Verify ReceiveMessage requested both SentTimestamp and MessageAttributeName.1=All.
    let forms = aws.state.receive_forms.lock().unwrap();
    assert_eq!(
        forms[0].get("MessageAttributeName.1").map(String::as_str),
        Some("All")
    );
    assert_eq!(
        forms[0].get("AttributeName.1").map(String::as_str),
        Some("SentTimestamp")
    );

    let events = nanostore.received_events();
    assert_eq!(events.len(), 2);
    let types: Vec<&str> = events
        .iter()
        .filter_map(|e| e["sourcetype"].as_str())
        .collect();
    assert!(types.contains(&"aws_vpc_flow"), "got types: {types:?}");
    assert!(types.contains(&"aws_guardduty"), "got types: {types:?}");
}

#[tokio::test]
async fn crowdstrike_fdr_durable_start_from_now_and_cursor_across_restart() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("hec-fdr-dur").await;
    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let source_id = Uuid::new_v4();

    // Anchor initial source creation time 10 minutes in the past to simulate
    // a later pod restart where `Utc::now()` has moved far ahead!
    let t0 = Utc::now() - chrono::Duration::minutes(10);
    let old_before_t0 = t0 - chrono::Duration::seconds(60);
    let during_rollout = t0 + chrono::Duration::seconds(30); // OLDER than Utc::now(), NEWER than T0!

    let old_gz = gzip_bytes(b"{\"event_simpleName\":\"TooOld\"}\n");
    let rollout_gz = gzip_bytes(b"{\"event_simpleName\":\"DuringRollout\"}\n");
    aws.put_s3("fdr-b", "cid/data/old.gz", old_gz.clone());
    aws.put_s3("fdr-b", "cid/data/rollout.gz", rollout_gz.clone());

    aws.enqueue(
        "m-old",
        "rh-old",
        &json!({
            "bucket": "fdr-b",
            "pathPrefix": "cid/data",
            "timestamp": old_before_t0.timestamp_millis(),
            "files": [{"path": "cid/data/old.gz", "size": old_gz.len(), "checksum": sha256_hex(&old_gz)}]
        })
        .to_string(),
    );

    let build_fdr_driver = |start_from: &str, created_at: Option<DateTime<Utc>>| {
        let creds = AwsCredentialsProvider::new(
            AwsAuthConfig::static_keys("AKIAFDR", Secret::new("secret"), None, "us-west-2", "fdr")
                .with_loopback_for_tests(None),
        )
        .unwrap();
        let mut cfg = CrowdstrikeFdrConfig::from_connection_config(
            "cs-fdr-dur",
            &json!({
                "queue_url": format!("{}/111/fdr", aws.base_url),
                "region": "us-west-2",
                "endpoint": aws.base_url,
                "start_from": start_from,
                "checksum": "verify"
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        if let Some(ca) = created_at {
            cfg = cfg.with_source_created_at(ca);
        }
        let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            &nanostore.base_url,
            Secret::new("hec-fdr-dur"),
            "crowdstrike_fdr",
        ))
        .unwrap();
        CrowdstrikeFdrDriver::new(cfg, creds, CloudPullRouter::with_default(None), emitter)
            .unwrap()
            .with_checkpoint_store(source_id, checkpoints.clone())
    };

    // 1. First boot with `start_from = "now"` persists `fdr:start_cutoff = t0` durably
    //    and skips the older manifest.
    let driver1 = build_fdr_driver("now", Some(t0));
    let out1 = driver1.poll_once().await.unwrap();
    assert_eq!(out1.messages_skipped, 1);
    assert_eq!(out1.events_emitted, 0);
    assert_eq!(
        checkpoints.get_sync(source_id, FDR_START_CUTOFF_KEY),
        Some(t0.timestamp_millis())
    );

    // 2. Simulate pod restart (fresh driver with NO `source_created_at`, running at `Utc::now()`):
    //    a manifest generated during rollout (at `t0 + 30s`, strictly older than `Utc::now()`)
    //    MUST reuse persisted `fdr:start_cutoff` and BE INGESTED rather than deleted!
    aws.enqueue(
        "m-rollout",
        "rh-rollout",
        &json!({
            "bucket": "fdr-b",
            "pathPrefix": "cid/data",
            "timestamp": during_rollout.timestamp_millis(),
            "files": [{"path": "cid/data/rollout.gz", "size": rollout_gz.len(), "checksum": sha256_hex(&rollout_gz)}]
        })
        .to_string(),
    );
    let driver2 = build_fdr_driver("now", None);
    let out2 = driver2.poll_once().await.unwrap();
    assert_eq!(out2.messages_deleted, 1);
    assert_eq!(out2.messages_skipped, 0);
    assert_eq!(out2.events_emitted, 1);
    assert!(
        nanostore
            .received_events()
            .iter()
            .any(|e| e["event"].as_str().unwrap_or("").contains("DuringRollout"))
    );

    // 3. `start_from = "cursor"`: persists advancing cursor across restarts!
    let cursor_src = Uuid::new_v4();
    let t1 = t0 + chrono::Duration::seconds(100);
    let t_older_than_t1 = t0 + chrono::Duration::seconds(90);
    let t2 = t0 + chrono::Duration::seconds(200);
    let c1_gz = gzip_bytes(b"{\"event_simpleName\":\"CursorOne\"}\n");
    let c2_gz = gzip_bytes(b"{\"event_simpleName\":\"CursorTwo\"}\n");
    aws.put_s3("fdr-b", "cid/data/c1.gz", c1_gz.clone());
    aws.put_s3("fdr-b", "cid/data/c2.gz", c2_gz.clone());

    aws.enqueue(
        "m-c1",
        "rh-c1",
        &json!({
            "bucket": "fdr-b",
            "pathPrefix": "cid/data",
            "timestamp": t1.timestamp_millis(),
            "files": [{"path": "cid/data/c1.gz", "size": c1_gz.len(), "checksum": sha256_hex(&c1_gz)}]
        })
        .to_string(),
    );

    let build_cursor_driver = || {
        let creds = AwsCredentialsProvider::new(
            AwsAuthConfig::static_keys("AKIAFDR", Secret::new("secret"), None, "us-west-2", "fdr-c")
                .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = CrowdstrikeFdrConfig::from_connection_config(
            "cs-fdr-cursor",
            &json!({
                "queue_url": format!("{}/111/fdr", aws.base_url),
                "region": "us-west-2",
                "endpoint": aws.base_url,
                "start_from": "cursor",
                "checksum": "verify"
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            &nanostore.base_url,
            Secret::new("hec-fdr-dur"),
            "crowdstrike_fdr",
        ))
        .unwrap();
        CrowdstrikeFdrDriver::new(cfg, creds, CloudPullRouter::with_default(None), emitter)
            .unwrap()
            .with_checkpoint_store(cursor_src, checkpoints.clone())
    };

    let cdrv1 = build_cursor_driver();
    let cout1 = cdrv1.poll_once().await.unwrap();
    assert_eq!(cout1.events_emitted, 1);
    assert_eq!(
        checkpoints.get_sync(cursor_src, FDR_CURSOR_KEY),
        Some(t1.timestamp_millis())
    );

    // After restart, a manifest older than `fdr:cursor` (`t1`) is skipped, while `t2 > t1` is ingested and advances cursor.
    aws.enqueue(
        "m-c-stale",
        "rh-c-stale",
        &json!({
            "bucket": "fdr-b",
            "pathPrefix": "cid/data",
            "timestamp": t_older_than_t1.timestamp_millis(),
            "files": [{"path": "cid/data/stale.gz", "size": 10, "checksum": "unused"}]
        })
        .to_string(),
    );
    aws.enqueue(
        "m-c2",
        "rh-c2",
        &json!({
            "bucket": "fdr-b",
            "pathPrefix": "cid/data",
            "timestamp": t2.timestamp_millis(),
            "files": [{"path": "cid/data/c2.gz", "size": c2_gz.len(), "checksum": sha256_hex(&c2_gz)}]
        })
        .to_string(),
    );

    let cdrv2 = build_cursor_driver();
    let cout2 = cdrv2.poll_once().await.unwrap();
    assert_eq!(cout2.messages_skipped, 1);
    assert_eq!(cout2.events_emitted, 1);
    assert_eq!(
        checkpoints.get_sync(cursor_src, FDR_CURSOR_KEY),
        Some(t2.timestamp_millis())
    );
}

#[tokio::test]
async fn gcp_pubsub_modify_ack_deadline_authorized_user_and_progress() {
    let gcp = MockGcp::start(None).await;
    let nanostore = MockNanostore::start("hec-gcp-modack").await;

    gcp.state.pull_messages.lock().unwrap().push(json!({
        "ackId": "ack-mod-1",
        "message": {
            "data": STANDARD.encode(r#"{"protoPayload":{"methodName":"CreateBucket"}}"#),
            "attributes": { "source_type": "gcp_audit" },
            "messageId": "gm-1",
            "publishTime": Utc::now().to_rfc3339()
        }
    }));

    let authorized_user_json = json!({
        "type": "authorized_user",
        "client_id": "12345.apps.googleusercontent.com",
        "client_secret": "test-client-secret",
        "refresh_token": "1//test-refresh-token",
        "token_uri": format!("{}/token", gcp.base_url)
    })
    .to_string();

    let token_provider = GcpTokenProvider::for_tests(Some(&authorized_user_json), None).unwrap();
    let cfg = GcpPubSubConfig::from_connection_config(
        "gcp-modack",
        &json!({
            "project": "demo-proj",
            "subscription": "audit-sub",
            "ack_deadline_secs": 180,
            "endpoint": gcp.base_url
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();

    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-gcp-modack"),
        "gcp_pubsub",
    ))
    .unwrap();
    let progress = Arc::new(AtomicUsize::new(0));
    let driver = GcpPubSubDriver::new(
        cfg,
        token_provider,
        CloudPullRouter::with_default(Some("gcp_cloud_audit".into())),
        emitter,
    )
    .unwrap()
    .with_progress_recorder(Arc::new(CountingProgress(progress.clone())));

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.messages_received, 1);
    assert_eq!(out.events_emitted, 1);
    assert_eq!(out.messages_acked, 1);
    assert_eq!(progress.load(Ordering::SeqCst), 1);

    // Verify OAuth2 used `grant_type=refresh_token`.
    {
        let forms = gcp.state.oauth_forms.lock().unwrap();
        assert_eq!(forms.len(), 1);
        assert_eq!(
            forms[0].get("grant_type").map(String::as_str),
            Some("refresh_token")
        );
    }

    // Verify `:modifyAckDeadline` was called with ackDeadlineSeconds = 180 for ack-mod-1!
    {
        let mod_calls = gcp.state.modify_ack_calls.lock().unwrap();
        assert!(
            !mod_calls.is_empty(),
            "expected :modifyAckDeadline call before emitting"
        );
        assert_eq!(mod_calls[0].0, vec!["ack-mod-1".to_string()]);
        assert_eq!(mod_calls[0].1, 180);
    }
}

#[tokio::test]
async fn aws_s3_leading_slash_key_cross_region_sigv4_and_streaming_chunks() {
    let aws = MockAws::start().await;
    let nanostore = MockNanostore::start("hec-s3-stream").await;

    // Generate 650 NDJSON lines (> DEFAULT_STREAM_CHUNK_LINES = 500) so S3 streaming
    // emits multiple bounded chunks instead of one giant Vec<PulledEvent>.
    let mut big_ndjson = String::new();
    for i in 0..650 {
        big_ndjson.push_str(&format!("{{\"seq\":{i},\"msg\":\"line-{i}\"}}\n"));
    }
    let key_with_leading_slash = "/leading/dir/events.ndjson.gz";
    aws.put_s3("xregion-bucket", key_with_leading_slash, gzip_bytes(big_ndjson.as_bytes()));

    // SQS notification reports `awsRegion: "eu-central-1"` while SQS queue is in `us-east-1`!
    let notif = json!({
        "Records": [{
            "eventName": "ObjectCreated:Put",
            "awsRegion": "eu-central-1",
            "eventTime": Utc::now().to_rfc3339(),
            "s3": {
                "bucket": { "name": "xregion-bucket" },
                "object": { "key": "%2Fleading%2Fdir%2Fevents.ndjson.gz" }
            }
        }]
    })
    .to_string();
    aws.enqueue("s3-xreg-1", "rh-xreg-1", &notif);

    let creds = AwsCredentialsProvider::new(
        AwsAuthConfig::static_keys("AKIAXREG", Secret::new("secret"), None, "us-east-1", "s3-xreg")
            .with_loopback_for_tests(None),
    )
    .unwrap();
    let cfg = AwsS3Config::from_connection_config(
        "s3-xreg",
        &json!({
            "sqs_queue_url": format!("{}/111/xreg-q", aws.base_url),
            "region": "us-east-1",
            "endpoint": aws.base_url,
            "poll_secs": 1
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();

    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::new(
        &nanostore.base_url,
        Secret::new("hec-s3-stream"),
        "aws_s3",
    ))
    .unwrap();
    let progress = Arc::new(AtomicUsize::new(0));
    let driver = AwsS3Driver::new(
        cfg,
        creds,
        CloudPullRouter::with_default(Some("aws_custom".into())),
        emitter,
    )
    .unwrap()
    .with_progress_recorder(Arc::new(CountingProgress(progress.clone())));

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.messages_deleted, 1);
    assert_eq!(out.events_emitted, 650);
    assert_eq!(progress.load(Ordering::SeqCst), 650);
    assert_eq!(nanostore.received_events().len(), 650);
    // 650 lines streamed in chunks of <= 500 -> at least 2 HEC POST requests!
    assert!(
        nanostore.request_count.load(Ordering::SeqCst) >= 2,
        "expected >= 2 streamed HEC POST batches for 650 lines"
    );

    // Verify S3 GET preserved genuine leading `/` (`//leading/...`) AND signed with `eu-central-1`!
    let s3_auths = aws.state.s3_auth_headers.lock().unwrap();
    assert_eq!(s3_auths.len(), 1);
    assert_eq!(s3_auths[0].0, "/xregion-bucket//leading/dir/events.ndjson.gz");
    assert!(
        s3_auths[0].1.contains("/eu-central-1/s3/aws4_request"),
        "expected cross-region SigV4 scope eu-central-1, got: {}",
        s3_auths[0].1
    );
}

#[tokio::test]
async fn point_forward_cutoff_skips_backlog_across_sqs_s3_and_gcp_pubsub() {
    let created_at = Utc::now();
    let old_ts = created_at - chrono::Duration::minutes(30); // well before created_at - 5m
    let fresh_ts = created_at - chrono::Duration::minutes(1); // inside 5m grace -> MUST ingest!

    // --- 1. AWS SQS point-forward ---
    let aws = MockAws::start().await;
    let ns_sqs = MockNanostore::start("pf-tok").await;
    aws.enqueue_with_meta(
        "sqs-old",
        "rh-sqs-old",
        "old-sqs-msg",
        Some(old_ts.timestamp_millis()),
        HashMap::new(),
        HashMap::new(),
    );
    aws.enqueue_with_meta(
        "sqs-fresh",
        "rh-sqs-fresh",
        "fresh-sqs-msg",
        Some(fresh_ts.timestamp_millis()),
        HashMap::new(),
        HashMap::new(),
    );
    let creds = AwsCredentialsProvider::new(
        AwsAuthConfig::static_keys("AKIAPF", Secret::new("secret"), None, "us-east-1", "pf")
            .with_loopback_for_tests(None),
    )
    .unwrap();
    let sqs_cfg = AwsSqsConfig::from_connection_config(
        "pf-sqs",
        &json!({
            "queue_url": format!("{}/111/pf-sqs", aws.base_url),
            "region": "us-east-1",
            "poll_secs": 1
        }),
        None,
    )
    .unwrap()
    .with_point_forward_from_created_at(created_at)
    .with_loopback_for_tests();
    let sqs_drv = AwsSqsDriver::new(
        sqs_cfg,
        creds.clone(),
        CloudPullRouter::with_default(Some("sqs_log".into())),
        CloudPullHecEmitter::new(CloudPullHecConfig::new(
            &ns_sqs.base_url,
            Secret::new("pf-tok"),
            "aws_sqs",
        ))
        .unwrap(),
    )
    .unwrap();
    let sqs_out = sqs_drv.poll_once().await.unwrap();
    assert_eq!(sqs_out.messages_received, 2);
    assert_eq!(sqs_out.messages_deleted, 2);
    assert_eq!(sqs_out.messages_skipped, 1);
    assert_eq!(sqs_out.events_emitted, 1);
    assert_eq!(ns_sqs.received_events().len(), 1);
    assert_eq!(ns_sqs.received_events()[0]["event"], "fresh-sqs-msg");

    // --- 2. AWS S3 point-forward ---
    let aws_s3 = MockAws::start().await;
    let ns_s3 = MockNanostore::start("pf-tok").await;
    aws_s3.put_s3("pf-b", "old.log", b"old-s3-line\n".to_vec());
    aws_s3.put_s3("pf-b", "fresh.log", b"fresh-s3-line\n".to_vec());
    aws_s3.enqueue(
        "s3-old",
        "rh-s3-old",
        &json!({
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "eventTime": old_ts.to_rfc3339(),
                "s3": {"bucket": {"name": "pf-b"}, "object": {"key": "old.log"}}
            }]
        })
        .to_string(),
    );
    aws_s3.enqueue(
        "s3-fresh",
        "rh-s3-fresh",
        &json!({
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "eventTime": fresh_ts.to_rfc3339(),
                "s3": {"bucket": {"name": "pf-b"}, "object": {"key": "fresh.log"}}
            }]
        })
        .to_string(),
    );
    let s3_cfg = AwsS3Config::from_connection_config(
        "pf-s3",
        &json!({
            "sqs_queue_url": format!("{}/111/pf-s3", aws_s3.base_url),
            "region": "us-east-1",
            "endpoint": aws_s3.base_url,
            "poll_secs": 1
        }),
        None,
    )
    .unwrap()
    .with_point_forward_from_created_at(created_at)
    .with_loopback_for_tests();
    let s3_drv = AwsS3Driver::new(
        s3_cfg,
        creds,
        CloudPullRouter::with_default(Some("s3_log".into())),
        CloudPullHecEmitter::new(CloudPullHecConfig::new(
            &ns_s3.base_url,
            Secret::new("pf-tok"),
            "aws_s3",
        ))
        .unwrap(),
    )
    .unwrap();
    let s3_out = s3_drv.poll_once().await.unwrap();
    assert_eq!(s3_out.messages_deleted, 2);
    assert_eq!(s3_out.messages_skipped, 1);
    assert_eq!(s3_out.events_emitted, 1);
    // Old S3 object was NEVER downloaded!
    assert!(
        !aws_s3
            .state
            .s3_gets
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("old.log"))
    );
    assert_eq!(ns_s3.received_events()[0]["event"], "fresh-s3-line");

    // --- 3. GCP Pub/Sub point-forward ---
    let gcp = MockGcp::start(None).await;
    let ns_gcp = MockNanostore::start("pf-tok").await;
    gcp.state.pull_messages.lock().unwrap().push(json!({
        "ackId": "ack-old",
        "message": {
            "data": STANDARD.encode("old-gcp-msg"),
            "publishTime": old_ts.to_rfc3339()
        }
    }));
    gcp.state.pull_messages.lock().unwrap().push(json!({
        "ackId": "ack-fresh",
        "message": {
            "data": STANDARD.encode("fresh-gcp-msg"),
            "publishTime": fresh_ts.to_rfc3339()
        }
    }));
    let gcp_cfg = GcpPubSubConfig::from_connection_config(
        "pf-gcp",
        &json!({
            "project": "pf-proj",
            "subscription": "pf-sub",
            "endpoint": gcp.base_url
        }),
        None,
    )
    .unwrap()
    .with_point_forward_from_created_at(created_at)
    .with_loopback_for_tests();
    let gcp_drv = GcpPubSubDriver::new(
        gcp_cfg,
        GcpTokenProvider::for_tests(None, Some(gcp.base_url.clone())).unwrap(),
        CloudPullRouter::with_default(Some("gcp_log".into())),
        CloudPullHecEmitter::new(CloudPullHecConfig::new(
            &ns_gcp.base_url,
            Secret::new("pf-tok"),
            "gcp_pubsub",
        ))
        .unwrap(),
    )
    .unwrap();
    let gcp_out = gcp_drv.poll_once().await.unwrap();
    assert_eq!(gcp_out.messages_received, 2);
    assert_eq!(gcp_out.messages_skipped, 1);
    assert_eq!(gcp_out.messages_acked, 2);
    assert_eq!(gcp_out.events_emitted, 1);
    assert_eq!(ns_gcp.received_events().len(), 1);
    assert_eq!(ns_gcp.received_events()[0]["event"], "fresh-gcp-msg");
}

#[tokio::test]
async fn sigv4_plus_query_multivm_hec_failover_and_prompt_poll_cancel() {
    // 1. SigV4 `+` query parameter encodes as `%2B` (RFC 3986), NEVER `%20`.
    let creds = AwsCredentials::new("AKIDPLUS", Secret::new("secret-key"), None, None);
    let ts = DateTime::parse_from_rfc3339("2026-05-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let u_plus = Url::parse("https://s3.us-east-1.amazonaws.com/b?token=a+b").unwrap();
    let u_pct2b = Url::parse("https://s3.us-east-1.amazonaws.com/b?token=a%2Bb").unwrap();
    let u_space = Url::parse("https://s3.us-east-1.amazonaws.com/b?token=a%20b").unwrap();
    assert_eq!(
        sign_aws_request("GET", &u_plus, &[], b"", "us-east-1", "s3", &creds, ts),
        sign_aws_request("GET", &u_pct2b, &[], b"", "us-east-1", "s3", &creds, ts)
    );
    assert_ne!(
        sign_aws_request("GET", &u_plus, &[], b"", "us-east-1", "s3", &creds, ts),
        sign_aws_request("GET", &u_space, &[], b"", "us-east-1", "s3", &creds, ts)
    );

    // 2. Multi-VM HEC failover: ingest-1 returns 503 (restarting), ingest-2 is healthy (200 OK).
    let ingest1 = MockNanostore::start("mv-tok").await;
    let ingest2 = MockNanostore::start("mv-tok").await;
    ingest1.set_default_status(503);
    ingest2.set_default_status(200);

    let emitter = CloudPullHecEmitter::new(CloudPullHecConfig::with_endpoints(
        vec![ingest1.base_url.clone(), ingest2.base_url.clone()],
        Secret::new("mv-tok"),
        "aws_sqs",
    ))
    .unwrap();
    assert_eq!(emitter.endpoints().len(), 2);

    for i in 0..4 {
        let mut ev = PulledEvent::new(format!("multivm-event-{i}"));
        ev.source_type = Some("test_lane".into());
        emitter.emit(&[ev]).await.expect("failover to ingest-2 must succeed");
    }
    assert_eq!(ingest2.received_events().len(), 4);
    assert!(ingest1.received_events().is_empty());

    // Also test connect-refused failover (dead closed port -> healthy ingest-2):
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let emitter_dead = CloudPullHecEmitter::new(CloudPullHecConfig::with_endpoints(
        vec![format!("http://127.0.0.1:{dead_port}"), ingest2.base_url.clone()],
        Secret::new("mv-tok"),
        "aws_sqs",
    ))
    .unwrap();
    emitter_dead
        .emit(&[PulledEvent::new("after-connect-refused")])
        .await
        .expect("connect error must immediately fail over to healthy sibling");
    assert_eq!(ingest2.received_events().len(), 5);

    // 3. Prompt in-flight poll_once_cancellable exit on cancel (< 500ms vs 5000ms SQS long poll).
    let slow_aws = MockAws::start().await;
    slow_aws.state.receive_delay_ms.store(5_000, Ordering::SeqCst);
    let sqs_creds = AwsCredentialsProvider::new(
        AwsAuthConfig::static_keys("AKIACAN", Secret::new("secret"), None, "us-east-1", "can")
            .with_loopback_for_tests(None),
    )
    .unwrap();
    let sqs_cfg = AwsSqsConfig::from_connection_config(
        "cancel-test",
        &json!({
            "queue_url": format!("{}/111/slow-q", slow_aws.base_url),
            "region": "us-east-1",
            "poll_secs": 20
        }),
        None,
    )
    .unwrap()
    .with_loopback_for_tests();
    let sqs_drv = AwsSqsDriver::new(
        sqs_cfg,
        sqs_creds,
        CloudPullRouter::with_default(None),
        emitter,
    )
    .unwrap();

    let (tx, mut rx) = watch::channel(false);
    let started = std::time::Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
    });
    let res = sqs_drv.poll_once_cancellable(&mut rx).await;
    assert!(res.is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "poll_once_cancellable must exit within milliseconds on cancel, took {:?}",
        started.elapsed()
    );
}
