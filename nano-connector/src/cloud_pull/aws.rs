// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust AWS SQS & S3 clients and native pull drivers replacing Vector's
//! `aws_sqs`, `aws_s3`, and `crowdstrike_fdr` sources.
//!
//! Durability guarantee: every driver deletes an SQS message ONLY AFTER every
//! event derived from that message (including all S3 objects / FDR manifest
//! files) has received HTTP `200 OK` from `nanostore`'s synchronous WAL-fsynced
//! HEC endpoint.

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use chrono::{DateTime, Utc};
use flate2::write::MultiGzDecoder;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;
use url::Url;
use uuid::Uuid;

use crate::cloud_pull::aws_sigv4::{
    AwsAuthError, AwsCredentialsProvider, aws_partition_suffix, aws_uri_encode,
    build_validated_http_client, parse_aws_xml_error, sign_aws_request, validate_aws_endpoint,
    validate_aws_region,
};
use crate::cloud_pull::router::{
    CloudPullHecEmitter, CloudPullRouter, DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_STREAM_CHUNK_BYTES, DEFAULT_STREAM_CHUNK_LINES, EmitError, PulledEvent,
    open_s3_line_chunk_reader,
};
use crate::cloud_pull::{
    AbortOnDrop, BatchProgressRecorder, POINT_FORWARD_GRACE_MS, backoff_with_jitter,
    run_or_cancel, sanitize_reqwest_error, sleep_or_cancel, wait_for_cancel,
};
use crate::kafka_pull::CheckpointStore;

/// Durable `cloud_pull_checkpoints.partition_key` storing the initial cutoff
/// (unix milliseconds) anchored on first run of `crowdstrike_fdr` with
/// `start_from = "now"`.
pub const FDR_START_CUTOFF_KEY: &str = "fdr:start_cutoff";

/// Durable `cloud_pull_checkpoints.partition_key` storing the high-water
/// manifest timestamp (unix milliseconds) for `crowdstrike_fdr` with
/// `start_from = "cursor"`.
pub const FDR_CURSOR_KEY: &str = "fdr:cursor";

/// Default CrowdStrike Falcon `source_type` matching
/// `nanosiem_core::source_configs::crowdstrike_fdr::FDR_DEFAULT_SOURCE_TYPE`.
pub const FDR_DEFAULT_SOURCE_TYPE: &str = "crowdstrike_falcon";

const DEFAULT_SQS_POLL_SECS: u32 = 15;
const MAX_SQS_WAIT_TIME_SECS: u32 = 20;
const MAX_SQS_VISIBILITY_SECS: u32 = 43_200;
const DEFAULT_S3_VISIBILITY_SECS: u32 = 300;
/// Object size threshold (`8 MiB`) above which `AwsS3Driver` switches from whole-object buffering
/// to bounded-memory chunked streaming with durable byte-offset checkpoints (D7).
pub const DEFAULT_S3_STREAM_THRESHOLD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum byte span requested / buffered per streaming S3 chunk (`4 MiB`; D7).
pub const DEFAULT_S3_RANGE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Hard single-line safety cap during unbounded-size S3 streaming (`16 MiB`; anti-OOM).
const MAX_STREAMING_LINE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_FDR_FILE_CONCURRENCY: usize = 8;
const MAX_FDR_FILE_CONCURRENCY: usize = 64;
const DEFAULT_FDR_MAX_INFLIGHT_MANIFESTS: usize = 4;
const MAX_FDR_MAX_INFLIGHT_MANIFESTS: usize = 1_024;
const DEFAULT_FDR_MAX_HOLD_SECS: u32 = 3_600;
const DEFAULT_FDR_REGION: &str = "us-west-2";

const BACKOFF_BASE: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

pub(crate) fn cloud_pull_poison_max_attempts() -> u32 {
    std::env::var("NANO_CLOUD_PULL_POISON_MAX_ATTEMPTS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(1, 100))
        .unwrap_or(nanosiem_core::system_health::DEFAULT_POISON_MAX_ATTEMPTS)
}

fn aws_auth_status(err: &AwsError) -> Option<u16> {
    match err {
        AwsError::Emit(EmitError::Auth { status }) => Some(*status),
        AwsError::Auth(AwsAuthError::StsHttp { status, detail }) => {
            if nanosiem_core::system_health::is_auth_status_code(*status) {
                Some(*status)
            } else if *status == 400 {
                // AWS STS returns HTTP 400 for InvalidClientTokenId / ExpiredToken /
                // SignatureDoesNotMatch / AccessDenied; NEVER treat STS 5xx/429 as auth!
                let d = detail.to_ascii_lowercase();
                if d.contains("invalidclienttokenid")
                    || d.contains("expiredtoken")
                    || d.contains("signaturedoesnotmatch")
                    || d.contains("accessdenied")
                    || d.contains("unrecognizedclientexception")
                {
                    Some(401)
                } else {
                    None
                }
            } else {
                None
            }
        }
        AwsError::Http { status, .. }
            if nanosiem_core::system_health::is_auth_status_code(*status) =>
        {
            Some(*status)
        }
        _ => None,
    }
}

fn is_deterministic_aws_poison(err: &AwsError) -> bool {
    matches!(
        err,
        AwsError::Parse(_)
            | AwsError::Oversize(_)
            | AwsError::ChecksumMismatch { .. }
            // Only true client/payload rejection codes (400 Bad Request, 413 Payload Too Large,
            // 422 Unprocessable Entity) indicate a poison payload. Never classify infrastructure
            // / routing misconfigurations (404 Not Found, 408 Request Timeout, 3xx redirects)
            // as poison or a load-balancer glitch would delete healthy queued messages.
            | AwsError::Emit(
                EmitError::Rejected {
                    status: 400 | 413 | 422,
                    ..
                } | EmitError::Invalid(_)
            )
    )
}

/// Errors produced by AWS SQS/S3 clients and drivers.
#[derive(Debug, thiserror::Error)]
pub enum AwsError {
    #[error("invalid AWS driver configuration: {0}")]
    Config(String),
    #[error("AWS authentication error: {0}")]
    Auth(#[from] AwsAuthError),
    #[error("AWS request throttled (HTTP {status})")]
    Throttled { status: u16 },
    #[error("AWS resource not found (HTTP 404): {0}")]
    NotFound(String),
    #[error("AWS HTTP error (status {status}): {detail}")]
    Http { status: u16, detail: String },
    #[error("AWS transport error: {0}")]
    Transport(String),
    #[error("failed to parse AWS response or payload: {0}")]
    Parse(String),
    #[error("S3 object exceeds size limit: {0}")]
    Oversize(String),
    #[error("FDR SHA-256 checksum mismatch for `{path}`: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("HEC emit error: {0}")]
    Emit(#[from] EmitError),
}

/// Summary returned by a single poll iteration (`poll_once`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PollOutcome {
    pub messages_received: usize,
    pub messages_deleted: usize,
    pub messages_skipped: usize,
    pub events_emitted: usize,
    pub backpressured: bool,
    pub retry_after: Option<Duration>,
}

/// A single SQS message returned by `ReceiveMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqsMessage {
    pub message_id: String,
    pub receipt_handle: String,
    pub body: String,
    pub sent_timestamp_ms: Option<i64>,
    pub message_attributes: HashMap<String, String>,
}

/// Extract AWS region from a standard SQS queue URL (`https://sqs.<region>.amazonaws.com/...`).
pub fn region_from_queue_url(queue_url: &str) -> Option<String> {
    let url = Url::parse(queue_url).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let rest = host.strip_prefix("sqs.")?;
    let (region, suffix) = rest.split_once('.')?;
    (suffix.starts_with("amazonaws.com") && !region.is_empty()).then(|| region.to_string())
}

/// Pure-Rust AWS SQS Query/XML HTTPS client signed with SigV4.
#[derive(Clone)]
pub struct SqsClient {
    http: reqwest::Client,
    creds: AwsCredentialsProvider,
    queue_url: Url,
    region: String,
    allow_loopback_for_tests: bool,
}

impl SqsClient {
    pub fn new(
        queue_url: &str,
        region: impl Into<String>,
        endpoint: Option<&str>,
        creds: AwsCredentialsProvider,
        allow_loopback_for_tests: bool,
    ) -> Result<Self, AwsError> {
        let mut parsed_queue = validate_aws_endpoint(queue_url, allow_loopback_for_tests)?;
        if let Some(ep) = endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed_ep = validate_aws_endpoint(ep, allow_loopback_for_tests)?;
            // Preserve the queue path while targeting the custom endpoint's scheme/host/port.
            let path = parsed_queue.path().to_string();
            let mut combined = parsed_ep;
            combined.set_path(&path);
            parsed_queue = combined;
        }
        let region = validate_aws_region(&region.into())?.to_string();

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(45))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-sqs/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| AwsError::Config(format!("failed to build SQS HTTP client: {}", sanitize_reqwest_error(&e))))?;

        Ok(Self {
            http,
            creds,
            queue_url: parsed_queue,
            region,
            allow_loopback_for_tests,
        })
    }

    /// Receive up to `max_number` (1..=10) messages via SQS `ReceiveMessage`.
    pub async fn receive_messages(
        &self,
        max_number: u32,
        wait_time_secs: u32,
        visibility_timeout_secs: Option<u32>,
    ) -> Result<Vec<SqsMessage>, AwsError> {
        let max_n = max_number.clamp(1, 10).to_string();
        let wait = wait_time_secs.min(MAX_SQS_WAIT_TIME_SECS).to_string();

        let mut params: Vec<(&str, String)> = vec![
            ("Action", "ReceiveMessage".to_string()),
            ("Version", "2012-11-05".to_string()),
            ("MaxNumberOfMessages", max_n),
            ("WaitTimeSeconds", wait),
            ("AttributeName.1", "SentTimestamp".to_string()),
            ("MessageAttributeName.1", "All".to_string()),
        ];
        if let Some(vis) = visibility_timeout_secs {
            params.push((
                "VisibilityTimeout",
                vis.min(MAX_SQS_VISIBILITY_SECS).to_string(),
            ));
        }

        let xml = self.post_query(&params).await?;
        parse_sqs_receive_response(&xml)
    }

    /// Delete one message via SQS `DeleteMessage`.
    pub async fn delete_message(&self, receipt_handle: &str) -> Result<(), AwsError> {
        let params = [
            ("Action", "DeleteMessage".to_string()),
            ("Version", "2012-11-05".to_string()),
            ("ReceiptHandle", receipt_handle.to_string()),
        ];
        let _ = self.post_query(&params).await?;
        Ok(())
    }

    /// Delete messages in chunks of up to 10 via SQS `DeleteMessageBatch`.
    /// Returns any entry IDs reported as failed by SQS.
    pub async fn delete_message_batch(
        &self,
        entries: &[(String, String)],
    ) -> Result<Vec<String>, AwsError> {
        let mut failed_ids = Vec::new();
        for chunk in entries.chunks(10) {
            let mut params = vec![
                ("Action", "DeleteMessageBatch".to_string()),
                ("Version", "2012-11-05".to_string()),
            ];
            let mut owned_keys: Vec<(String, String)> = Vec::with_capacity(chunk.len() * 2);
            for (idx, (id, receipt)) in chunk.iter().enumerate() {
                let n = idx + 1;
                owned_keys.push((format!("DeleteMessageBatchRequestEntry.{n}.Id"), id.clone()));
                owned_keys.push((
                    format!("DeleteMessageBatchRequestEntry.{n}.ReceiptHandle"),
                    receipt.clone(),
                ));
            }
            for (k, v) in &owned_keys {
                params.push((k.as_str(), v.clone()));
            }
            let xml = self.post_query(&params).await?;
            failed_ids.extend(parse_sqs_batch_failures(&xml)?);
        }
        Ok(failed_ids)
    }

    /// Extend or change a message's visibility timeout via `ChangeMessageVisibility`.
    pub async fn change_message_visibility(
        &self,
        receipt_handle: &str,
        visibility_timeout_secs: u32,
    ) -> Result<(), AwsError> {
        let params = [
            ("Action", "ChangeMessageVisibility".to_string()),
            ("Version", "2012-11-05".to_string()),
            ("ReceiptHandle", receipt_handle.to_string()),
            (
                "VisibilityTimeout",
                visibility_timeout_secs.min(MAX_SQS_VISIBILITY_SECS).to_string(),
            ),
        ];
        let _ = self.post_query(&params).await?;
        Ok(())
    }

    async fn post_query(&self, params: &[(&str, String)]) -> Result<String, AwsError> {
        let (http, validated_url) = build_validated_http_client(
            self.queue_url.as_str(),
            self.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(45),
            concat!("nano-connector-sqs/", env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in params {
                form.append_pair(k, v);
            }
            form.finish()
        };
        let content_type = "application/x-www-form-urlencoded; charset=utf-8";

        for attempt in 0..2 {
            let creds = self.creds.credentials().await?;
            let sig_headers = sign_aws_request(
                "POST",
                &validated_url,
                &[("content-type", content_type)],
                body.as_bytes(),
                &self.region,
                "sqs",
                &creds,
                Utc::now(),
            );

            let mut req = http
                .post(validated_url.clone())
                .header("Content-Type", content_type);
            for (k, v) in sig_headers {
                req = req.header(k, v);
            }

            let resp = req
                .body(body.clone())
                .send()
                .await
                .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            let status = resp.status().as_u16();
            let text = resp
                .text()
                .await
                .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            if (200..300).contains(&status) {
                return Ok(text);
            }

            let detail = parse_aws_xml_error(&text).unwrap_or_else(|| format!("SQS HTTP {status}"));
            if attempt == 0 && (status == 401 || status == 403) && is_retryable_aws_token_error(&detail) {
                self.creds.invalidate().await;
                continue;
            }
            return match status {
                429 | 503 => Err(AwsError::Throttled { status }),
                401 | 403 => Err(AwsError::Auth(AwsAuthError::StsHttp { status, detail })),
                404 => Err(AwsError::NotFound(detail)),
                _ => Err(AwsError::Http { status, detail }),
            };
        }

        Err(AwsError::Auth(AwsAuthError::StsHttp {
            status: 403,
            detail: "SQS request unauthorized after credential refresh".into(),
        }))
    }
}

fn is_retryable_aws_token_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("expiredtoken")
        || lower.contains("invalidclienttokenid")
        || lower.contains("requestexpired")
        || lower.contains("token has expired")
}

fn parse_sqs_receive_response(xml: &str) -> Result<Vec<SqsMessage>, AwsError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| AwsError::Parse(format!("malformed SQS ReceiveMessage XML: {e}")))?;

    let mut messages = Vec::new();
    for msg_node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Message")
    {
        let child_text = |name: &str| -> Option<String> {
            msg_node
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == name)
                .and_then(|c| c.text())
                .map(str::to_string)
        };
        let message_id = child_text("MessageId").unwrap_or_default();
        let receipt_handle = match child_text("ReceiptHandle") {
            Some(r) if !r.is_empty() => r,
            _ => continue,
        };
        let body = child_text("Body").unwrap_or_default();

        let mut sent_timestamp_ms = None;
        for attr in msg_node
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Attribute")
        {
            let name = attr
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == "Name")
                .and_then(|c| c.text());
            let val = attr
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == "Value")
                .and_then(|c| c.text());
            if name == Some("SentTimestamp") {
                sent_timestamp_ms = val.and_then(|v| v.trim().parse::<i64>().ok());
            }
        }

        let mut message_attributes = HashMap::new();
        for ma in msg_node
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "MessageAttribute")
        {
            let name = ma
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == "Name")
                .and_then(|c| c.text())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let value_node = ma
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == "Value");
            let val = value_node.and_then(|vn| {
                vn.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "StringValue")
                    .and_then(|c| c.text())
                    .or_else(|| {
                        // AWS SQS encodes BinaryValue as base64 in Query XML.
                        vn.children()
                            .find(|c| c.is_element() && c.tag_name().name() == "BinaryValue")
                            .and_then(|c| c.text())
                    })
            });
            if let (Some(k), Some(v)) = (name, val) {
                message_attributes.insert(k.to_string(), v.to_string());
            }
        }

        messages.push(SqsMessage {
            message_id,
            receipt_handle,
            body,
            sent_timestamp_ms,
            message_attributes,
        });
    }
    Ok(messages)
}

fn parse_sqs_batch_failures(xml: &str) -> Result<Vec<String>, AwsError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| AwsError::Parse(format!("malformed SQS DeleteMessageBatch XML: {e}")))?;
    let mut failed = Vec::new();
    for entry in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "BatchResultErrorEntry")
    {
        if let Some(id) = entry
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Id")
            .and_then(|c| c.text())
        {
            failed.push(id.to_string());
        }
    }
    Ok(failed)
}

/// Pure-Rust AWS S3 `GetObject` client signed with SigV4 (`s3`).
#[derive(Clone)]
pub struct S3Client {
    http: reqwest::Client,
    creds: AwsCredentialsProvider,
    region: String,
    custom_endpoint: Option<Url>,
    allow_loopback_for_tests: bool,
}

impl S3Client {
    pub fn new(
        region: impl Into<String>,
        endpoint: Option<&str>,
        creds: AwsCredentialsProvider,
        allow_loopback_for_tests: bool,
    ) -> Result<Self, AwsError> {
        let region = validate_aws_region(&region.into())?.to_string();
        let custom_endpoint = match endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ep) => Some(validate_aws_endpoint(ep, allow_loopback_for_tests)?),
            None => None,
        };

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-s3/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| AwsError::Config(format!("failed to build S3 HTTP client: {}", sanitize_reqwest_error(&e))))?;

        Ok(Self {
            http,
            creds,
            region,
            custom_endpoint,
            allow_loopback_for_tests,
        })
    }

    /// Construct the S3 object URL (path-style when `custom_endpoint` is set or
    /// bucket contains dots; virtual-hosted `https://{bucket}.s3.{region}.amazonaws.com[.cn]/...` otherwise).
    pub fn object_url(&self, bucket: &str, key: &str) -> Result<Url, AwsError> {
        self.object_url_in_region(bucket, key, None)
    }

    /// Construct the S3 object URL using an explicit `region_override` (e.g.
    /// `Records[].awsRegion` from a cross-region S3 -> SNS -> SQS notification),
    /// deriving the AWS China `.amazonaws.com.cn` suffix automatically for `cn-*`.
    pub fn object_url_in_region(
        &self,
        bucket: &str,
        key: &str,
        region_override: Option<&str>,
    ) -> Result<Url, AwsError> {
        let bucket = bucket.trim();
        let valid_bucket = !bucket.is_empty()
            && bucket.len() <= 255
            && !bucket.contains("..")
            && bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
        if !valid_bucket {
            return Err(AwsError::Config(format!("invalid S3 bucket name `{bucket}`")));
        }
        let region = match region_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => validate_aws_region(r)?,
            None => self.region.as_str(),
        };
        let suffix = aws_partition_suffix(region);
        let encoded_key = encode_s3_key_path(key);
        let url_str = if let Some(ref ep) = self.custom_endpoint {
            let base = ep.as_str().trim_end_matches('/');
            format!("{base}/{}/{encoded_key}", aws_uri_encode(bucket))
        } else if bucket.contains('.') {
            format!(
                "https://s3.{region}.{suffix}/{}/{encoded_key}",
                aws_uri_encode(bucket)
            )
        } else {
            format!("https://{bucket}.s3.{region}.{suffix}/{encoded_key}")
        };
        validate_aws_endpoint(&url_str, self.allow_loopback_for_tests).map_err(AwsError::from)
    }

    /// Download an S3 object incrementally while enforcing `max_bytes` ceiling.
    pub async fn get_object(
        &self,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AwsError> {
        self.get_object_in_region(bucket, key, None, max_bytes)
            .await
    }

    /// Download an S3 object using an optional `region_override` (signing SigV4
    /// against that region so cross-region S3 -> SNS -> SQS fan-in never fails
    /// with `AuthorizationHeaderMalformed`) and DNS-pinned SSRF protection.
    pub async fn get_object_in_region(
        &self,
        bucket: &str,
        key: &str,
        region_override: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AwsError> {
        let signing_region = match region_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => validate_aws_region(r)?,
            None => self.region.as_str(),
        };
        let url = self.object_url_in_region(bucket, key, Some(signing_region))?;
        let (http, validated_url) = build_validated_http_client(
            url.as_str(),
            self.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(120),
            concat!("nano-connector-s3/", env!("CARGO_PKG_VERSION")),
        )
        .await?;

        for attempt in 0..2 {
            let creds = self.creds.credentials().await?;
            let sig_headers = sign_aws_request(
                "GET",
                &validated_url,
                &[],
                b"",
                signing_region,
                "s3",
                &creds,
                Utc::now(),
            );

            let mut req = http.get(validated_url.clone());
            for (k, v) in sig_headers {
                req = req.header(k, v);
            }

            let mut resp = req
                .send()
                .await
                .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                let body = resp.text().await.unwrap_or_default();
                let detail = parse_aws_xml_error(&body).unwrap_or_else(|| format!("S3 HTTP {status}"));
                if attempt == 0 && (status == 401 || status == 403) && is_retryable_aws_token_error(&detail) {
                    self.creds.invalidate().await;
                    continue;
                }
                return match status {
                    404 => Err(AwsError::NotFound(detail)),
                    429 | 503 => Err(AwsError::Throttled { status }),
                    401 | 403 => Err(AwsError::Auth(AwsAuthError::StsHttp { status, detail })),
                    _ => Err(AwsError::Http { status, detail }),
                };
            }

            if let Some(cl) = resp.content_length() {
                if cl > max_bytes as u64 {
                    return Err(AwsError::Oversize(format!(
                        "s3://{bucket}/{key} content-length {cl} exceeds cap {max_bytes}"
                    )));
                }
            }

            let mut out = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))?
            {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(AwsError::Oversize(format!(
                        "s3://{bucket}/{key} body exceeds cap {max_bytes}"
                    )));
                }
                out.extend_from_slice(&chunk);
            }
            return Ok(out);
        }

        Err(AwsError::Auth(AwsAuthError::StsHttp {
            status: 403,
            detail: "S3 request unauthorized after credential refresh".into(),
        }))
    }

    /// Open a streaming HTTP GET response for an S3 object with an optional byte `Range`
    /// (`bytes={start}-` or `bytes={start}-{end_inclusive}`), signing the `range` header with
    /// SigV4 and handling `200 OK`, `206 Partial Content`, and `416 Range Not Satisfiable` (D7).
    pub async fn open_object_stream_in_region(
        &self,
        bucket: &str,
        key: &str,
        region_override: Option<&str>,
        byte_offset: Option<u64>,
        byte_end_inclusive: Option<u64>,
    ) -> Result<S3ByteStream, AwsError> {
        let signing_region = match region_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => validate_aws_region(r)?,
            None => self.region.as_str(),
        };
        let url = self.object_url_in_region(bucket, key, Some(signing_region))?;
        let (http, validated_url) = build_validated_http_client(
            url.as_str(),
            self.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(300),
            concat!("nano-connector-s3/", env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let range_header = match (byte_offset, byte_end_inclusive) {
            (Some(start), Some(end)) => Some(format!("bytes={start}-{end}")),
            (Some(start), None) => Some(format!("bytes={start}-")),
            (None, Some(end)) => Some(format!("bytes=0-{end}")),
            (None, None) => None,
        };

        for attempt in 0..2 {
            let creds = self.creds.credentials().await?;
            let extra: Vec<(&str, &str)> = range_header
                .as_deref()
                .map(|r| vec![("range", r)])
                .unwrap_or_default();
            let sig_headers = sign_aws_request(
                "GET",
                &validated_url,
                &extra,
                b"",
                signing_region,
                "s3",
                &creds,
                Utc::now(),
            );

            let mut req = http.get(validated_url.clone());
            if let Some(ref range) = range_header {
                req = req.header("Range", range);
            }
            for (k, v) in sig_headers {
                req = req.header(k, v);
            }

            let resp = req
                .send()
                .await
                .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            let status = resp.status().as_u16();
            if status == 416 && byte_offset.is_some_and(|o| o > 0) {
                return Ok(S3ByteStream {
                    resp: None,
                    status,
                    content_length: Some(0),
                    content_range_start: byte_offset.unwrap_or(0),
                    content_range_total: None,
                });
            }
            if !(200..300).contains(&status) {
                let body = resp.text().await.unwrap_or_default();
                let detail = parse_aws_xml_error(&body).unwrap_or_else(|| format!("S3 HTTP {status}"));
                if attempt == 0 && (status == 401 || status == 403) && is_retryable_aws_token_error(&detail) {
                    self.creds.invalidate().await;
                    continue;
                }
                return match status {
                    404 => Err(AwsError::NotFound(detail)),
                    429 | 503 => Err(AwsError::Throttled { status }),
                    401 | 403 => Err(AwsError::Auth(AwsAuthError::StsHttp { status, detail })),
                    _ => Err(AwsError::Http { status, detail }),
                };
            }

            let content_length = resp.content_length();
            let (content_range_start, content_range_total) = if status == 206 {
                resp.headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_http_content_range)
                    .unwrap_or((byte_offset.unwrap_or(0), None))
            } else {
                (0, content_length)
            };

            return Ok(S3ByteStream {
                resp: Some(resp),
                status,
                content_length,
                content_range_start,
                content_range_total,
            });
        }

        Err(AwsError::Auth(AwsAuthError::StsHttp {
            status: 403,
            detail: "S3 ranged request unauthorized after credential refresh".into(),
        }))
    }
}

/// Live streaming S3 GET response handle supporting incremental chunk reads and `206` range offsets (D7).
pub struct S3ByteStream {
    resp: Option<reqwest::Response>,
    pub status: u16,
    pub content_length: Option<u64>,
    pub content_range_start: u64,
    pub content_range_total: Option<u64>,
}

impl S3ByteStream {
    /// Pull the next raw HTTP body chunk (`Ok(None)` at EOF).
    pub async fn next_chunk(&mut self) -> Result<Option<bytes::Bytes>, AwsError> {
        let Some(ref mut resp) = self.resp else {
            return Ok(None);
        };
        resp.chunk()
            .await
            .map_err(|e| AwsError::Transport(sanitize_reqwest_error(&e).to_string()))
    }
}

/// Parse an HTTP `Content-Range: bytes <start>-<end>/<total|*>` header into `(start, Option<total>)`.
fn parse_http_content_range(header: &str) -> Option<(u64, Option<u64>)> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (span, total_str) = rest.split_once('/')?;
    let (start_str, _end_str) = span.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let total = if total_str.trim() == "*" {
        None
    } else {
        total_str.trim().parse::<u64>().ok()
    };
    Some((start, total))
}

/// Deterministic `cloud_pull_checkpoints.partition_key` for an S3 object's byte-offset resume
/// cursor (`s3obj:<32-hex-sha256>`, bounded fixed length regardless of S3 key length; D7).
pub fn s3_object_cursor_key(bucket: &str, key: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(bucket.as_bytes());
    ctx.update(&[0u8]);
    ctx.update(key.as_bytes());
    let hash = hex::encode(ctx.finish().as_ref());
    format!("s3obj:{}", &hash[..32])
}

/// Encode an S3 object key into a URI path segment string while PRESERVING any
/// genuine leading `/` (so key `"/foo"` becomes `GET //foo` on virtual-hosted
/// or `/bucket//foo` on path-style URLs, never 404ing against `/foo`).
fn encode_s3_key_path(key: &str) -> String {
    key.split('/')
        .map(aws_uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// URL-decode an S3 event notification object key (`+` -> space, then percent-decode).
pub fn decode_s3_event_key(raw_key: &str) -> String {
    let plus_as_space = raw_key.replace('+', " ");
    percent_decode_str(&plus_as_space)
        .decode_utf8_lossy()
        .into_owned()
}

/// Reference to one S3 object extracted from an SQS notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ObjectRef {
    pub bucket: String,
    pub key: String,
    pub event_name: Option<String>,
    /// AWS region reported by `Records[].awsRegion` (or EventBridge `region`) for
    /// cross-region S3 -> SNS -> SQS fan-in SigV4 signing.
    pub region: Option<String>,
    /// Event timestamp reported by `Records[].eventTime` (or EventBridge `time`)
    /// for point-forward backlog filtering.
    pub event_time: Option<DateTime<Utc>>,
}

/// Parsed S3 event notification payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Notification {
    /// AWS S3 test notification (`"Event": "s3:TestEvent"`), safely skipped & deleted.
    TestEvent,
    /// Zero or more S3 object references (with URL-decoded keys).
    Objects(Vec<S3ObjectRef>),
}

/// Parse an SQS message body carrying an S3 event notification:
/// - Direct S3 notification (`{"Records": [...]}` or `{"Event": "s3:TestEvent"}`)
/// - SNS-wrapped notification (`{"Type": "Notification", "Message": "..."}`)
/// - EventBridge S3 Object Created event (`{"detail": {"bucket": {"name": ...}, "object": {"key": ...}}}`)
pub fn parse_s3_notification(body: &str) -> Result<S3Notification, AwsError> {
    let outer: Value = serde_json::from_str(body)
        .map_err(|e| AwsError::Parse(format!("invalid S3 notification JSON: {e}")))?;

    // Unwrap SNS envelope if present.
    let inner = if outer.get("Type").and_then(Value::as_str) == Some("Notification")
        && outer.get("Message").and_then(Value::as_str).is_some()
    {
        let msg_str = outer["Message"].as_str().unwrap_or("");
        serde_json::from_str::<Value>(msg_str)
            .map_err(|e| AwsError::Parse(format!("invalid SNS-wrapped S3 notification JSON: {e}")))?
    } else {
        outer
    };

    if inner.get("Event").and_then(Value::as_str) == Some("s3:TestEvent") {
        return Ok(S3Notification::TestEvent);
    }

    if let Some(records) = inner.get("Records").and_then(Value::as_array) {
        let mut objects = Vec::new();
        for rec in records {
            let event_name = rec
                .get("eventName")
                .and_then(Value::as_str)
                .map(str::to_string);
            // Skip delete notifications if mixed in the same queue.
            if event_name
                .as_deref()
                .is_some_and(|n| n.starts_with("ObjectRemoved:"))
            {
                continue;
            }
            let Some(s3) = rec.get("s3") else {
                continue;
            };
            let bucket = s3
                .pointer("/bucket/name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let raw_key = s3
                .pointer("/object/key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let region = rec
                .get("awsRegion")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let event_time = rec
                .get("eventTime")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|dt| dt.with_timezone(&Utc));
            if let (Some(bucket), Some(raw_key)) = (bucket, raw_key) {
                objects.push(S3ObjectRef {
                    bucket: bucket.to_string(),
                    key: decode_s3_event_key(raw_key),
                    event_name,
                    region,
                    event_time,
                });
            }
        }
        return Ok(S3Notification::Objects(objects));
    }

    // EventBridge S3 Object Created event.
    if let (Some(bucket), Some(key)) = (
        inner
            .pointer("/detail/bucket/name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty()),
        inner
            .pointer("/detail/object/key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty()),
    ) {
        let region = inner
            .get("region")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let event_time = inner
            .get("time")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc));
        return Ok(S3Notification::Objects(vec![S3ObjectRef {
            bucket: bucket.to_string(),
            key: key.to_string(),
            event_name: inner
                .get("detail-type")
                .and_then(Value::as_str)
                .map(str::to_string),
            region,
            event_time,
        }]));
    }

    Err(AwsError::Parse(
        "unrecognized S3 notification payload (missing Records or s3:TestEvent)".into(),
    ))
}

/// Spawn a periodic `ChangeMessageVisibility` heartbeat task that extends an
/// in-flight SQS message until the returned handle is dropped/aborted or
/// `max_hold` elapses.
fn spawn_visibility_heartbeat(
    sqs: SqsClient,
    receipt_handle: String,
    visibility_timeout_secs: u32,
    max_hold: Option<Duration>,
) -> tokio::task::JoinHandle<()> {
    let vis = visibility_timeout_secs.clamp(20, MAX_SQS_VISIBILITY_SECS);
    let interval = Duration::from_secs(u64::from((vis / 2).max(10)));
    let started = Instant::now();

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            if let Some(limit) = max_hold {
                if started.elapsed() >= limit {
                    tracing::warn!("SQS visibility heartbeat reached max_hold_secs; stopping");
                    break;
                }
            }
            if let Err(e) = sqs.change_message_visibility(&receipt_handle, vis).await {
                tracing::warn!(error = %e, "failed to extend SQS message visibility");
                break;
            }
        }
    })
}

// ============================================================================
// Driver 1: AwsSqsDriver (`config_type = "aws_sqs"`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct AwsSqsConfig {
    pub source_name: String,
    pub queue_url: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub poll_secs: u32,
    pub client_concurrency: usize,
    pub visibility_timeout_secs: Option<u32>,
    pub include_backlog: bool,
    pub point_forward_cutoff_ms: Option<i64>,
    pub tenant_id: Option<String>,
    /// Strictly `false` in all production constructors.
    pub allow_loopback_for_tests: bool,
}

impl AwsSqsConfig {
    /// Production constructor reading `source_configurations.connection_config`.
    pub fn from_connection_config(
        source_name: impl Into<String>,
        conn: &Value,
        tenant_id: Option<String>,
    ) -> Result<Self, AwsError> {
        let queue_url = str_field(conn, "queue_url")
            .ok_or_else(|| AwsError::Config("aws_sqs connection_config.queue_url is required".into()))?
            .to_string();
        let region = str_field(conn, "region")
            .map(str::to_string)
            .or_else(|| region_from_queue_url(&queue_url))
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = str_field(conn, "endpoint").map(str::to_string);
        let poll_secs = positive_u32(conn, "poll_secs", 3600).unwrap_or(DEFAULT_SQS_POLL_SECS);
        let client_concurrency = positive_u32(conn, "client_concurrency", 64).unwrap_or(1) as usize;
        let visibility_timeout_secs =
            positive_u32(conn, "visibility_timeout_secs", MAX_SQS_VISIBILITY_SECS);
        let include_backlog = conn
            .get("include_backlog")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            source_name: source_name.into(),
            queue_url,
            region,
            endpoint,
            poll_secs,
            client_concurrency,
            visibility_timeout_secs,
            include_backlog,
            point_forward_cutoff_ms: None,
            tenant_id,
            allow_loopback_for_tests: false,
        })
    }

    /// Anchor point-forward backlog cutoff to `source_created_at - 5 minutes`
    /// unless `include_backlog == true`.
    pub fn with_point_forward_from_created_at(mut self, source_created_at: DateTime<Utc>) -> Self {
        self.point_forward_cutoff_ms = if self.include_backlog {
            None
        } else {
            Some(
                source_created_at
                    .timestamp_millis()
                    .saturating_sub(POINT_FORWARD_GRACE_MS),
            )
        };
        self
    }

    pub fn with_point_forward_cutoff_ms(mut self, cutoff_ms: Option<i64>) -> Self {
        self.point_forward_cutoff_ms = cutoff_ms;
        self
    }

    pub fn with_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }
}

/// Native pull driver for `config_type = "aws_sqs"`.
pub struct AwsSqsDriver {
    cfg: AwsSqsConfig,
    sqs: SqsClient,
    router: Arc<CloudPullRouter>,
    emitter: Arc<CloudPullHecEmitter>,
    progress: Option<Arc<dyn BatchProgressRecorder>>,
    poison_tracker: Arc<nanosiem_core::system_health::PoisonPillTracker>,
    circuit_key_override: Option<String>,
    credential_fingerprint: Option<String>,
    health_pool: Option<sqlx::PgPool>,
}

impl AwsSqsDriver {
    pub fn new(
        cfg: AwsSqsConfig,
        creds: AwsCredentialsProvider,
        router: CloudPullRouter,
        emitter: CloudPullHecEmitter,
    ) -> Result<Self, AwsError> {
        let sqs = SqsClient::new(
            &cfg.queue_url,
            &cfg.region,
            cfg.endpoint.as_deref(),
            creds,
            cfg.allow_loopback_for_tests,
        )?;
        Ok(Self {
            cfg,
            sqs,
            router: Arc::new(router),
            emitter: Arc::new(emitter),
            progress: None,
            poison_tracker: Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
                "cloud_pull:aws_sqs",
                cloud_pull_poison_max_attempts(),
            )),
            circuit_key_override: None,
            credential_fingerprint: None,
            health_pool: None,
        })
    }

    /// Override the deterministic poison-message dead-letter cap (default 5).
    pub fn with_poison_max_attempts(mut self, max_attempts: u32) -> Self {
        self.poison_tracker = Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
            "cloud_pull:aws_sqs",
            max_attempts,
        ));
        self
    }

    /// Wire shared circuit key, credential fingerprint, and PG health pool so
    /// 401/403 circuit transitions publish/resolve durably across processes.
    pub fn with_auth_circuit_context(
        mut self,
        source_id: Uuid,
        credential_fingerprint: String,
        health_pool: sqlx::PgPool,
    ) -> Self {
        self.circuit_key_override = Some(format!("cloud_pull:{source_id}"));
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }

    /// Attach a progress recorder invoked after every durably emitted HEC batch.
    pub fn with_progress_recorder(mut self, recorder: Arc<dyn BatchProgressRecorder>) -> Self {
        self.progress = Some(recorder);
        self
    }

    /// Execute one poll-route-emit-delete cycle.
    pub async fn poll_once(&self) -> Result<PollOutcome, AwsError> {
        let (_tx, mut rx) = watch::channel(false);
        self.poll_once_cancellable(&mut rx).await
    }

    /// Execute one poll-route-emit-delete cycle that exits promptly when `cancel` fires.
    pub async fn poll_once_cancellable(
        &self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<PollOutcome, AwsError> {
        let wait_secs = self.cfg.poll_secs.min(MAX_SQS_WAIT_TIME_SECS);
        let Some(messages_res) = run_or_cancel(
            self.sqs
                .receive_messages(10, wait_secs, self.cfg.visibility_timeout_secs),
            cancel,
        )
        .await
        else {
            return Ok(PollOutcome::default());
        };
        let messages = messages_res?;
        let mut outcome = PollOutcome {
            messages_received: messages.len(),
            ..Default::default()
        };
        if messages.is_empty() {
            return Ok(outcome);
        }

        let sem = Arc::new(Semaphore::new(self.cfg.client_concurrency.max(1)));
        let mut tasks = JoinSet::new();

        for msg in messages {
            if *cancel.borrow() {
                break;
            }
            let Some(permit_res) = run_or_cancel(sem.clone().acquire_owned(), cancel).await else {
                break;
            };
            let permit = permit_res
                .map_err(|_| AwsError::Config("concurrency semaphore closed".into()))?;
            let sqs = self.sqs.clone();
            let router = Arc::clone(&self.router);
            let emitter = Arc::clone(&self.emitter);
            let progress = self.progress.clone();
            let poison_tracker = Arc::clone(&self.poison_tracker);
            let source_name = self.cfg.source_name.clone();
            let tenant_id = self.cfg.tenant_id.clone();
            let cutoff_ms = self.cfg.point_forward_cutoff_ms;
            let mut task_cancel = cancel.clone();

            tasks.spawn(async move {
                let _permit = permit;
                if *task_cancel.borrow() {
                    return Ok::<(usize, usize, usize), AwsError>((0, 0, 0));
                }

                // Point-forward backlog guard: skip & delete messages strictly older than cutoff.
                if let (Some(cutoff), Some(sent_ms)) = (cutoff_ms, msg.sent_timestamp_ms) {
                    if sent_ms < cutoff {
                        metrics::counter!(
                            "nano_cloud_pull_backlog_skipped_total",
                            "driver" => "aws_sqs"
                        )
                        .increment(1);
                        if let Some(res) =
                            run_or_cancel(sqs.delete_message(&msg.receipt_handle), &mut task_cancel)
                                .await
                        {
                            res?;
                            return Ok((1, 1, 0));
                        }
                        return Ok((0, 0, 0));
                    }
                }

                let msg_key = if msg.message_id.is_empty() {
                    msg.receipt_handle.clone()
                } else {
                    msg.message_id.clone()
                };
                let mut event = PulledEvent::new(msg.body);
                event.tenant_id = tenant_id;
                let mut attrs_obj = Map::with_capacity(msg.message_attributes.len());
                for (k, v) in msg.message_attributes {
                    attrs_obj.insert(k, Value::String(v));
                }
                event
                    .fields
                    .insert("attributes".into(), Value::Object(attrs_obj));
                if !msg.message_id.is_empty() {
                    event
                        .fields
                        .insert("message_id".into(), Value::String(msg.message_id));
                }
                router.route(&mut event);

                let Some(emit_res) =
                    run_or_cancel(emitter.emit(&[event]), &mut task_cancel).await
                else {
                    return Ok((0, 0, 0));
                };
                match emit_res {
                    Ok(()) => {
                        poison_tracker.record_success(&msg_key);
                        if let Some(ref p) = progress {
                            p.record_events(1).await;
                        }
                        sqs.delete_message(&msg.receipt_handle).await?;
                        Ok((1, 0, 1))
                    }
                    Err(e) => {
                        let aws_err = AwsError::Emit(e);
                        if is_deterministic_aws_poison(&aws_err) {
                            match poison_tracker.record_failure(&msg_key, Utc::now()) {
                                nanosiem_core::system_health::PoisonVerdict::DeadLetter {
                                    attempts,
                                    max_attempts,
                                } => {
                                    tracing::error!(
                                        source = %source_name,
                                        message_id = %msg_key,
                                        attempts,
                                        max_attempts,
                                        error = %aws_err,
                                        "aws_sqs poison message hit dead-letter cap; deleting receipt to stop infinite retry loop"
                                    );
                                    metrics::counter!(
                                        "nano_cloud_pull_dead_letter_events_total",
                                        "driver" => "aws_sqs",
                                        "reason" => "poison_pill"
                                    )
                                    .increment(1);
                                    let _ = sqs.delete_message(&msg.receipt_handle).await;
                                    return Ok((1, 1, 0));
                                }
                                nanosiem_core::system_health::PoisonVerdict::Retry { .. } => {}
                            }
                        }
                        Err(aws_err)
                    }
                }
            });
        }

        loop {
            let joined_opt = tokio::select! {
                biased;
                _ = wait_for_cancel(cancel) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return Ok(outcome);
                }
                next = tasks.join_next() => next,
            };
            let Some(joined) = joined_opt else {
                break;
            };
            match joined {
                Ok(Ok((deleted, skipped, events))) => {
                    outcome.messages_deleted += deleted;
                    outcome.messages_skipped += skipped;
                    outcome.events_emitted += events;
                }
                Ok(Err(AwsError::Emit(EmitError::Backpressure { retry_after, .. }))) => {
                    outcome.backpressured = true;
                    if retry_after.is_some() {
                        outcome.retry_after = retry_after;
                    }
                }
                Ok(Err(AwsError::Emit(EmitError::Auth { status }))) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return Err(AwsError::Emit(EmitError::Auth { status }));
                }
                Ok(Err(e)) => {
                    tracing::warn!(source = %self.cfg.source_name, error = %e, "aws_sqs message failed; receipt retained for redelivery");
                }
                Err(join_err) if join_err.is_cancelled() => {}
                Err(join_err) => {
                    tracing::error!(source = %self.cfg.source_name, error = %join_err, "aws_sqs worker task panicked");
                }
            }
        }

        Ok(outcome)
    }

    /// Run continuously until `cancel` receives `true`.
    pub async fn run(&self, mut cancel: watch::Receiver<bool>) -> Result<(), AwsError> {
        let mut backoff_attempt = 0u32;
        let circuits = nanosiem_core::system_health::global_auth_circuit_registry();
        let circuit_key = self
            .circuit_key_override
            .clone()
            .unwrap_or_else(|| format!("cloud_pull:aws_sqs:{}", self.cfg.source_name));
        let display_name = format!("AWS SQS ({})", self.cfg.source_name);
        let cred_fp = self.credential_fingerprint.as_deref();
        let health_pool = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool);
        while !*cancel.borrow() {
            match self.poll_once_cancellable(&mut cancel).await {
                Ok(outcome) if outcome.backpressured => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(
                        backoff_attempt,
                        BACKOFF_BASE,
                        BACKOFF_MAX,
                        outcome.retry_after,
                    );
                    tracing::warn!(
                        source = %self.cfg.source_name,
                        wait_ms = wait.as_millis() as u64,
                        "aws_sqs backpressured by nano/spool; backing off without deleting messages"
                    );
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Ok(outcome) => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = 0;
                    if outcome.messages_received == 0 {
                        let idle = Duration::from_secs(u64::from(self.cfg.poll_secs.max(1)));
                        if sleep_or_cancel(idle, &mut cancel).await {
                            break;
                        }
                    }
                }
                Err(e) if aws_auth_status(&e).is_some() => {
                    let status = aws_auth_status(&e).unwrap_or(401);
                    let outcome = circuits.record_auth_failure(
                        &circuit_key,
                        &display_name,
                        status,
                        &e.to_string(),
                        Utc::now(),
                        cred_fp,
                    );
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            pool,
                            circuits,
                            &circuit_key,
                            &outcome,
                            "cloud_pull_aws_sqs",
                        )
                        .await;
                    }
                    let wait = match outcome {
                        nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened { .. } => {
                            circuits.config().cooldown
                        }
                        _ => {
                            tracing::error!(source = %self.cfg.source_name, status, "aws_sqs auth failed; backing off");
                            backoff_attempt = backoff_attempt.saturating_add(1);
                            backoff_with_jitter(
                                backoff_attempt,
                                Duration::from_secs(5),
                                Duration::from_secs(300),
                                None,
                            )
                        }
                    };
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Err(e) => {
                    circuits.record_non_auth_error(&circuit_key, Utc::now());
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(backoff_attempt, BACKOFF_BASE, BACKOFF_MAX, None);
                    tracing::warn!(source = %self.cfg.source_name, error = %e, wait_ms = wait.as_millis() as u64, "aws_sqs poll error; retrying");
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Driver 2: AwsS3Driver (`config_type = "aws_s3"`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct AwsS3Config {
    pub source_name: String,
    pub sqs_queue_url: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub compression: Option<String>,
    pub poll_secs: u32,
    pub client_concurrency: usize,
    pub visibility_timeout_secs: u32,
    pub max_decompressed_bytes: usize,
    /// Size threshold above which S3 objects stream incrementally with byte-offset resume (D7;
    /// default `8 MiB`). Small objects `<= threshold` keep the single-GET reader path.
    pub streaming_threshold_bytes: usize,
    /// Bounded chunk size buffered/requested during large-object S3 streaming (D7; default `4 MiB`).
    pub streaming_chunk_bytes: usize,
    pub include_backlog: bool,
    pub point_forward_cutoff_ms: Option<i64>,
    pub tenant_id: Option<String>,
    /// Strictly `false` in all production constructors.
    pub allow_loopback_for_tests: bool,
}

impl AwsS3Config {
    /// Production constructor reading `source_configurations.connection_config`.
    pub fn from_connection_config(
        source_name: impl Into<String>,
        conn: &Value,
        tenant_id: Option<String>,
    ) -> Result<Self, AwsError> {
        let sqs_queue_url = str_field(conn, "sqs_queue_url")
            .ok_or_else(|| {
                AwsError::Config("aws_s3 connection_config.sqs_queue_url is required".into())
            })?
            .to_string();
        let region = str_field(conn, "region")
            .map(str::to_string)
            .or_else(|| region_from_queue_url(&sqs_queue_url))
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = str_field(conn, "endpoint").map(str::to_string);
        let compression = str_field(conn, "compression").map(str::to_string);
        let poll_secs = positive_u32(conn, "poll_secs", 3600).unwrap_or(DEFAULT_SQS_POLL_SECS);
        let client_concurrency = positive_u32(conn, "client_concurrency", 64).unwrap_or(1) as usize;
        let visibility_timeout_secs = positive_u32(conn, "visibility_timeout_secs", MAX_SQS_VISIBILITY_SECS)
            .unwrap_or(DEFAULT_S3_VISIBILITY_SECS);
        let include_backlog = conn
            .get("include_backlog")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            source_name: source_name.into(),
            sqs_queue_url,
            region,
            endpoint,
            compression,
            poll_secs,
            client_concurrency,
            visibility_timeout_secs,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            streaming_threshold_bytes: DEFAULT_S3_STREAM_THRESHOLD_BYTES,
            streaming_chunk_bytes: DEFAULT_S3_RANGE_CHUNK_BYTES,
            include_backlog,
            point_forward_cutoff_ms: None,
            tenant_id,
            allow_loopback_for_tests: false,
        })
    }

    /// Anchor point-forward backlog cutoff to `source_created_at - 5 minutes`
    /// unless `include_backlog == true`.
    pub fn with_point_forward_from_created_at(mut self, source_created_at: DateTime<Utc>) -> Self {
        self.point_forward_cutoff_ms = if self.include_backlog {
            None
        } else {
            Some(
                source_created_at
                    .timestamp_millis()
                    .saturating_sub(POINT_FORWARD_GRACE_MS),
            )
        };
        self
    }

    pub fn with_point_forward_cutoff_ms(mut self, cutoff_ms: Option<i64>) -> Self {
        self.point_forward_cutoff_ms = cutoff_ms;
        self
    }

    pub fn with_streaming_threshold_bytes(mut self, bytes: usize) -> Self {
        self.streaming_threshold_bytes = bytes.max(1024);
        self
    }

    pub fn with_streaming_chunk_bytes(mut self, bytes: usize) -> Self {
        self.streaming_chunk_bytes = bytes.max(1024);
        self
    }

    pub fn with_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }
}

/// Maximum SQS message IDs tracked in `AwsS3Driver::completed_siblings` so
/// multi-object notifications with a failing sibling never duplicate earlier
/// healthy siblings across retries while bounding RAM.
const MAX_COMPLETED_SIBLING_MESSAGES: usize = 4096;

type CompletedSiblingsMap = HashMap<String, (DateTime<Utc>, std::collections::BTreeSet<String>)>;

/// Native pull driver for `config_type = "aws_s3"` (SQS notifications -> S3 `GetObject`).
pub struct AwsS3Driver {
    cfg: AwsS3Config,
    sqs: SqsClient,
    s3: S3Client,
    router: Arc<CloudPullRouter>,
    emitter: Arc<CloudPullHecEmitter>,
    progress: Option<Arc<dyn BatchProgressRecorder>>,
    checkpoints: Option<(Uuid, Arc<dyn CheckpointStore>)>,
    resume_offsets: Arc<Mutex<HashMap<String, u64>>>,
    completed_siblings: Arc<Mutex<CompletedSiblingsMap>>,
    poison_tracker: Arc<nanosiem_core::system_health::PoisonPillTracker>,
    circuit_key_override: Option<String>,
    credential_fingerprint: Option<String>,
    health_pool: Option<sqlx::PgPool>,
}

impl AwsS3Driver {
    pub fn new(
        cfg: AwsS3Config,
        creds: AwsCredentialsProvider,
        router: CloudPullRouter,
        emitter: CloudPullHecEmitter,
    ) -> Result<Self, AwsError> {
        let sqs = SqsClient::new(
            &cfg.sqs_queue_url,
            &cfg.region,
            cfg.endpoint.as_deref(),
            creds.clone(),
            cfg.allow_loopback_for_tests,
        )?;
        let s3 = S3Client::new(
            &cfg.region,
            cfg.endpoint.as_deref(),
            creds,
            cfg.allow_loopback_for_tests,
        )?;
        Ok(Self {
            cfg,
            sqs,
            s3,
            router: Arc::new(router),
            emitter: Arc::new(emitter),
            progress: None,
            checkpoints: None,
            resume_offsets: Arc::new(Mutex::new(HashMap::new())),
            completed_siblings: Arc::new(Mutex::new(HashMap::new())),
            poison_tracker: Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
                "cloud_pull:aws_s3",
                cloud_pull_poison_max_attempts(),
            )),
            circuit_key_override: None,
            credential_fingerprint: None,
            health_pool: None,
        })
    }

    /// Override the deterministic poison-message dead-letter cap (default 5).
    pub fn with_poison_max_attempts(mut self, max_attempts: u32) -> Self {
        self.poison_tracker = Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
            "cloud_pull:aws_s3",
            max_attempts,
        ));
        self
    }

    /// Wire shared circuit key, credential fingerprint, and PG health pool so
    /// 401/403 circuit transitions publish/resolve durably across processes.
    pub fn with_auth_circuit_context(
        mut self,
        source_id: Uuid,
        credential_fingerprint: String,
        health_pool: sqlx::PgPool,
    ) -> Self {
        self.circuit_key_override = Some(format!("cloud_pull:{source_id}"));
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }

    /// Attach a durable [`CheckpointStore`] so streaming large S3 objects persist their byte-offset
    /// resume cursor across retries and runner restarts (D7).
    pub fn with_checkpoint_store(
        mut self,
        source_id: Uuid,
        store: Arc<dyn CheckpointStore>,
    ) -> Self {
        self.checkpoints = Some((source_id, store));
        self
    }

    /// Attach a progress recorder invoked after every durably emitted HEC batch.
    pub fn with_progress_recorder(mut self, recorder: Arc<dyn BatchProgressRecorder>) -> Self {
        self.progress = Some(recorder);
        self
    }

    /// Execute one SQS poll -> S3 download -> streaming chunk emit -> SQS delete cycle.
    pub async fn poll_once(&self) -> Result<PollOutcome, AwsError> {
        let (_tx, mut rx) = watch::channel(false);
        self.poll_once_cancellable(&mut rx).await
    }

    /// Execute one SQS poll -> S3 download -> streaming chunk emit -> SQS delete cycle
    /// that exits promptly when `cancel` fires.
    pub async fn poll_once_cancellable(
        &self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<PollOutcome, AwsError> {
        let wait_secs = self.cfg.poll_secs.min(MAX_SQS_WAIT_TIME_SECS);
        let Some(messages_res) = run_or_cancel(
            self.sqs
                .receive_messages(10, wait_secs, Some(self.cfg.visibility_timeout_secs)),
            cancel,
        )
        .await
        else {
            return Ok(PollOutcome::default());
        };
        let messages = messages_res?;

        let mut outcome = PollOutcome {
            messages_received: messages.len(),
            ..Default::default()
        };
        if messages.is_empty() {
            return Ok(outcome);
        }

        let sem = Arc::new(Semaphore::new(self.cfg.client_concurrency.max(1)));
        let mut tasks = JoinSet::new();

        for msg in messages {
            if *cancel.borrow() {
                break;
            }
            let Some(permit_res) = run_or_cancel(sem.clone().acquire_owned(), cancel).await else {
                break;
            };
            let permit = permit_res
                .map_err(|_| AwsError::Config("concurrency semaphore closed".into()))?;
            let sqs = self.sqs.clone();
            let s3 = self.s3.clone();
            let router = Arc::clone(&self.router);
            let emitter = Arc::clone(&self.emitter);
            let progress = self.progress.clone();
            let checkpoints = self.checkpoints.clone();
            let resume_offsets = Arc::clone(&self.resume_offsets);
            let completed_siblings = Arc::clone(&self.completed_siblings);
            let poison_tracker = Arc::clone(&self.poison_tracker);
            let cfg = self.cfg.clone();
            let mut task_cancel = cancel.clone();
            let msg_id = if msg.message_id.is_empty() {
                msg.receipt_handle.clone()
            } else {
                msg.message_id.clone()
            };
            let receipt_handle = msg.receipt_handle.clone();

            tasks.spawn(async move {
                let _permit = permit;
                match process_s3_sqs_message(
                    &cfg,
                    &sqs,
                    &s3,
                    &router,
                    &emitter,
                    progress.as_deref(),
                    checkpoints.as_ref(),
                    &resume_offsets,
                    &completed_siblings,
                    &poison_tracker,
                    msg,
                    &mut task_cancel,
                )
                .await
                {
                    Ok(out) => {
                        poison_tracker.record_success(&msg_id);
                        completed_siblings.lock().await.remove(&msg_id);
                        Ok(out)
                    }
                    Err(err) if is_deterministic_aws_poison(&err) => {
                        // Only reaches here when the SQS notification envelope itself is
                        // unparseable (per-object deterministic poison is isolated inside
                        // `process_s3_sqs_message` so sibling objects are never dropped).
                        match poison_tracker.record_failure(&msg_id, Utc::now()) {
                            nanosiem_core::system_health::PoisonVerdict::DeadLetter {
                                attempts,
                                max_attempts,
                            } => {
                                tracing::error!(
                                    source = %cfg.source_name,
                                    message_id = %msg_id,
                                    attempts,
                                    max_attempts,
                                    error = %err,
                                    "aws_s3 malformed SQS notification hit dead-letter cap; deleting receipt to stop infinite retry loop"
                                );
                                metrics::counter!(
                                    "nano_cloud_pull_dead_letter_events_total",
                                    "driver" => "aws_s3",
                                    "reason" => "poison_pill"
                                )
                                .increment(1);
                                let _ = sqs.delete_message(&receipt_handle).await;
                                Ok(PollOutcome {
                                    messages_received: 1,
                                    messages_deleted: 1,
                                    messages_skipped: 1,
                                    ..Default::default()
                                })
                            }
                            nanosiem_core::system_health::PoisonVerdict::Retry { .. } => Err(err),
                        }
                    }
                    Err(err) => Err(err),
                }
            });
        }

        loop {
            let joined_opt = tokio::select! {
                biased;
                _ = wait_for_cancel(cancel) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return Ok(outcome);
                }
                next = tasks.join_next() => next,
            };
            let Some(joined) = joined_opt else {
                break;
            };
            match joined {
                Ok(Ok(msg_out)) => {
                    outcome.messages_deleted += msg_out.messages_deleted;
                    outcome.messages_skipped += msg_out.messages_skipped;
                    outcome.events_emitted += msg_out.events_emitted;
                }
                Ok(Err(AwsError::Emit(EmitError::Backpressure { retry_after, .. }))) => {
                    outcome.backpressured = true;
                    if retry_after.is_some() {
                        outcome.retry_after = retry_after;
                    }
                }
                Ok(Err(AwsError::Emit(EmitError::Auth { status }))) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return Err(AwsError::Emit(EmitError::Auth { status }));
                }
                Ok(Err(e)) => {
                    tracing::warn!(source = %self.cfg.source_name, error = %e, "aws_s3 message failed; SQS receipt retained");
                }
                Err(join_err) if join_err.is_cancelled() => {}
                Err(join_err) => {
                    tracing::error!(source = %self.cfg.source_name, error = %join_err, "aws_s3 task panicked");
                }
            }
        }

        Ok(outcome)
    }

    /// Run continuously until `cancel` transitions to `true`.
    pub async fn run(&self, mut cancel: watch::Receiver<bool>) -> Result<(), AwsError> {
        let mut backoff_attempt = 0u32;
        let circuits = nanosiem_core::system_health::global_auth_circuit_registry();
        let circuit_key = self
            .circuit_key_override
            .clone()
            .unwrap_or_else(|| format!("cloud_pull:aws_s3:{}", self.cfg.source_name));
        let display_name = format!("AWS S3 ({})", self.cfg.source_name);
        let cred_fp = self.credential_fingerprint.as_deref();
        let health_pool = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool);
        while !*cancel.borrow() {
            match self.poll_once_cancellable(&mut cancel).await {
                Ok(outcome) if outcome.backpressured => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(
                        backoff_attempt,
                        BACKOFF_BASE,
                        BACKOFF_MAX,
                        outcome.retry_after,
                    );
                    tracing::warn!(
                        source = %self.cfg.source_name,
                        wait_ms = wait.as_millis() as u64,
                        "aws_s3 backpressured by nano/spool; backing off without deleting SQS messages"
                    );
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Ok(outcome) => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = 0;
                    if outcome.messages_received == 0 {
                        let idle = Duration::from_secs(u64::from(self.cfg.poll_secs.max(1)));
                        if sleep_or_cancel(idle, &mut cancel).await {
                            break;
                        }
                    }
                }
                Err(e) if aws_auth_status(&e).is_some() => {
                    let status = aws_auth_status(&e).unwrap_or(401);
                    let outcome = circuits.record_auth_failure(
                        &circuit_key,
                        &display_name,
                        status,
                        &e.to_string(),
                        Utc::now(),
                        cred_fp,
                    );
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            pool,
                            circuits,
                            &circuit_key,
                            &outcome,
                            "cloud_pull_aws_s3",
                        )
                        .await;
                    }
                    let wait = match outcome {
                        nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened { .. } => {
                            circuits.config().cooldown
                        }
                        _ => {
                            tracing::error!(source = %self.cfg.source_name, status, "aws_s3 auth failed; backing off");
                            backoff_attempt = backoff_attempt.saturating_add(1);
                            backoff_with_jitter(
                                backoff_attempt,
                                Duration::from_secs(5),
                                Duration::from_secs(300),
                                None,
                            )
                        }
                    };
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Err(e) => {
                    circuits.record_non_auth_error(&circuit_key, Utc::now());
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(backoff_attempt, BACKOFF_BASE, BACKOFF_MAX, None);
                    tracing::warn!(source = %self.cfg.source_name, error = %e, wait_ms = wait.as_millis() as u64, "aws_s3 poll error; retrying");
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

fn is_gzip_hint(key: &str, compression: Option<&str>) -> bool {
    if let Some(c) = compression.map(str::trim) {
        if c.eq_ignore_ascii_case("gzip") || c.eq_ignore_ascii_case("gz") {
            return true;
        }
        if c.eq_ignore_ascii_case("none")
            || c.eq_ignore_ascii_case("zstd")
            || c.eq_ignore_ascii_case("zst")
        {
            return false;
        }
    }
    let lower = key.to_ascii_lowercase();
    lower.ends_with(".gz") || lower.ends_with(".gzip")
}

/// Bounded-memory line splitter tracking exact stream byte offsets after every `\n` so
/// `AwsS3Driver` can stream >256 MiB objects and resume cleanly on retry (D7).
struct StreamingLineAccumulator {
    partial: Vec<u8>,
    ready: VecDeque<(String, u64)>,
    ready_bytes: usize,
    stream_pos: u64,
    skip_through_offset: u64,
    skip_raw_bytes: u64,
    oversize_error: Option<String>,
}

impl StreamingLineAccumulator {
    fn new(stream_start_pos: u64, skip_through_offset: u64, skip_raw_bytes: u64) -> Self {
        Self {
            partial: Vec::new(),
            ready: VecDeque::new(),
            ready_bytes: 0,
            stream_pos: stream_start_pos,
            skip_through_offset,
            skip_raw_bytes,
            oversize_error: None,
        }
    }

    fn push_bytes(&mut self, mut data: &[u8]) -> Result<(), AwsError> {
        if let Some(ref msg) = self.oversize_error {
            return Err(AwsError::Oversize(msg.clone()));
        }
        while !data.is_empty() {
            if self.skip_raw_bytes > 0 {
                let to_skip = (self.skip_raw_bytes as usize).min(data.len());
                self.skip_raw_bytes -= to_skip as u64;
                self.stream_pos = self.stream_pos.saturating_add(to_skip as u64);
                data = &data[to_skip..];
                continue;
            }
            if let Some(nl_idx) = data.iter().position(|&b| b == b'\n') {
                let seg = &data[..nl_idx];
                if self.partial.len().saturating_add(seg.len()) > MAX_STREAMING_LINE_BYTES {
                    let msg = format!(
                        "streaming S3 line exceeds single-line cap ({MAX_STREAMING_LINE_BYTES} bytes)"
                    );
                    self.oversize_error = Some(msg.clone());
                    return Err(AwsError::Oversize(msg));
                }
                self.partial.extend_from_slice(seg);
                self.stream_pos = self.stream_pos.saturating_add((nl_idx + 1) as u64);
                data = &data[nl_idx + 1..];

                if self.partial.last() == Some(&b'\r') {
                    self.partial.pop();
                }
                if !self.partial.is_empty() && self.stream_pos > self.skip_through_offset {
                    let line = String::from_utf8_lossy(&self.partial).into_owned();
                    self.ready_bytes = self.ready_bytes.saturating_add(line.len());
                    self.ready.push_back((line, self.stream_pos));
                }
                self.partial.clear();
            } else {
                if self.partial.len().saturating_add(data.len()) > MAX_STREAMING_LINE_BYTES {
                    let msg = format!(
                        "streaming S3 line exceeds single-line cap ({MAX_STREAMING_LINE_BYTES} bytes)"
                    );
                    self.oversize_error = Some(msg.clone());
                    return Err(AwsError::Oversize(msg));
                }
                self.partial.extend_from_slice(data);
                self.stream_pos = self.stream_pos.saturating_add(data.len() as u64);
                break;
            }
        }
        Ok(())
    }

    fn finish(&mut self) {
        if self.partial.last() == Some(&b'\r') {
            self.partial.pop();
        }
        if !self.partial.is_empty() && self.stream_pos > self.skip_through_offset {
            let line = String::from_utf8_lossy(&self.partial).into_owned();
            self.ready_bytes = self.ready_bytes.saturating_add(line.len());
            self.ready.push_back((line, self.stream_pos));
        }
        self.partial.clear();
    }

    fn take_batch(
        &mut self,
        max_lines: usize,
        max_bytes: usize,
        flush_partial: bool,
    ) -> Option<(Vec<String>, u64)> {
        if self.ready.is_empty() {
            return None;
        }
        if !flush_partial && self.ready.len() < max_lines && self.ready_bytes < max_bytes {
            return None;
        }
        let mut lines = Vec::with_capacity(self.ready.len().min(max_lines));
        let mut bytes = 0usize;
        let mut end_offset = 0u64;
        while let Some((line, off)) = self.ready.pop_front() {
            let len = line.len();
            self.ready_bytes = self.ready_bytes.saturating_sub(len);
            bytes = bytes.saturating_add(len);
            end_offset = off;
            lines.push(line);
            if lines.len() >= max_lines || bytes >= max_bytes {
                break;
            }
        }
        Some((lines, end_offset))
    }
}

impl std::io::Write for StreamingLineAccumulator {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.push_bytes(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decompressed bytes allowed per compressed byte once a streamed gzip object is
/// past the flat cap. Repetitive logs reach about 100; gzip tops out near 1000.
const MAX_GZIP_STREAM_RATIO: u64 = 200;

/// Gzip decoder for streamed objects. These are meant to be large, so a flat cap
/// would refuse real logs. The limit grows with the compressed bytes read, so a
/// small object cannot unpack into days of ingest.
struct CappedGzipLines {
    decoder: MultiGzDecoder<StreamingLineAccumulator>,
    compressed_bytes: u64,
    /// Always allowed, whatever the ratio.
    flat_cap: u64,
}

impl CappedGzipLines {
    fn new(lines: StreamingLineAccumulator, flat_cap: u64) -> Self {
        Self {
            decoder: MultiGzDecoder::new(lines),
            compressed_bytes: 0,
            flat_cap,
        }
    }

    fn lines(&mut self) -> &mut StreamingLineAccumulator {
        self.decoder.get_mut()
    }

    /// Feed one small compressed slice. The check runs after it, so the overshoot
    /// is at most that slice's own expansion.
    fn push(&mut self, slice: &[u8], obj: &S3ObjectRef) -> Result<(), AwsError> {
        self.decoder.write_all(slice).map_err(|e| {
            AwsError::Parse(format!(
                "gzip stream decode failed for s3://{}/{}: {e}",
                obj.bucket, obj.key
            ))
        })?;
        self.compressed_bytes += slice.len() as u64;
        let unpacked = self.decoder.get_ref().stream_pos;
        let cap = self
            .flat_cap
            .max(self.compressed_bytes.saturating_mul(MAX_GZIP_STREAM_RATIO));
        if unpacked > cap {
            return Err(AwsError::Oversize(format!(
                "s3://{}/{} unpacks to more than {MAX_GZIP_STREAM_RATIO} times its compressed size and exceeds cap ({cap} bytes)",
                obj.bucket, obj.key
            )));
        }
        Ok(())
    }
}

async fn load_s3_resume_offset(
    checkpoints: Option<&(Uuid, Arc<dyn CheckpointStore>)>,
    resume_offsets: &Mutex<HashMap<String, u64>>,
    cursor_key: &str,
) -> u64 {
    if let Some((source_id, store)) = checkpoints {
        match store.load_offset(*source_id, cursor_key).await {
            Ok(Some(off)) if off > 0 => return off as u64,
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    cursor_key,
                    error = %err,
                    "failed to load S3 streaming resume offset from CheckpointStore; falling back to local cursor"
                );
            }
        }
    }
    resume_offsets
        .lock()
        .await
        .get(cursor_key)
        .copied()
        .unwrap_or(0)
}

async fn save_s3_resume_offset(
    checkpoints: Option<&(Uuid, Arc<dyn CheckpointStore>)>,
    resume_offsets: &Mutex<HashMap<String, u64>>,
    cursor_key: &str,
    offset: u64,
) {
    {
        let mut map = resume_offsets.lock().await;
        if offset == 0 {
            map.remove(cursor_key);
        } else {
            map.insert(cursor_key.to_string(), offset);
        }
    }
    if let Some((source_id, store)) = checkpoints {
        if let Ok(off_i64) = i64::try_from(offset) {
            if let Err(err) = store.save_offset(*source_id, cursor_key, off_i64).await {
                tracing::warn!(
                    cursor_key,
                    offset,
                    error = %err,
                    "failed to persist S3 streaming byte-offset checkpoint"
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn emit_s3_lines_batch(
    cfg: &AwsS3Config,
    obj: &S3ObjectRef,
    router: &CloudPullRouter,
    emitter: &CloudPullHecEmitter,
    progress: Option<&dyn BatchProgressRecorder>,
    lines: Vec<String>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Option<usize>, AwsError> {
    if lines.is_empty() {
        return Ok(Some(0));
    }
    let mut events = Vec::with_capacity(lines.len());
    for line in lines {
        let mut ev = PulledEvent::new(line);
        ev.tenant_id = cfg.tenant_id.clone();
        ev.fields
            .insert("bucket".into(), Value::String(obj.bucket.clone()));
        ev.fields
            .insert("key".into(), Value::String(obj.key.clone()));
        ev.fields
            .insert("object".into(), Value::String(obj.key.clone()));
        router.route(&mut ev);
        events.push(ev);
    }
    let chunk_len = events.len();
    let Some(emit_res) = run_or_cancel(emitter.emit(&events), cancel).await else {
        return Ok(None);
    };
    emit_res?;
    if let Some(p) = progress {
        p.record_events(chunk_len).await;
    }
    Ok(Some(chunk_len))
}

async fn record_completed_sibling(
    completed_siblings: &Mutex<CompletedSiblingsMap>,
    msg_id: &str,
    sibling_id: String,
) {
    let now = Utc::now();
    let mut guard = completed_siblings.lock().await;
    if !guard.contains_key(msg_id) && guard.len() >= MAX_COMPLETED_SIBLING_MESSAGES {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    let entry = guard
        .entry(msg_id.to_string())
        .or_insert_with(|| (now, std::collections::BTreeSet::new()));
    entry.0 = now;
    entry.1.insert(sibling_id);
}

#[allow(clippy::too_many_arguments)]
async fn process_s3_sqs_message(
    cfg: &AwsS3Config,
    sqs: &SqsClient,
    s3: &S3Client,
    router: &CloudPullRouter,
    emitter: &CloudPullHecEmitter,
    progress: Option<&dyn BatchProgressRecorder>,
    checkpoints: Option<&(Uuid, Arc<dyn CheckpointStore>)>,
    resume_offsets: &Mutex<HashMap<String, u64>>,
    completed_siblings: &Mutex<CompletedSiblingsMap>,
    poison_tracker: &nanosiem_core::system_health::PoisonPillTracker,
    msg: SqsMessage,
    cancel: &mut watch::Receiver<bool>,
) -> Result<PollOutcome, AwsError> {
    if *cancel.borrow() {
        return Ok(PollOutcome::default());
    }
    let msg_id = if msg.message_id.is_empty() {
        msg.receipt_handle.clone()
    } else {
        msg.message_id.clone()
    };
    let notification = parse_s3_notification(&msg.body)?;
    match notification {
        S3Notification::TestEvent => {
            tracing::debug!(source = %cfg.source_name, message_id = %msg.message_id, "skipping and deleting s3:TestEvent");
            sqs.delete_message(&msg.receipt_handle).await?;
            return Ok(PollOutcome {
                messages_received: 1,
                messages_deleted: 1,
                messages_skipped: 1,
                ..Default::default()
            });
        }
        S3Notification::Objects(objects) => {
            if objects.is_empty() {
                sqs.delete_message(&msg.receipt_handle).await?;
                return Ok(PollOutcome {
                    messages_received: 1,
                    messages_deleted: 1,
                    messages_skipped: 1,
                    ..Default::default()
                });
            }

            // Point-forward backlog guard: filter out objects strictly older than cutoff.
            let mut eligible = Vec::with_capacity(objects.len());
            let mut skipped_backlog = 0usize;
            for obj in objects {
                let obj_ts_ms = obj
                    .event_time
                    .map(|dt| dt.timestamp_millis())
                    .or(msg.sent_timestamp_ms);
                if let (Some(cutoff), Some(ts_ms)) = (cfg.point_forward_cutoff_ms, obj_ts_ms) {
                    if ts_ms < cutoff {
                        metrics::counter!(
                            "nano_cloud_pull_backlog_skipped_total",
                            "driver" => "aws_s3"
                        )
                        .increment(1);
                        skipped_backlog += 1;
                        continue;
                    }
                }
                eligible.push(obj);
            }

            if eligible.is_empty() {
                sqs.delete_message(&msg.receipt_handle).await?;
                return Ok(PollOutcome {
                    messages_received: 1,
                    messages_deleted: 1,
                    messages_skipped: usize::from(skipped_backlog > 0),
                    ..Default::default()
                });
            }

            let _heartbeat = AbortOnDrop(spawn_visibility_heartbeat(
                sqs.clone(),
                msg.receipt_handle.clone(),
                cfg.visibility_timeout_secs,
                None,
            ));

            let mut total_events = 0usize;
            let mut dead_lettered_objects = 0usize;
            let mut retry_poison_err: Option<AwsError> = None;

            for obj in &eligible {
                if *cancel.borrow() {
                    return Ok(PollOutcome::default());
                }
                let sibling_id = format!("{}/{}", obj.bucket, obj.key);
                let already_completed = {
                    let guard = completed_siblings.lock().await;
                    guard
                        .get(&msg_id)
                        .is_some_and(|(_, done)| done.contains(&sibling_id))
                };
                if already_completed {
                    tracing::debug!(
                        source = %cfg.source_name,
                        message_id = %msg_id,
                        bucket = %obj.bucket,
                        key = %obj.key,
                        "skipping already-handled sibling S3 object on SQS redelivery"
                    );
                    continue;
                }
                let obj_key = format!("s3obj:{msg_id}:{sibling_id}");
                match process_single_s3_object(
                    cfg,
                    s3,
                    router,
                    emitter,
                    progress,
                    checkpoints,
                    resume_offsets,
                    obj,
                    cancel,
                )
                .await
                {
                    Ok(None) => return Ok(PollOutcome::default()),
                    Ok(Some(emitted)) => {
                        poison_tracker.record_success(&obj_key);
                        // Remember completed sibling so retries caused by a later poison
                        // sibling never duplicate this object's events.
                        if eligible.len() > 1 {
                            record_completed_sibling(completed_siblings, &msg_id, sibling_id).await;
                        }
                        total_events += emitted;
                    }
                    Err(err) if is_deterministic_aws_poison(&err) => {
                        match poison_tracker.record_failure(&obj_key, Utc::now()) {
                            nanosiem_core::system_health::PoisonVerdict::DeadLetter {
                                attempts,
                                max_attempts,
                            } => {
                                // Quarantine ONLY this deterministic poison object so sibling
                                // objects in the same SQS notification are still ingested!
                                tracing::error!(
                                    source = %cfg.source_name,
                                    message_id = %msg_id,
                                    bucket = %obj.bucket,
                                    key = %obj.key,
                                    attempts,
                                    max_attempts,
                                    error = %err,
                                    "aws_s3 poison S3 object hit dead-letter cap; skipping object without dropping sibling objects"
                                );
                                metrics::counter!(
                                    "nano_cloud_pull_dead_letter_events_total",
                                    "driver" => "aws_s3",
                                    "reason" => "poison_object"
                                )
                                .increment(1);
                                // Also record the skipped poison object so a transient error
                                // on a later sibling does not force this poison object to
                                // repeat `max_attempts` more failures on redelivery.
                                if eligible.len() > 1 {
                                    record_completed_sibling(
                                        completed_siblings,
                                        &msg_id,
                                        sibling_id,
                                    )
                                    .await;
                                }
                                dead_lettered_objects += 1;
                            }
                            nanosiem_core::system_health::PoisonVerdict::Retry { .. } => {
                                // Retain SQS receipt on early attempts (allowing SQS redrive DLQ
                                // if configured with lower maxReceiveCount), while avoiding
                                // duplicating sibling objects until the poison object dead-letters.
                                retry_poison_err = Some(err);
                                break;
                            }
                        }
                    }
                    Err(err) => return Err(err),
                }
            }

            drop(_heartbeat);

            if let Some(err) = retry_poison_err {
                return Err(err);
            }

            // Delete SQS message ONLY after every non-poison object succeeded and any
            // deterministic poison object reached its per-object quarantine cap.
            sqs.delete_message(&msg.receipt_handle).await?;
            completed_siblings.lock().await.remove(&msg_id);
            Ok(PollOutcome {
                messages_received: 1,
                messages_deleted: 1,
                messages_skipped: usize::from(dead_lettered_objects > 0),
                events_emitted: total_events,
                ..Default::default()
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_single_s3_object(
    cfg: &AwsS3Config,
    s3: &S3Client,
    router: &CloudPullRouter,
    emitter: &CloudPullHecEmitter,
    progress: Option<&dyn BatchProgressRecorder>,
    checkpoints: Option<&(Uuid, Arc<dyn CheckpointStore>)>,
    resume_offsets: &Mutex<HashMap<String, u64>>,
    obj: &S3ObjectRef,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Option<usize>, AwsError> {
    let mut total_events = 0usize;
    let cursor_key = s3_object_cursor_key(&obj.bucket, &obj.key);
    let resume_offset = load_s3_resume_offset(checkpoints, resume_offsets, &cursor_key).await;
    let gzip_hint = is_gzip_hint(&obj.key, cfg.compression.as_deref());
    // For uncompressed objects resuming mid-stream, send HTTP `Range: bytes={offset}-`
    // so S3 never retransmits already-committed bytes (D7). For gzipped objects, stream
    // from byte 0 through `MultiGzDecoder` and skip decompressed lines <= resume_offset.
    let range_start = if resume_offset > 0 && !gzip_hint {
        Some(resume_offset)
    } else {
        None
    };

    let Some(open_res) = run_or_cancel(
        s3.open_object_stream_in_region(
            &obj.bucket,
            &obj.key,
            obj.region.as_deref(),
            range_start,
            None,
        ),
        cancel,
    )
    .await
    else {
        return Ok(None);
    };
    let mut stream = match open_res {
        Ok(s) => s,
        Err(AwsError::NotFound(_)) => {
            tracing::warn!(
                source = %cfg.source_name,
                bucket = %obj.bucket,
                key = %obj.key,
                "S3 object no longer exists (404); skipping"
            );
            return Ok(Some(0));
        }
        Err(e) => return Err(e),
    };

    let threshold = cfg.streaming_threshold_bytes.max(1024);
    let chunk_cap = cfg.streaming_chunk_bytes.max(1024).min(threshold);
    let mut initial_buf = Vec::new();
    let mut reached_eof = false;

    while initial_buf.len() < chunk_cap {
        let Some(chunk_res) = run_or_cancel(stream.next_chunk(), cancel).await else {
            return Ok(None);
        };
        match chunk_res? {
            Some(chunk) => initial_buf.extend_from_slice(&chunk),
            None => {
                reached_eof = true;
                break;
            }
        }
    }

    // Fast backwards-compatible path for small fresh objects (<= streaming_threshold_bytes):
    // preserves CloudTrail pretty JSON arrays, zstd, gzip, and single-GET behavior.
    if resume_offset == 0 && reached_eof && initial_buf.len() <= threshold {
        let mut reader = open_s3_line_chunk_reader(
            &initial_buf,
            &obj.key,
            cfg.compression.as_deref(),
            cfg.max_decompressed_bytes,
        )
        .map_err(map_split_error)?;

        while let Some(lines) = reader
            .next_chunk(DEFAULT_STREAM_CHUNK_LINES, DEFAULT_STREAM_CHUNK_BYTES)
            .map_err(map_split_error)?
        {
            if *cancel.borrow() {
                return Ok(None);
            }
            let Some(emitted) =
                emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel).await?
            else {
                return Ok(None);
            };
            total_events += emitted;
        }
        return Ok(Some(total_events));
    }

    // D7: Bounded-memory streaming path for >threshold / >256 MiB objects or resumed objects!
    let is_gzip_stream = gzip_hint
        || (resume_offset == 0
            && initial_buf.len() >= 2
            && initial_buf[0] == 0x1f
            && initial_buf[1] == 0x8b);

    if is_gzip_stream {
        let mut decoder = CappedGzipLines::new(
            StreamingLineAccumulator::new(0, resume_offset, 0),
            cfg.max_decompressed_bytes as u64,
        );
        // Feed initial buffer in small 16 KiB compressed slices so high-ratio gzip
        // streams never expand unboundedly in RAM before draining HEC batches.
        for slice in initial_buf.chunks(16 * 1024) {
            decoder.push(slice, obj)?;
            while let Some((lines, end_off)) = decoder.lines().take_batch(
                DEFAULT_STREAM_CHUNK_LINES,
                DEFAULT_STREAM_CHUNK_BYTES,
                false,
            ) {
                let Some(emitted) =
                    emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel)
                        .await?
                else {
                    return Ok(None);
                };
                total_events += emitted;
                save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off).await;
            }
        }
        drop(initial_buf);

        if !reached_eof {
            loop {
                let Some(chunk_res) = run_or_cancel(stream.next_chunk(), cancel).await else {
                    return Ok(None);
                };
                let Some(chunk) = chunk_res? else {
                    break;
                };
                for slice in chunk.chunks(16 * 1024) {
                    decoder.push(slice, obj)?;
                    while let Some((lines, end_off)) = decoder.lines().take_batch(
                        DEFAULT_STREAM_CHUNK_LINES,
                        DEFAULT_STREAM_CHUNK_BYTES,
                        false,
                    ) {
                        let Some(emitted) = emit_s3_lines_batch(
                            cfg, obj, router, emitter, progress, lines, cancel,
                        )
                        .await?
                        else {
                            return Ok(None);
                        };
                        total_events += emitted;
                        save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off)
                            .await;
                    }
                }
            }
        }

        let mut acc = decoder.decoder.finish().map_err(|e| {
            AwsError::Parse(format!(
                "gzip stream finish failed for s3://{}/{}: {e}",
                obj.bucket, obj.key
            ))
        })?;
        acc.finish();
        while let Some((lines, end_off)) = acc.take_batch(
            DEFAULT_STREAM_CHUNK_LINES,
            DEFAULT_STREAM_CHUNK_BYTES,
            true,
        ) {
            let Some(emitted) =
                emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel).await?
            else {
                return Ok(None);
            };
            total_events += emitted;
            save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off).await;
        }
    } else {
        // Uncompressed line-delimited stream: supports true HTTP `Range` resume and
        // arbitrary multi-GiB objects with O(chunk) memory!
        let skip_raw = resume_offset.saturating_sub(stream.content_range_start);
        let mut acc = StreamingLineAccumulator::new(
            stream.content_range_start,
            resume_offset,
            skip_raw,
        );
        acc.push_bytes(&initial_buf)?;
        drop(initial_buf);
        while let Some((lines, end_off)) = acc.take_batch(
            DEFAULT_STREAM_CHUNK_LINES,
            DEFAULT_STREAM_CHUNK_BYTES,
            false,
        ) {
            let Some(emitted) =
                emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel).await?
            else {
                return Ok(None);
            };
            total_events += emitted;
            save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off).await;
        }

        if !reached_eof {
            loop {
                let Some(chunk_res) = run_or_cancel(stream.next_chunk(), cancel).await else {
                    return Ok(None);
                };
                let Some(chunk) = chunk_res? else {
                    break;
                };
                acc.push_bytes(&chunk)?;
                while let Some((lines, end_off)) = acc.take_batch(
                    DEFAULT_STREAM_CHUNK_LINES,
                    DEFAULT_STREAM_CHUNK_BYTES,
                    false,
                ) {
                    let Some(emitted) =
                        emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel)
                            .await?
                    else {
                        return Ok(None);
                    };
                    total_events += emitted;
                    save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off).await;
                }
            }
        }

        acc.finish();
        while let Some((lines, end_off)) = acc.take_batch(
            DEFAULT_STREAM_CHUNK_LINES,
            DEFAULT_STREAM_CHUNK_BYTES,
            true,
        ) {
            let Some(emitted) =
                emit_s3_lines_batch(cfg, obj, router, emitter, progress, lines, cancel).await?
            else {
                return Ok(None);
            };
            total_events += emitted;
            save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, end_off).await;
        }
    }

    // Object reached EOF with every batch durably acknowledged: clear cursor so a
    // future overwrite of the same key starts cleanly at byte 0.
    save_s3_resume_offset(checkpoints, resume_offsets, &cursor_key, 0).await;
    Ok(Some(total_events))
}

// ============================================================================
// Driver 3: CrowdstrikeFdrDriver (`config_type = "crowdstrike_fdr"`)
// ============================================================================

/// Start-position policy for CrowdStrike FDR manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdrStartFrom {
    Beginning,
    Now,
    Cursor,
    At(DateTime<Utc>),
}

impl FdrStartFrom {
    pub fn parse(raw: &str) -> Result<Self, AwsError> {
        let t = raw.trim();
        match t {
            "" | "beginning" => Ok(Self::Beginning),
            "now" => Ok(Self::Now),
            "cursor" => Ok(Self::Cursor),
            other => DateTime::parse_from_rfc3339(other)
                .map(|dt| Self::At(dt.with_timezone(&Utc)))
                .map_err(|e| {
                    AwsError::Config(format!(
                        "invalid crowdstrike_fdr start_from `{other}`: {e}"
                    ))
                }),
        }
    }
}

/// SHA-256 verification policy for CrowdStrike FDR S3 objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdrChecksumMode {
    Verify,
    Warn,
    Off,
}

impl FdrChecksumMode {
    pub fn parse(raw: &str) -> Result<Self, AwsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "verify" => Ok(Self::Verify),
            "warn" => Ok(Self::Warn),
            "off" => Ok(Self::Off),
            other => Err(AwsError::Config(format!(
                "invalid crowdstrike_fdr checksum mode `{other}` (expected verify|warn|off)"
            ))),
        }
    }
}

/// CrowdStrike Falcon Data Replicator SQS batch manifest payload.
#[derive(Debug, Clone, Deserialize)]
pub struct FdrManifest {
    pub bucket: String,
    #[serde(rename = "pathPrefix", default)]
    pub path_prefix: String,
    #[serde(default)]
    pub files: Vec<FdrManifestFile>,
    #[serde(default)]
    pub timestamp: Option<Value>,
    #[serde(default)]
    pub cid: Option<String>,
}

/// Single object entry in a CrowdStrike FDR manifest.
#[derive(Debug, Clone, Deserialize)]
pub struct FdrManifestFile {
    pub path: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub checksum: Option<String>,
}

impl FdrManifest {
    /// Parse `timestamp` (epoch milliseconds, epoch seconds, or RFC 3339 string).
    pub fn timestamp_utc(&self) -> Option<DateTime<Utc>> {
        let v = self.timestamp.as_ref()?;
        if let Some(n) = v.as_i64() {
            // CrowdStrike FDR emits epoch milliseconds (e.g. 1700000000000).
            if n.abs() >= 100_000_000_000 {
                return DateTime::from_timestamp_millis(n);
            }
            return DateTime::from_timestamp(n, 0);
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<i64>() {
                if n.abs() >= 100_000_000_000 {
                    return DateTime::from_timestamp_millis(n);
                }
                return DateTime::from_timestamp(n, 0);
            }
            return DateTime::parse_from_rfc3339(s.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
        }
        None
    }
}

/// Returns `true` when `manifest` is a CrowdStrike FDR lookup snapshot
/// (`fdrv2-*`, `/aidmaster`, `/managedassets`, `/notmanaged`, `/userinfo`,
/// `/appinfo`, `/sensorversion`, `/osversion`, `/lookups/`).
///
/// Matches `nanosiem_core::source_configs::crowdstrike_fdr::LOOKUPS_POLICY`:
/// lookup snapshots are host inventory, NOT telemetry events, and are dropped
/// (and their SQS messages deleted) by design.
pub fn is_fdr_lookup_manifest(manifest: &FdrManifest) -> bool {
    let is_lookup_path = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        if lower.contains("fdrv2-") {
            return true;
        }
        // Check path segments against known CrowdStrike FDR lookup snapshot tables.
        const LOOKUP_SEGMENTS: &[&str] = &[
            "aidmaster",
            "managedassets",
            "notmanaged",
            "userinfo",
            "appinfo",
            "sensorversion",
            "osversion",
            "lookups",
        ];
        lower.split('/').any(|seg| {
            LOOKUP_SEGMENTS
                .iter()
                .any(|&kw| seg == kw || seg.starts_with(&format!("{kw}-")) || seg.starts_with(&format!("{kw}_")))
        })
    };

    if is_lookup_path(&manifest.path_prefix) {
        return true;
    }
    !manifest.files.is_empty() && manifest.files.iter().all(|f| is_lookup_path(&f.path))
}

/// Maximum records sent per gzipped batch to `POST /internal/entity-directory/fdr-lookups`.
const FDR_LOOKUPS_MAX_BATCH_RECORDS: usize = 4_000;

/// Classify a CrowdStrike FDR lookup manifest into one of the 3 Entity-Directory identity tables
/// (`"aidmaster"`, `"managedassets"`, or `"userinfo"`). Returns `None` for non-identity tables
/// (`appinfo`, `sensorversion`, `osversion`, `notmanaged`, etc.) which are skipped safely.
pub fn fdr_identity_lookup_table(manifest: &FdrManifest) -> Option<&'static str> {
    let classify_path = |raw: &str| -> Option<&'static str> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        for seg in lower.split('/') {
            let trimmed = seg.strip_prefix("fdrv2-").unwrap_or(seg);
            if trimmed == "aidmaster"
                || trimmed.starts_with("aidmaster-")
                || trimmed.starts_with("aidmaster_")
            {
                return Some("aidmaster");
            }
            if trimmed == "managedassets"
                || trimmed.starts_with("managedassets-")
                || trimmed.starts_with("managedassets_")
            {
                return Some("managedassets");
            }
            if trimmed == "userinfo"
                || trimmed.starts_with("userinfo-")
                || trimmed.starts_with("userinfo_")
            {
                return Some("userinfo");
            }
        }
        None
    };

    if let Some(t) = classify_path(&manifest.path_prefix) {
        return Some(t);
    }
    for f in &manifest.files {
        if let Some(t) = classify_path(&f.path) {
            return Some(t);
        }
    }
    None
}

/// Normalize a candidate NanoStore base URL from environment variables, stripping known
/// ingest/lookup path suffixes and rejecting non-http(s) entries.
fn normalize_fdr_lookups_base_url(raw: &str) -> Option<String> {
    for entry in raw
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
    {
        let base = entry
            .strip_suffix("/internal/entity-directory/fdr-lookups")
            .or_else(|| entry.strip_suffix("/services/collector/event/1.0"))
            .or_else(|| entry.strip_suffix("/services/collector/event"))
            .or_else(|| entry.strip_suffix("/ingest"))
            .unwrap_or(entry)
            .trim_end_matches('/');
        if !base.is_empty() && reqwest::Url::parse(base).ok().and_then(|u| u.host_str().map(|_| ())).is_some() {
            return Some(base.to_string());
        }
    }
    None
}

/// Resolve the FDR lookups endpoint URL and dedicated narrow-scope auth token from an
/// environment lookup closure (P1-12, R2-3):
/// - Endpoint precedence: `NANO_FDR_LOOKUPS_URL`, then `NANO_OCSF_INGEST_URLS` (first valid
///   `http(s)://` entry), then `NANO_OCSF_INGEST_URL`, then `NANO_OCSF_URL`.
/// - Token: strictly requires non-empty `NANO_FDR_LOOKUPS_TOKEN` (never falls back to broad
///   `NANO_INTERNAL_CONTROL_TOKEN`). When unset/empty, returns `None` so callers skip before
///   downloading lookup manifests instead of downloading and hitting 401.
fn resolve_fdr_lookups_endpoint_from(
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<(String, String)> {
    let base = [
        "NANO_FDR_LOOKUPS_URL",
        "NANO_OCSF_INGEST_URLS",
        "NANO_OCSF_INGEST_URL",
        "NANO_OCSF_URL",
    ]
    .into_iter()
    .find_map(|var| env(var).and_then(|raw| normalize_fdr_lookups_base_url(&raw)))?;
    let token = env("NANO_FDR_LOOKUPS_TOKEN")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let url = format!("{base}/internal/entity-directory/fdr-lookups");
    Some((url, token))
}

fn resolve_fdr_lookups_endpoint_from_env() -> Option<(String, String)> {
    resolve_fdr_lookups_endpoint_from(&|k| std::env::var(k).ok())
}

/// Error disposition for CrowdStrike FDR lookup manifest ingestion (P2-21, R2-3):
/// lookup failures must NEVER poison telemetry queues or stall `fdr:cursor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FdrLookupErrorDisposition {
    /// Auth/permission error (`401`/`403`): warn, increment auth-failure metric, and RETAIN
    /// the SQS receipt for redelivery so misconfigured/rotated tokens never silently discard
    /// aidmaster/managedassets/userinfo manifests (R2-3).
    AuthFailureRetry { status: u16 },
    /// Deterministic payload/schema poison (`400`/`413`/`422`, parse/checksum/decompression):
    /// track via `PoisonPillTracker` and dead-letter/delete once attempts reach cap.
    Poison,
    /// Transient transport/throttling/5xx error: retain SQS receipt for redelivery without
    /// marking `had_batch_failure` for sibling telemetry manifests.
    TransientRetry,
}

/// Visibility backoff applied via SQS `ChangeMessageVisibility` when an FDR lookup manifest
/// fails due to auth/token mismatch (`401`/`403`) — 30 minutes (Fable R3-5).
const FDR_LOOKUP_AUTH_FAILURE_VISIBILITY_BACKOFF_SECS: u32 = 1_800;
/// Visibility backoff applied via SQS `ChangeMessageVisibility` when an FDR lookup manifest
/// fails due to a transient error (5xx/429/transport) — 15 minutes (Fable R3-5).
const FDR_LOOKUP_TRANSIENT_VISIBILITY_BACKOFF_SECS: u32 = 900;
/// Safety margin (seconds) subtracted from the SQS 12-hour total visibility budget
/// when clamping retry backoffs (P3-9).
const FDR_LOOKUP_VISIBILITY_BUDGET_MARGIN_SECS: u64 = 60;
/// Floor (seconds) applied when clamping a backoff to a small positive remaining budget
/// (still strictly below 12h because [`FDR_LOOKUP_VISIBILITY_BUDGET_MARGIN_SECS`] = 60s).
const FDR_LOOKUP_MIN_CLAMPED_BACKOFF_SECS: u32 = 30;

/// Compute the SQS visibility timeout (in seconds, clamped to the remaining SQS 12-hour
/// total message visibility budget [`MAX_SQS_VISIBILITY_SECS`]) for a failed CrowdStrike
/// FDR lookup manifest so a misconfigured token or downstream outage does not re-download
/// multi-MB lookup objects from S3 every default visibility timeout (Fable R3-5 + P3-9).
///
/// Preserves larger operator-configured visibility timeouts (`max(base, backoff)`), clamps
/// against `remaining = MAX_SQS_VISIBILITY_SECS - (elapsed_secs + 60)` (flooring positive
/// `remaining` at 30s), and returns `None` when the 12-hour visibility budget is exhausted
/// or for [`FdrLookupErrorDisposition::Poison`] (which follows the bounded poison tracker).
fn fdr_lookup_retry_visibility_timeout_secs(
    disposition: FdrLookupErrorDisposition,
    base_visibility_timeout_secs: u32,
    elapsed_secs: u64,
) -> Option<u32> {
    let min_backoff = match disposition {
        FdrLookupErrorDisposition::AuthFailureRetry { .. } => {
            FDR_LOOKUP_AUTH_FAILURE_VISIBILITY_BACKOFF_SECS
        }
        FdrLookupErrorDisposition::TransientRetry => FDR_LOOKUP_TRANSIENT_VISIBILITY_BACKOFF_SECS,
        FdrLookupErrorDisposition::Poison => return None,
    };
    let remaining = u64::from(MAX_SQS_VISIBILITY_SECS).saturating_sub(
        elapsed_secs.saturating_add(FDR_LOOKUP_VISIBILITY_BUDGET_MARGIN_SECS),
    );
    if remaining == 0 {
        return None;
    }
    let ceiling = (remaining as u32).max(FDR_LOOKUP_MIN_CLAMPED_BACKOFF_SECS);
    let desired = base_visibility_timeout_secs.max(min_backoff);
    Some(desired.min(ceiling))
}

fn classify_fdr_lookup_error(err: &AwsError) -> FdrLookupErrorDisposition {
    match err {
        AwsError::Http {
            status: status @ (401 | 403),
            ..
        } => FdrLookupErrorDisposition::AuthFailureRetry { status: *status },
        AwsError::Http {
            status: 400 | 413 | 422,
            ..
        }
        | AwsError::Parse(_)
        | AwsError::ChecksumMismatch { .. }
        | AwsError::Oversize(_) => FdrLookupErrorDisposition::Poison,
        _ => FdrLookupErrorDisposition::TransientRetry,
    }
}

async fn post_fdr_lookups_batch(
    http: &reqwest::Client,
    endpoint_url: &str,
    internal_token: Option<&str>,
    tenant_id: &str,
    batch_id: &str,
    table: &str,
    observed_at_ms: i64,
    records: &[Value],
) -> Result<(), AwsError> {
    let envelope = serde_json::json!({
        "batch_id": batch_id,
        "tenant_id": tenant_id,
        "table": table,
        "observed_at_ms": observed_at_ms,
        "records": records,
    });
    let json_bytes = serde_json::to_vec(&envelope)
        .map_err(|e| AwsError::Parse(format!("serialize FDR lookups batch: {e}")))?;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(&json_bytes)
        .map_err(|e| AwsError::Transport(format!("gzip encode FDR lookups batch: {e}")))?;
    let gzip_bytes = encoder
        .finish()
        .map_err(|e| AwsError::Transport(format!("gzip finish FDR lookups batch: {e}")))?;

    let mut last_err: Option<AwsError> = None;
    for attempt in 0..3u32 {
        let mut req = http
            .post(endpoint_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::CONTENT_ENCODING, "gzip")
            .header("X-Tenant-Id", tenant_id)
            .body(gzip_bytes.clone());
        if let Some(tok) = internal_token {
            req = req.header("X-Nano-Internal-Token", tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) => {
                let status = resp.status().as_u16();
                let detail = resp.text().await.unwrap_or_default();
                let err = if status == 429 || status >= 500 {
                    AwsError::Throttled { status }
                } else {
                    AwsError::Http { status, detail }
                };
                if status == 429 || status >= 500 {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt + 1))).await;
                    continue;
                }
                return Err(err);
            }
            Err(err) => {
                last_err = Some(AwsError::Transport(sanitize_reqwest_error(&err).to_string()));
                tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt + 1))).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        AwsError::Transport("failed to post FDR lookups batch after retries".into())
    }))
}

#[derive(Debug, Clone)]
pub struct CrowdstrikeFdrConfig {
    pub source_name: String,
    pub queue_url: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub start_from: FdrStartFrom,
    pub source_created_at: Option<DateTime<Utc>>,
    pub checksum: FdrChecksumMode,
    pub file_concurrency: usize,
    pub max_inflight_manifests: usize,
    pub visibility_timeout_secs: u32,
    pub max_hold_secs: u32,
    pub max_inflight_bytes: usize,
    pub poll_secs: u32,
    pub tenant_id: Option<String>,
    /// Strictly `false` in all production constructors.
    pub allow_loopback_for_tests: bool,
}

impl CrowdstrikeFdrConfig {
    /// Production constructor reading `source_configurations.connection_config`.
    pub fn from_connection_config(
        source_name: impl Into<String>,
        conn: &Value,
        tenant_id: Option<String>,
    ) -> Result<Self, AwsError> {
        let queue_url = str_field(conn, "queue_url")
            .ok_or_else(|| {
                AwsError::Config("crowdstrike_fdr connection_config.queue_url is required".into())
            })?
            .to_string();
        let region = str_field(conn, "region")
            .map(str::to_string)
            .or_else(|| region_from_queue_url(&queue_url))
            .unwrap_or_else(|| DEFAULT_FDR_REGION.to_string());
        let endpoint = str_field(conn, "endpoint").map(str::to_string);
        let start_from = match str_field(conn, "start_from") {
            Some(v) => FdrStartFrom::parse(v)?,
            None => FdrStartFrom::Beginning,
        };
        let checksum = match str_field(conn, "checksum") {
            Some(v) => FdrChecksumMode::parse(v)?,
            None => FdrChecksumMode::Verify,
        };
        let file_concurrency = positive_u32(conn, "file_concurrency", MAX_FDR_FILE_CONCURRENCY as u32)
            .unwrap_or(DEFAULT_FDR_FILE_CONCURRENCY as u32) as usize;
        let max_inflight_manifests = positive_u32(
            conn,
            "max_inflight_manifests",
            MAX_FDR_MAX_INFLIGHT_MANIFESTS as u32,
        )
        .unwrap_or(DEFAULT_FDR_MAX_INFLIGHT_MANIFESTS as u32)
            as usize;
        let visibility_timeout_secs = positive_u32(conn, "visibility_timeout_secs", MAX_SQS_VISIBILITY_SECS)
            .unwrap_or(DEFAULT_S3_VISIBILITY_SECS);
        let max_hold_secs = positive_u32(conn, "max_hold_secs", MAX_SQS_VISIBILITY_SECS)
            .unwrap_or(DEFAULT_FDR_MAX_HOLD_SECS);
        let max_inflight_bytes = conn
            .get("max_inflight_bytes")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(DEFAULT_MAX_DECOMPRESSED_BYTES);
        let poll_secs = positive_u32(conn, "poll_secs", 3600).unwrap_or(DEFAULT_SQS_POLL_SECS);

        Ok(Self {
            source_name: source_name.into(),
            queue_url,
            region,
            endpoint,
            start_from,
            source_created_at: None,
            checksum,
            file_concurrency,
            max_inflight_manifests,
            visibility_timeout_secs,
            max_hold_secs,
            max_inflight_bytes,
            poll_secs,
            tenant_id,
            allow_loopback_for_tests: false,
        })
    }

    pub fn with_source_created_at(mut self, created_at: DateTime<Utc>) -> Self {
        self.source_created_at = Some(created_at);
        self
    }

    pub fn with_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }
}

#[derive(Debug, Default)]
struct FdrCutoffState {
    initialized: bool,
    cutoff: Option<DateTime<Utc>>,
    cursor_high_water_ms: Option<i64>,
}

/// Native pull driver for `config_type = "crowdstrike_fdr"`.
pub struct CrowdstrikeFdrDriver {
    cfg: CrowdstrikeFdrConfig,
    sqs: SqsClient,
    s3: S3Client,
    router: Arc<CloudPullRouter>,
    emitter: Arc<CloudPullHecEmitter>,
    /// Shared across ALL concurrent manifests (fixes per-manifest semaphore amplification).
    file_sem: Arc<Semaphore>,
    /// Shared global inflight byte budget (in KiB permits) across ALL concurrent manifests.
    byte_sem: Arc<Semaphore>,
    byte_sem_max_kib: usize,
    checkpoints: Option<(Uuid, Arc<dyn CheckpointStore>)>,
    cutoff_state: Arc<Mutex<FdrCutoffState>>,
    progress: Option<Arc<dyn BatchProgressRecorder>>,
    poison_tracker: Arc<nanosiem_core::system_health::PoisonPillTracker>,
    /// Reusable HTTP client for `/internal/entity-directory/fdr-lookups` honoring
    /// `NANO_INTERNAL_TLS_CA_FILE` and client mTLS certificates (R2-29).
    lookups_http: reqwest::Client,
    /// Log once at INFO level when FDR lookups are skipped due to missing URL/token (R2-3).
    lookups_unconfigured_logged: Arc<AtomicBool>,
    #[cfg(test)]
    lookups_endpoint_override: Option<(String, Option<String>)>,
    circuit_key_override: Option<String>,
    credential_fingerprint: Option<String>,
    health_pool: Option<sqlx::PgPool>,
}

impl CrowdstrikeFdrDriver {
    pub fn new(
        cfg: CrowdstrikeFdrConfig,
        creds: AwsCredentialsProvider,
        router: CloudPullRouter,
        emitter: CloudPullHecEmitter,
    ) -> Result<Self, AwsError> {
        let sqs = SqsClient::new(
            &cfg.queue_url,
            &cfg.region,
            cfg.endpoint.as_deref(),
            creds.clone(),
            cfg.allow_loopback_for_tests,
        )?;
        let s3 = S3Client::new(
            &cfg.region,
            cfg.endpoint.as_deref(),
            creds,
            cfg.allow_loopback_for_tests,
        )?;
        let initial_state = match cfg.start_from {
            FdrStartFrom::At(ts) => FdrCutoffState {
                initialized: true,
                cutoff: Some(ts),
                cursor_high_water_ms: None,
            },
            FdrStartFrom::Beginning => FdrCutoffState {
                initialized: true,
                cutoff: None,
                cursor_high_water_ms: None,
            },
            // `Now` and `Cursor` resolve lazily from durable `CheckpointStore` before
            // processing any messages so pod restarts NEVER recompute volatile `Utc::now()`.
            FdrStartFrom::Now | FdrStartFrom::Cursor => FdrCutoffState::default(),
        };
        let file_sem = Arc::new(Semaphore::new(
            cfg.file_concurrency.clamp(1, MAX_FDR_FILE_CONCURRENCY),
        ));
        let byte_sem_max_kib = (cfg.max_inflight_bytes / 1024)
            .max(1)
            .min(Semaphore::MAX_PERMITS);
        let byte_sem = Arc::new(Semaphore::new(byte_sem_max_kib));
        let lookups_http = nanosiem_core::internal_tls_client::nanostore_client_builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| AwsError::Config(format!("build FDR lookups HTTP client: {e}")))?;

        Ok(Self {
            cfg,
            sqs,
            s3,
            router: Arc::new(router),
            emitter: Arc::new(emitter),
            file_sem,
            byte_sem,
            byte_sem_max_kib,
            checkpoints: None,
            cutoff_state: Arc::new(Mutex::new(initial_state)),
            progress: None,
            poison_tracker: Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
                "cloud_pull:crowdstrike_fdr",
                cloud_pull_poison_max_attempts(),
            )),
            lookups_http,
            lookups_unconfigured_logged: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            lookups_endpoint_override: None,
            circuit_key_override: None,
            credential_fingerprint: None,
            health_pool: None,
        })
    }

    /// Override the deterministic poison-message dead-letter cap (default 5).
    pub fn with_poison_max_attempts(mut self, max_attempts: u32) -> Self {
        self.poison_tracker = Arc::new(nanosiem_core::system_health::PoisonPillTracker::new(
            "cloud_pull:crowdstrike_fdr",
            max_attempts,
        ));
        self
    }

    #[cfg(test)]
    pub fn with_lookups_endpoint_for_tests(
        mut self,
        url: impl Into<String>,
        token: Option<String>,
    ) -> Self {
        self.lookups_endpoint_override = Some((url.into(), token));
        self
    }

    /// Attach a durable [`CheckpointStore`] (`PgCheckpointStore` in production,
    /// `MemoryCheckpointStore` in tests) for `start_from = "now"` and `"cursor"`.
    pub fn with_checkpoint_store(
        mut self,
        source_id: Uuid,
        store: Arc<dyn CheckpointStore>,
    ) -> Self {
        self.checkpoints = Some((source_id, store));
        self
    }

    /// Attach a progress recorder invoked after every durably emitted HEC batch.
    pub fn with_progress_recorder(mut self, recorder: Arc<dyn BatchProgressRecorder>) -> Self {
        self.progress = Some(recorder);
        self
    }

    /// Wire shared circuit key, credential fingerprint, and PG health pool so
    /// 401/403 circuit transitions publish/resolve durably across processes.
    pub fn with_auth_circuit_context(
        mut self,
        source_id: Uuid,
        credential_fingerprint: String,
        health_pool: sqlx::PgPool,
    ) -> Self {
        self.circuit_key_override = Some(format!("cloud_pull:{source_id}"));
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }

    /// Load or durably initialize the start cutoff / cursor from `CheckpointStore`
    /// before receiving or deleting any SQS manifests.
    async fn ensure_start_cutoff(&self) -> Result<Option<DateTime<Utc>>, AwsError> {
        let mut state = self.cutoff_state.lock().await;
        if state.initialized {
            return Ok(state.cutoff);
        }

        match self.cfg.start_from {
            FdrStartFrom::Beginning => {
                state.initialized = true;
                state.cutoff = None;
            }
            FdrStartFrom::At(ts) => {
                state.initialized = true;
                state.cutoff = Some(ts);
            }
            FdrStartFrom::Now => {
                let cutoff = if let Some((source_id, ref store)) = self.checkpoints {
                    match store
                        .load_offset(source_id, FDR_START_CUTOFF_KEY)
                        .await
                        .map_err(|e| {
                            AwsError::Transport(format!("failed to load {FDR_START_CUTOFF_KEY}: {e}"))
                        })? {
                        Some(ms) => DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                            AwsError::Parse(format!(
                                "persisted {FDR_START_CUTOFF_KEY} timestamp out of range: {ms}"
                            ))
                        })?,
                        None => {
                            let anchor = self.cfg.source_created_at.unwrap_or_else(Utc::now);
                            store
                                .save_offset(
                                    source_id,
                                    FDR_START_CUTOFF_KEY,
                                    anchor.timestamp_millis(),
                                )
                                .await
                                .map_err(|e| {
                                    AwsError::Transport(format!(
                                        "failed to persist {FDR_START_CUTOFF_KEY}: {e}"
                                    ))
                                })?;
                            anchor
                        }
                    }
                } else {
                    self.cfg.source_created_at.unwrap_or_else(Utc::now)
                };
                state.cutoff = Some(cutoff);
                state.initialized = true;
            }
            FdrStartFrom::Cursor => {
                if let Some((source_id, ref store)) = self.checkpoints {
                    if let Some(ms) = store
                        .load_offset(source_id, FDR_CURSOR_KEY)
                        .await
                        .map_err(|e| {
                            AwsError::Transport(format!("failed to load {FDR_CURSOR_KEY}: {e}"))
                        })?
                    {
                        let ts = DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                            AwsError::Parse(format!(
                                "persisted {FDR_CURSOR_KEY} timestamp out of range: {ms}"
                            ))
                        })?;
                        state.cutoff = Some(ts);
                        state.cursor_high_water_ms = Some(ms);
                    }
                }
                state.initialized = true;
            }
        }
        Ok(state.cutoff)
    }

    async fn advance_fdr_cursor(&self, manifest_ts: DateTime<Utc>) {
        if self.cfg.start_from != FdrStartFrom::Cursor {
            return;
        }
        let ts_ms = manifest_ts.timestamp_millis();
        let mut state = self.cutoff_state.lock().await;
        if state.cursor_high_water_ms.is_some_and(|prev| ts_ms <= prev) {
            return;
        }
        if let Some((source_id, ref store)) = self.checkpoints {
            if let Err(e) = store.save_offset(source_id, FDR_CURSOR_KEY, ts_ms).await {
                tracing::warn!(
                    source = %self.cfg.source_name,
                    error = %e,
                    "failed to advance durable crowdstrike_fdr cursor"
                );
                return;
            }
        }
        state.cursor_high_water_ms = Some(ts_ms);
        state.cutoff = Some(manifest_ts);
    }

    /// Execute one poll cycle for CrowdStrike FDR manifests.
    pub async fn poll_once(&self) -> Result<PollOutcome, AwsError> {
        let (_tx, mut rx) = watch::channel(false);
        self.poll_once_cancellable(&mut rx).await
    }

    /// Execute one poll cycle for CrowdStrike FDR manifests that exits promptly on cancel.
    pub async fn poll_once_cancellable(
        &self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<PollOutcome, AwsError> {
        let Some(cutoff_res) = run_or_cancel(self.ensure_start_cutoff(), cancel).await else {
            return Ok(PollOutcome::default());
        };
        let cutoff = cutoff_res?;

        let wait_secs = self.cfg.poll_secs.min(MAX_SQS_WAIT_TIME_SECS);
        let max_msgs = (self.cfg.max_inflight_manifests.min(10).max(1)) as u32;
        let Some(messages_res) = run_or_cancel(
            self.sqs
                .receive_messages(max_msgs, wait_secs, Some(self.cfg.visibility_timeout_secs)),
            cancel,
        )
        .await
        else {
            return Ok(PollOutcome::default());
        };
        let messages = messages_res?;
        let received_at = Instant::now();

        let mut outcome = PollOutcome {
            messages_received: messages.len(),
            ..Default::default()
        };
        if messages.is_empty() {
            return Ok(outcome);
        }

        let manifest_sem = Arc::new(Semaphore::new(self.cfg.max_inflight_manifests.max(1)));
        let mut tasks = JoinSet::new();

        for msg in messages {
            if *cancel.borrow() {
                break;
            }
            let Some(permit_res) = run_or_cancel(manifest_sem.clone().acquire_owned(), cancel).await
            else {
                break;
            };
            let permit = permit_res
                .map_err(|_| AwsError::Config("manifest semaphore closed".into()))?;
            let cfg = self.cfg.clone();
            let sqs = self.sqs.clone();
            let s3 = self.s3.clone();
            let router = Arc::clone(&self.router);
            let emitter = Arc::clone(&self.emitter);
            let file_sem = Arc::clone(&self.file_sem);
            let byte_sem = Arc::clone(&self.byte_sem);
            let byte_sem_max_kib = self.byte_sem_max_kib;
            let progress = self.progress.clone();
            let poison_tracker = Arc::clone(&self.poison_tracker);
            let lookups_http = self.lookups_http.clone();
            let lookups_unconfigured_logged = Arc::clone(&self.lookups_unconfigured_logged);
            #[cfg(test)]
            let lookups_endpoint_override = self.lookups_endpoint_override.clone();
            #[cfg(not(test))]
            let lookups_endpoint_override: Option<(String, Option<String>)> = None;
            let mut task_cancel = cancel.clone();

            tasks.spawn(async move {
                let _permit = permit;
                process_fdr_manifest_message(
                    &cfg,
                    &sqs,
                    &s3,
                    router,
                    &emitter,
                    file_sem,
                    byte_sem,
                    byte_sem_max_kib,
                    progress,
                    poison_tracker,
                    &lookups_http,
                    lookups_unconfigured_logged,
                    lookups_endpoint_override,
                    cutoff,
                    msg,
                    received_at,
                    &mut task_cancel,
                )
                .await
            });
        }

        let mut max_ingested_manifest_ts: Option<DateTime<Utc>> = None;
        let mut had_batch_failure = false;
        loop {
            let joined_opt = tokio::select! {
                biased;
                _ = wait_for_cancel(cancel) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    // Do NOT advance `fdr:cursor` when cancelled mid-batch so
                    // un-ingested sibling manifests in this SQS batch are never skipped.
                    return Ok(outcome);
                }
                next = tasks.join_next() => next,
            };
            let Some(joined) = joined_opt else {
                break;
            };
            match joined {
                Ok(Ok((m_out, ingested_ts))) => {
                    outcome.messages_deleted += m_out.messages_deleted;
                    outcome.messages_skipped += m_out.messages_skipped;
                    outcome.events_emitted += m_out.events_emitted;
                    if let Some(ts) = ingested_ts {
                        max_ingested_manifest_ts = Some(match max_ingested_manifest_ts {
                            Some(prev) => prev.max(ts),
                            None => ts,
                        });
                    }
                }
                Ok(Err(AwsError::Emit(EmitError::Backpressure { retry_after, .. }))) => {
                    had_batch_failure = true;
                    outcome.backpressured = true;
                    if retry_after.is_some() {
                        outcome.retry_after = retry_after;
                    }
                }
                Ok(Err(AwsError::Emit(EmitError::Auth { status }))) => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return Err(AwsError::Emit(EmitError::Auth { status }));
                }
                Ok(Err(e)) => {
                    had_batch_failure = true;
                    tracing::warn!(source = %self.cfg.source_name, error = %e, "crowdstrike_fdr manifest failed; SQS receipt retained");
                }
                Err(join_err) if join_err.is_cancelled() => {
                    had_batch_failure = true;
                }
                Err(join_err) => {
                    had_batch_failure = true;
                    tracing::error!(source = %self.cfg.source_name, error = %join_err, "crowdstrike_fdr manifest task panicked");
                }
            }
        }

        // Only advance `fdr:cursor` when every manifest in this poll batch
        // completed cleanly so a retried older sibling is never skipped.
        if !had_batch_failure && !*cancel.borrow() {
            if let Some(ts) = max_ingested_manifest_ts {
                self.advance_fdr_cursor(ts).await;
            }
        }

        Ok(outcome)
    }

    /// Run continuously until `cancel` transitions to `true`.
    pub async fn run(&self, mut cancel: watch::Receiver<bool>) -> Result<(), AwsError> {
        let mut backoff_attempt = 0u32;
        let circuits = nanosiem_core::system_health::global_auth_circuit_registry();
        let circuit_key = self
            .circuit_key_override
            .clone()
            .unwrap_or_else(|| format!("cloud_pull:crowdstrike_fdr:{}", self.cfg.source_name));
        let display_name = format!("CrowdStrike FDR ({})", self.cfg.source_name);
        let cred_fp = self.credential_fingerprint.as_deref();
        let health_pool = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool);
        while !*cancel.borrow() {
            match self.poll_once_cancellable(&mut cancel).await {
                Ok(outcome) if outcome.backpressured => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(
                        backoff_attempt,
                        BACKOFF_BASE,
                        BACKOFF_MAX,
                        outcome.retry_after,
                    );
                    tracing::warn!(
                        source = %self.cfg.source_name,
                        wait_ms = wait.as_millis() as u64,
                        "crowdstrike_fdr backpressured by nano/spool; backing off without deleting manifests"
                    );
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Ok(outcome) => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = 0;
                    if outcome.messages_received == 0 {
                        let idle = Duration::from_secs(u64::from(self.cfg.poll_secs.max(1)));
                        if sleep_or_cancel(idle, &mut cancel).await {
                            break;
                        }
                    }
                }
                Err(e) if aws_auth_status(&e).is_some() => {
                    let status = aws_auth_status(&e).unwrap_or(401);
                    let outcome = circuits.record_auth_failure(
                        &circuit_key,
                        &display_name,
                        status,
                        &e.to_string(),
                        Utc::now(),
                        cred_fp,
                    );
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            pool,
                            circuits,
                            &circuit_key,
                            &outcome,
                            "cloud_pull_crowdstrike_fdr",
                        )
                        .await;
                    }
                    let wait = match outcome {
                        nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened { .. } => {
                            circuits.config().cooldown
                        }
                        _ => {
                            tracing::error!(source = %self.cfg.source_name, status, "crowdstrike_fdr auth failed; backing off");
                            backoff_attempt = backoff_attempt.saturating_add(1);
                            backoff_with_jitter(
                                backoff_attempt,
                                Duration::from_secs(5),
                                Duration::from_secs(300),
                                None,
                            )
                        }
                    };
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Err(e) => {
                    circuits.record_non_auth_error(&circuit_key, Utc::now());
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(backoff_attempt, BACKOFF_BASE, BACKOFF_MAX, None);
                    tracing::warn!(source = %self.cfg.source_name, error = %e, wait_ms = wait.as_millis() as u64, "crowdstrike_fdr poll error; retrying");
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_fdr_manifest_message(
    cfg: &CrowdstrikeFdrConfig,
    sqs: &SqsClient,
    s3: &S3Client,
    router: Arc<CloudPullRouter>,
    emitter: &CloudPullHecEmitter,
    file_sem: Arc<Semaphore>,
    byte_sem: Arc<Semaphore>,
    byte_sem_max_kib: usize,
    progress: Option<Arc<dyn BatchProgressRecorder>>,
    poison_tracker: Arc<nanosiem_core::system_health::PoisonPillTracker>,
    lookups_http: &reqwest::Client,
    lookups_unconfigured_logged: Arc<AtomicBool>,
    lookups_endpoint_override: Option<(String, Option<String>)>,
    start_cutoff: Option<DateTime<Utc>>,
    msg: SqsMessage,
    received_at: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(PollOutcome, Option<DateTime<Utc>>), AwsError> {
    if *cancel.borrow() {
        return Ok((PollOutcome::default(), None));
    }
    let manifest: FdrManifest = serde_json::from_str(&msg.body)
        .map_err(|e| AwsError::Parse(format!("invalid CrowdStrike FDR manifest JSON: {e}")))?;
    let manifest_ts = manifest.timestamp_utc();
    let is_lookup = is_fdr_lookup_manifest(&manifest);

    // 1. Enforce `start_from` cutoff FIRST (before downloading manifests, P2-22):
    //    - Telemetry manifests respect all cutoffs (`At`, `Now`, `Cursor`).
    //    - Lookup manifests respect ONLY static anchors (`At`, `Now`), NEVER the moving
    //      telemetry `Cursor` (R2-25: SQS standard queues are unordered and `fdr:cursor`
    //      advances independently of lookup manifests).
    let effective_cutoff = if is_lookup && matches!(cfg.start_from, FdrStartFrom::Cursor) {
        None
    } else {
        start_cutoff
    };
    if let (Some(cutoff), Some(m_ts)) = (effective_cutoff, manifest_ts) {
        if m_ts < cutoff {
            tracing::debug!(
                source = %cfg.source_name,
                manifest_ts = %m_ts,
                %cutoff,
                is_lookup,
                "skipping and deleting CrowdStrike FDR manifest older than start_from cutoff"
            );
            sqs.delete_message(&msg.receipt_handle).await?;
            return Ok((
                PollOutcome {
                    messages_received: 1,
                    messages_deleted: 1,
                    messages_skipped: 1,
                    ..Default::default()
                },
                None,
            ));
        }
    }

    // 2. Handle lookup snapshots (`fdrv2-*` / aidmaster / managedassets / userinfo / appinfo ...):
    //    - Identity lookup tables (`aidmaster`, `managedassets`, `userinfo`) are downloaded under
    //      the SAME `file_sem` + `byte_sem` memory permits as telemetry files (P2-22) and streamed
    //      in bounded gzipped batches (`<= 4,000` records) to `{base}/internal/entity-directory/fdr-lookups`
    //      using dedicated `NANO_FDR_LOOKUPS_TOKEN` over the shared internal-TLS HTTP client (R2-29)
    //      BEFORE `sqs.delete_message`.
    //    - R2-3 / P2-21: Lookup failures NEVER return `Err` into `had_batch_failure` (so telemetry
    //      `fdr:cursor` never stalls): `401`/`403` -> warn, increment auth-failure metric, and
    //      RETAIN the SQS receipt for redelivery (never silently discard lookup manifests on token
    //      misconfiguration); `400`/`413`/`422`/parse/checksum -> `PoisonPillTracker` dead-letter
    //      cap; transient errors -> warn and retain SQS receipt.
    //    - Missing URL OR missing/empty `NANO_FDR_LOOKUPS_TOKEN` on an identity lookup table skips
    //      BEFORE S3 download (logged once at INFO, then DEBUG) and deletes cleanly (R2-3).
    //    - Non-identity tables (`appinfo`, `sensorversion`, `osversion`, `notmanaged`) skip & delete.
    if is_lookup {
        let identity_table = fdr_identity_lookup_table(&manifest);
        let resolved_endpoint: Option<(String, String)> = match lookups_endpoint_override {
            Some((url, tok)) => tok
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .map(|t| (url, t)),
            None => resolve_fdr_lookups_endpoint_from_env(),
        };
        if let (Some(table), Some((endpoint_url, internal_token))) =
            (identity_table, resolved_endpoint)
        {
            if !manifest.files.is_empty() {
                let msg_key = if msg.message_id.is_empty() {
                    msg.receipt_handle.clone()
                } else {
                    msg.message_id.clone()
                };
                let _heartbeat = AbortOnDrop(spawn_visibility_heartbeat(
                    sqs.clone(),
                    msg.receipt_handle.clone(),
                    cfg.visibility_timeout_secs,
                    Some(Duration::from_secs(u64::from(cfg.max_hold_secs))),
                ));
                let lookup_res: Result<Option<usize>, AwsError> = async {
                    let eff_tenant = cfg
                        .tenant_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("default")
                        .to_string();
                    let observed_at_ms = manifest_ts
                        .map(|dt| dt.timestamp_millis())
                        .unwrap_or_else(|| Utc::now().timestamp_millis());
                    let mut total_forwarded = 0usize;

                    for file in &manifest.files {
                        if *cancel.borrow() {
                            return Ok(None);
                        }
                        // P2-22: Acquire the exact same driver-wide file concurrency and
                        // inflight-byte permits as telemetry manifests before S3 GET!
                        let Some(f_permit_res) =
                            run_or_cancel(file_sem.clone().acquire_owned(), cancel).await
                        else {
                            return Ok(None);
                        };
                        let _f_permit = f_permit_res
                            .map_err(|_| AwsError::Config("FDR file semaphore closed".into()))?;

                        let needed_kib = file
                            .size
                            .map(|s| {
                                usize::try_from(s)
                                    .unwrap_or(usize::MAX)
                                    .div_ceil(1024)
                                    .saturating_add(DEFAULT_STREAM_CHUNK_BYTES / 1024)
                            })
                            .unwrap_or(2048)
                            .clamp(1, byte_sem_max_kib) as u32;
                        let Some(b_permit_res) =
                            run_or_cancel(byte_sem.clone().acquire_many_owned(needed_kib), cancel)
                                .await
                        else {
                            return Ok(None);
                        };
                        let _b_permit = b_permit_res.map_err(|_| {
                            AwsError::Config("FDR byte budget semaphore closed".into())
                        })?;

                        let Some(get_res) = run_or_cancel(
                            s3.get_object(&manifest.bucket, &file.path, cfg.max_inflight_bytes),
                            cancel,
                        )
                        .await
                        else {
                            return Ok(None);
                        };
                        let raw_bytes = get_res?;

                        if let Some(expected_raw) = file
                            .checksum
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if cfg.checksum != FdrChecksumMode::Off {
                                let actual = hex::encode(
                                    digest::digest(&digest::SHA256, &raw_bytes).as_ref(),
                                );
                                if !actual.eq_ignore_ascii_case(expected_raw) {
                                    match cfg.checksum {
                                        FdrChecksumMode::Verify => {
                                            return Err(AwsError::ChecksumMismatch {
                                                path: file.path.clone(),
                                                expected: expected_raw.to_string(),
                                                actual,
                                            });
                                        }
                                        FdrChecksumMode::Warn => {
                                            tracing::warn!(
                                                source = %cfg.source_name,
                                                path = %file.path,
                                                expected = %expected_raw,
                                                actual = %actual,
                                                "CrowdStrike FDR lookup SHA-256 mismatch (checksum=warn; continuing)"
                                            );
                                        }
                                        FdrChecksumMode::Off => {}
                                    }
                                }
                            }
                        }

                        let mut reader = open_s3_line_chunk_reader(
                            &raw_bytes,
                            &file.path,
                            None,
                            cfg.max_inflight_bytes,
                        )
                        .map_err(map_split_error)?;
                        let mut batch_idx = 0usize;
                        while let Some(lines) = reader
                            .next_chunk(FDR_LOOKUPS_MAX_BATCH_RECORDS, DEFAULT_STREAM_CHUNK_BYTES)
                            .map_err(map_split_error)?
                        {
                            if *cancel.borrow() {
                                return Ok(None);
                            }
                            let mut records = Vec::with_capacity(lines.len());
                            for line in lines {
                                let trimmed = line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                                    if val.is_object() {
                                        records.push(val);
                                    }
                                }
                            }
                            if records.is_empty() {
                                continue;
                            }
                            let batch_id =
                                format!("{}:{}:{}", manifest.bucket, file.path, batch_idx);
                            batch_idx += 1;
                            let Some(post_res) = run_or_cancel(
                                post_fdr_lookups_batch(
                                    lookups_http,
                                    &endpoint_url,
                                    Some(internal_token.as_str()),
                                    &eff_tenant,
                                    &batch_id,
                                    table,
                                    observed_at_ms,
                                    &records,
                                ),
                                cancel,
                            )
                            .await
                            else {
                                return Ok(None);
                            };
                            post_res?;
                            total_forwarded += records.len();
                        }
                    }
                    Ok(Some(total_forwarded))
                }
                .await;

                // P3-8: Stop the visibility heartbeat BEFORE applying backoff or deleting the
                // receipt so an in-flight heartbeat tick can never overwrite the retry backoff.
                drop(_heartbeat);

                match lookup_res {
                    Ok(None) => return Ok((PollOutcome::default(), None)),
                    Ok(Some(total_forwarded)) => {
                        poison_tracker.record_success(&msg_key);
                        tracing::info!(
                            source = %cfg.source_name,
                            table,
                            path_prefix = %manifest.path_prefix,
                            records = total_forwarded,
                            "forwarded CrowdStrike FDR identity lookup manifest to Entity Directory"
                        );
                        sqs.delete_message(&msg.receipt_handle).await?;
                        return Ok((
                            PollOutcome {
                                messages_received: 1,
                                messages_deleted: 1,
                                events_emitted: total_forwarded,
                                ..Default::default()
                            },
                            None,
                        ));
                    }
                    Err(err) => {
                        let disposition = classify_fdr_lookup_error(&err);
                        let elapsed_secs = received_at.elapsed().as_secs();
                        match disposition {
                            FdrLookupErrorDisposition::AuthFailureRetry { status } => {
                                metrics::counter!(
                                    "nano_cloud_pull_fdr_lookups_auth_failures_total",
                                    "driver" => "crowdstrike_fdr",
                                    "status" => status.to_string()
                                )
                                .increment(1);
                                let backoff_secs = fdr_lookup_retry_visibility_timeout_secs(
                                    disposition,
                                    cfg.visibility_timeout_secs,
                                    elapsed_secs,
                                );
                                if let Some(backoff_secs) = backoff_secs {
                                    if let Err(vis_err) = sqs
                                        .change_message_visibility(
                                            &msg.receipt_handle,
                                            backoff_secs,
                                        )
                                        .await
                                    {
                                        tracing::warn!(
                                            source = %cfg.source_name,
                                            table,
                                            status,
                                            visibility_backoff_secs = backoff_secs,
                                            error = %vis_err,
                                            "failed to extend SQS visibility backoff after CrowdStrike FDR lookup auth failure"
                                        );
                                    }
                                } else {
                                    tracing::warn!(
                                        source = %cfg.source_name,
                                        table,
                                        status,
                                        elapsed_secs,
                                        "skipping SQS visibility backoff after CrowdStrike FDR lookup auth failure: remaining 12h visibility budget exhausted"
                                    );
                                }
                                tracing::warn!(
                                    source = %cfg.source_name,
                                    table,
                                    status,
                                    visibility_backoff_secs = ?backoff_secs,
                                    path_prefix = %manifest.path_prefix,
                                    error = %err,
                                    "CrowdStrike FDR lookups endpoint rejected auth ({status}); retaining SQS lookup manifest with visibility backoff without stalling telemetry cursor (verify NANO_FDR_LOOKUPS_TOKEN matches NanoStore ingest)"
                                );
                                return Ok((
                                    PollOutcome {
                                        messages_received: 1,
                                        ..Default::default()
                                    },
                                    None,
                                ));
                            }
                            FdrLookupErrorDisposition::Poison => {
                                match poison_tracker.record_failure(&msg_key, Utc::now()) {
                                    nanosiem_core::system_health::PoisonVerdict::DeadLetter {
                                        attempts,
                                        max_attempts,
                                    } => {
                                        tracing::error!(
                                            source = %cfg.source_name,
                                            table,
                                            message_id = %msg_key,
                                            attempts,
                                            max_attempts,
                                            error = %err,
                                            "CrowdStrike FDR lookup poison manifest hit dead-letter cap; deleting SQS receipt without stalling telemetry"
                                        );
                                        metrics::counter!(
                                            "nano_cloud_pull_dead_letter_events_total",
                                            "driver" => "crowdstrike_fdr",
                                            "reason" => "lookup_poison_pill"
                                        )
                                        .increment(1);
                                        let _ = sqs.delete_message(&msg.receipt_handle).await;
                                        return Ok((
                                            PollOutcome {
                                                messages_received: 1,
                                                messages_deleted: 1,
                                                messages_skipped: 1,
                                                ..Default::default()
                                            },
                                            None,
                                        ));
                                    }
                                    nanosiem_core::system_health::PoisonVerdict::Retry {
                                        attempts,
                                        max_attempts,
                                    } => {
                                        tracing::warn!(
                                            source = %cfg.source_name,
                                            table,
                                            message_id = %msg_key,
                                            attempts,
                                            max_attempts,
                                            error = %err,
                                            "CrowdStrike FDR lookup manifest failed with client/parse error; retaining SQS receipt for bounded retry without stalling telemetry cursor"
                                        );
                                        return Ok((
                                            PollOutcome {
                                                messages_received: 1,
                                                ..Default::default()
                                            },
                                            None,
                                        ));
                                    }
                                }
                            }
                            FdrLookupErrorDisposition::TransientRetry => {
                                let backoff_secs = fdr_lookup_retry_visibility_timeout_secs(
                                    disposition,
                                    cfg.visibility_timeout_secs,
                                    elapsed_secs,
                                );
                                if let Some(backoff_secs) = backoff_secs {
                                    if let Err(vis_err) = sqs
                                        .change_message_visibility(
                                            &msg.receipt_handle,
                                            backoff_secs,
                                        )
                                        .await
                                    {
                                        tracing::warn!(
                                            source = %cfg.source_name,
                                            table,
                                            visibility_backoff_secs = backoff_secs,
                                            error = %vis_err,
                                            "failed to extend SQS visibility backoff after transient CrowdStrike FDR lookup error"
                                        );
                                    }
                                } else {
                                    tracing::warn!(
                                        source = %cfg.source_name,
                                        table,
                                        elapsed_secs,
                                        "skipping SQS visibility backoff after transient CrowdStrike FDR lookup error: remaining 12h visibility budget exhausted"
                                    );
                                }
                                tracing::warn!(
                                    source = %cfg.source_name,
                                    table,
                                    visibility_backoff_secs = ?backoff_secs,
                                    path_prefix = %manifest.path_prefix,
                                    error = %err,
                                    "transient error forwarding CrowdStrike FDR lookup manifest; retaining SQS receipt with visibility backoff without stalling telemetry cursor"
                                );
                                return Ok((
                                    PollOutcome {
                                        messages_received: 1,
                                        ..Default::default()
                                    },
                                    None,
                                ));
                            }
                        }
                    }
                }
            }
        }

        if let Some(table) = identity_table {
            if !lookups_unconfigured_logged.swap(true, AtomicOrdering::Relaxed) {
                tracing::info!(
                    source = %cfg.source_name,
                    table,
                    path_prefix = %manifest.path_prefix,
                    "skipping CrowdStrike FDR identity lookup manifests before download because lookups endpoint or NANO_FDR_LOOKUPS_TOKEN is not configured"
                );
            } else {
                tracing::debug!(
                    source = %cfg.source_name,
                    table,
                    path_prefix = %manifest.path_prefix,
                    "skipping CrowdStrike FDR identity lookup manifest before download (lookups endpoint or NANO_FDR_LOOKUPS_TOKEN unset)"
                );
            }
        } else {
            tracing::debug!(
                source = %cfg.source_name,
                path_prefix = %manifest.path_prefix,
                "skipping and deleting non-identity CrowdStrike FDR lookup snapshot manifest"
            );
        }
        sqs.delete_message(&msg.receipt_handle).await?;
        return Ok((
            PollOutcome {
                messages_received: 1,
                messages_deleted: 1,
                messages_skipped: 1,
                ..Default::default()
            },
            None,
        ));
    }

    if manifest.files.is_empty() {
        sqs.delete_message(&msg.receipt_handle).await?;
        return Ok((
            PollOutcome {
                messages_received: 1,
                messages_deleted: 1,
                messages_skipped: 1,
                ..Default::default()
            },
            manifest_ts,
        ));
    }

    let _heartbeat = AbortOnDrop(spawn_visibility_heartbeat(
        sqs.clone(),
        msg.receipt_handle.clone(),
        cfg.visibility_timeout_secs,
        Some(Duration::from_secs(u64::from(cfg.max_hold_secs))),
    ));

    // Concurrently download, verify, stream-decompress, route, and emit manifest
    // files using the driver-wide shared `file_sem` and `byte_sem`.
    let mut set = JoinSet::new();
    for file in manifest.files.clone() {
        if *cancel.borrow() {
            set.abort_all();
            while set.join_next().await.is_some() {}
            return Ok((PollOutcome::default(), None));
        }
        let Some(f_permit_res) = run_or_cancel(file_sem.clone().acquire_owned(), cancel).await
        else {
            set.abort_all();
            while set.join_next().await.is_some() {}
            return Ok((PollOutcome::default(), None));
        };
        let f_permit =
            f_permit_res.map_err(|_| AwsError::Config("FDR file semaphore closed".into()))?;

        // Reserve compressed download size plus streaming chunk working buffer (2 MiB).
        let needed_kib = file
            .size
            .map(|s| {
                usize::try_from(s)
                    .unwrap_or(usize::MAX)
                    .div_ceil(1024)
                    .saturating_add(DEFAULT_STREAM_CHUNK_BYTES / 1024)
            })
            .unwrap_or(2048)
            .clamp(1, byte_sem_max_kib) as u32;
        let Some(b_permit_res) =
            run_or_cancel(byte_sem.clone().acquire_many_owned(needed_kib), cancel).await
        else {
            set.abort_all();
            while set.join_next().await.is_some() {}
            return Ok((PollOutcome::default(), None));
        };
        let b_permit = b_permit_res
            .map_err(|_| AwsError::Config("FDR byte budget semaphore closed".into()))?;

        let s3 = s3.clone();
        let bucket = manifest.bucket.clone();
        let checksum_mode = cfg.checksum;
        let max_bytes = cfg.max_inflight_bytes;
        let tenant_id = cfg.tenant_id.clone();
        let source_name = cfg.source_name.clone();
        let router = Arc::clone(&router);
        let emitter = emitter.clone();
        let progress = progress.clone();
        let mut file_cancel = cancel.clone();

        set.spawn(async move {
            // Hold both driver-wide file concurrency and inflight-byte permits
            // through download -> SHA-256 verify -> streaming chunked emit.
            let _f_permit = f_permit;
            let _b_permit = b_permit;

            let Some(get_res) =
                run_or_cancel(s3.get_object(&bucket, &file.path, max_bytes), &mut file_cancel)
                    .await
            else {
                return Ok::<(usize, bool), AwsError>((0, true));
            };
            let raw_bytes = get_res?;

            // SHA-256 verification on downloaded object bytes before emitting any events.
            if let Some(expected_raw) = file
                .checksum
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if checksum_mode != FdrChecksumMode::Off {
                    let actual =
                        hex::encode(digest::digest(&digest::SHA256, &raw_bytes).as_ref());
                    if !actual.eq_ignore_ascii_case(expected_raw) {
                        match checksum_mode {
                            FdrChecksumMode::Verify => {
                                return Err(AwsError::ChecksumMismatch {
                                    path: file.path,
                                    expected: expected_raw.to_string(),
                                    actual,
                                });
                            }
                            FdrChecksumMode::Warn => {
                                tracing::warn!(
                                    source = %source_name,
                                    path = %file.path,
                                    expected = %expected_raw,
                                    actual = %actual,
                                    "CrowdStrike FDR SHA-256 checksum mismatch (checksum=warn; continuing)"
                                );
                            }
                            FdrChecksumMode::Off => {}
                        }
                    }
                }
            }

            let mut reader = open_s3_line_chunk_reader(&raw_bytes, &file.path, None, max_bytes)
                .map_err(map_split_error)?;
            let mut emitted_total = 0usize;
            while let Some(lines) = reader
                .next_chunk(DEFAULT_STREAM_CHUNK_LINES, DEFAULT_STREAM_CHUNK_BYTES)
                .map_err(map_split_error)?
            {
                if *file_cancel.borrow() {
                    return Ok((emitted_total, true));
                }
                let mut events = Vec::with_capacity(lines.len());
                for line in lines {
                    let mut ev = PulledEvent::new(line);
                    ev.tenant_id = tenant_id.clone();
                    ev.fields
                        .insert("fdr".into(), serde_json::json!({ "file": file.path }));
                    ev.fields
                        .insert("fdr.file".into(), Value::String(file.path.clone()));
                    ev.fields
                        .insert("bucket".into(), Value::String(bucket.clone()));
                    ev.fields
                        .insert("key".into(), Value::String(file.path.clone()));
                    let routed = router.route(&mut ev);
                    if routed == "unknown" && router.default_source_type() == "unknown" {
                        ev.source_type = Some(FDR_DEFAULT_SOURCE_TYPE.to_string());
                    }
                    events.push(ev);
                }
                let chunk_len = events.len();
                let Some(emit_res) =
                    run_or_cancel(emitter.emit(&events), &mut file_cancel).await
                else {
                    return Ok((emitted_total, true));
                };
                emit_res?;
                emitted_total += chunk_len;
                if let Some(ref p) = progress {
                    p.record_events(chunk_len).await;
                }
            }
            Ok((emitted_total, false))
        });
    }

    let mut total_events = 0usize;
    let mut first_err: Option<AwsError> = None;
    let mut cancelled = false;

    loop {
        let joined_opt = tokio::select! {
            biased;
            _ = wait_for_cancel(cancel) => {
                cancelled = true;
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
            next = set.join_next() => next,
        };
        let Some(joined) = joined_opt else {
            break;
        };
        match joined {
            Ok(Ok((count, was_cancelled))) => {
                total_events += count;
                if was_cancelled {
                    cancelled = true;
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    break;
                }
            }
            Ok(Err(e)) => {
                first_err = Some(e);
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
            Err(join_err) if join_err.is_cancelled() => {
                cancelled = true;
            }
            Err(join_err) => {
                first_err = Some(AwsError::Transport(format!("FDR worker panicked: {join_err}")));
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
        }
    }

    drop(_heartbeat);

    if let Some(err) = first_err {
        return Err(err);
    }
    if cancelled || *cancel.borrow() {
        // Do NOT delete SQS manifest if cancelled before every file finished!
        return Ok((PollOutcome::default(), None));
    }

    // Delete SQS manifest message ONLY after ALL files succeeded and received 200 OK.
    sqs.delete_message(&msg.receipt_handle).await?;
    Ok((
        PollOutcome {
            messages_received: 1,
            messages_deleted: 1,
            events_emitted: total_events,
            ..Default::default()
        },
        manifest_ts,
    ))
}

fn map_split_error(msg: String) -> AwsError {
    if msg.contains("exceeds cap") {
        AwsError::Oversize(msg)
    } else {
        AwsError::Parse(msg)
    }
}

fn str_field<'a>(conn: &'a Value, key: &str) -> Option<&'a str> {
    conn.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn positive_u32(conn: &Value, key: &str, max: u32) -> Option<u32> {
    let n = conn.get(key)?.as_i64()?;
    u32::try_from(n).ok().filter(|&v| v > 0 && v <= max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_s3_event_key_handles_plus_and_percent() {
        assert_eq!(
            decode_s3_event_key("AWSLogs/123/my+folder/file%20name%2B1%3A2.json.gz"),
            "AWSLogs/123/my folder/file name+1:2.json.gz"
        );
    }

    #[test]
    fn parse_s3_notification_direct_sns_and_test_event() {
        // Direct S3 notification (with awsRegion & eventTime)
        let direct = r#"{
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "awsRegion": "eu-west-1",
                "eventTime": "2026-05-01T12:00:00Z",
                "s3": {
                    "bucket": {"name": "prod-logs"},
                    "object": {"key": "logs/my+file%201.json.gz"}
                }
            }]
        }"#;
        let parsed = parse_s3_notification(direct).unwrap();
        assert_eq!(
            parsed,
            S3Notification::Objects(vec![S3ObjectRef {
                bucket: "prod-logs".into(),
                key: "logs/my file 1.json.gz".into(),
                event_name: Some("ObjectCreated:Put".into()),
                region: Some("eu-west-1".into()),
                event_time: Some(
                    DateTime::parse_from_rfc3339("2026-05-01T12:00:00Z")
                        .unwrap()
                        .with_timezone(&Utc)
                ),
            }])
        );

        // SNS-wrapped notification
        let sns = serde_json::json!({
            "Type": "Notification",
            "Message": direct
        })
        .to_string();
        assert_eq!(parse_s3_notification(&sns).unwrap(), parsed);

        // s3:TestEvent (both direct and SNS-wrapped)
        let test_ev = r#"{"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":"prod-logs"}"#;
        assert_eq!(parse_s3_notification(test_ev).unwrap(), S3Notification::TestEvent);
        let sns_test = serde_json::json!({
            "Type": "Notification",
            "Message": test_ev
        })
        .to_string();
        assert_eq!(parse_s3_notification(&sns_test).unwrap(), S3Notification::TestEvent);
    }

    #[test]
    fn fdr_lookup_manifest_detection() {
        let lookup_prefix = FdrManifest {
            bucket: "cs-fdr".into(),
            path_prefix: "cid/fdrv2-aidmaster/2026/01/01".into(),
            files: vec![FdrManifestFile {
                path: "cid/fdrv2-aidmaster/2026/01/01/part-000.gz".into(),
                size: Some(128),
                checksum: None,
            }],
            timestamp: None,
            cid: None,
        };
        assert!(is_fdr_lookup_manifest(&lookup_prefix));
        assert_eq!(fdr_identity_lookup_table(&lookup_prefix), Some("aidmaster"));

        let lookup_managed = FdrManifest {
            bucket: "cs-fdr".into(),
            path_prefix: "cid/managedassets".into(),
            files: vec![],
            timestamp: None,
            cid: None,
        };
        assert!(is_fdr_lookup_manifest(&lookup_managed));
        assert_eq!(
            fdr_identity_lookup_table(&lookup_managed),
            Some("managedassets")
        );

        let lookup_userinfo = FdrManifest {
            bucket: "cs-fdr".into(),
            path_prefix: "cid/fdrv2-userinfo/2026/01/01".into(),
            files: vec![],
            timestamp: None,
            cid: None,
        };
        assert!(is_fdr_lookup_manifest(&lookup_userinfo));
        assert_eq!(fdr_identity_lookup_table(&lookup_userinfo), Some("userinfo"));

        for skipped in ["appinfo", "sensorversion", "osversion", "notmanaged"] {
            let m = FdrManifest {
                bucket: "cs-fdr".into(),
                path_prefix: format!("cid/fdrv2-{skipped}/2026/01/01"),
                files: vec![],
                timestamp: None,
                cid: None,
            };
            assert!(is_fdr_lookup_manifest(&m));
            assert_eq!(fdr_identity_lookup_table(&m), None);
        }

        let events_manifest = FdrManifest {
            bucket: "cs-fdr".into(),
            path_prefix: "cid/data/2026/01/01".into(),
            files: vec![FdrManifestFile {
                path: "cid/data/2026/01/01/part-00000.gz".into(),
                size: Some(1024),
                checksum: Some("abc".into()),
            }],
            timestamp: Some(Value::from(1_700_000_000_000i64)),
            cid: None,
        };
        assert!(!is_fdr_lookup_manifest(&events_manifest));
        assert!(events_manifest.timestamp_utc().is_some());
    }

    #[test]
    fn region_from_queue_url_extracts_standard_aws_region() {
        assert_eq!(
            region_from_queue_url("https://sqs.eu-central-1.amazonaws.com/123456789012/fdr"),
            Some("eu-central-1".to_string())
        );
        assert_eq!(
            region_from_queue_url("https://sqs.cn-north-1.amazonaws.com.cn/123456789012/fdr"),
            Some("cn-north-1".to_string())
        );
        assert_eq!(
            region_from_queue_url("http://127.0.0.1:4566/000000000000/q"),
            None
        );
    }

    #[test]
    fn sqs_receive_xml_parses_message_attributes_string_and_binary() {
        let xml = r#"
        <ReceiveMessageResponse>
          <ReceiveMessageResult>
            <Message>
              <MessageId>m-1</MessageId>
              <ReceiptHandle>rh-1</ReceiptHandle>
              <Body>{"hello":"world"}</Body>
              <Attribute><Name>SentTimestamp</Name><Value>1700000000000</Value></Attribute>
              <MessageAttribute>
                <Name>source_type</Name>
                <Value>
                  <DataType>String</DataType>
                  <StringValue>aws_guardduty</StringValue>
                </Value>
              </MessageAttribute>
              <MessageAttribute>
                <Name>raw_tag</Name>
                <Value>
                  <DataType>Binary</DataType>
                  <BinaryValue>YmluLWRhdGE=</BinaryValue>
                </Value>
              </MessageAttribute>
            </Message>
          </ReceiveMessageResult>
        </ReceiveMessageResponse>"#;
        let msgs = parse_sqs_receive_response(xml).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].sent_timestamp_ms, Some(1_700_000_000_000));
        assert_eq!(
            msgs[0].message_attributes.get("source_type").map(String::as_str),
            Some("aws_guardduty")
        );
        assert_eq!(
            msgs[0].message_attributes.get("raw_tag").map(String::as_str),
            Some("YmluLWRhdGE=")
        );
    }

    #[test]
    fn encode_s3_key_preserves_leading_slash_and_china_partition_urls() {
        assert_eq!(encode_s3_key_path("/foo/bar baz.gz"), "/foo/bar%20baz.gz");
        assert_eq!(encode_s3_key_path("foo/bar.gz"), "foo/bar.gz");

        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "cn-north-1",
                "cn-s3",
            ),
        )
        .unwrap();
        let s3 = S3Client::new("cn-north-1", None, creds, false).unwrap();
        assert_eq!(
            s3.object_url("my-bucket", "/leading/file.gz").unwrap().as_str(),
            "https://my-bucket.s3.cn-north-1.amazonaws.com.cn//leading/file.gz"
        );
        assert_eq!(
            s3.object_url_in_region("my.dotted.bucket", "a.gz", Some("cn-northwest-1"))
                .unwrap()
                .as_str(),
            "https://s3.cn-northwest-1.amazonaws.com.cn/my.dotted.bucket/a.gz"
        );
    }

    #[tokio::test]
    async fn d7_streaming_s3_byte_offset_resume_avoids_prefix_reingestion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use flate2::write::GzEncoder;
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        // Build a 1,200-line uncompressed NDJSON object (> streaming_threshold_bytes=4096) AND a
        // 1,100-line gzipped NDJSON object so both streaming modes span multiple 500-line HEC batches!
        let mut plain_body = Vec::new();
        for i in 0..1_200usize {
            plain_body.extend_from_slice(
                format!("{{\"seq\":{i},\"pad\":\"{}\"}}\n", "x".repeat(40)).as_bytes(),
            );
        }
        let plain_bytes = Arc::new(plain_body);

        let mut gz_enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        for i in 0..1_100usize {
            gz_enc
                .write_all(format!("{{\"gseq\":{i},\"pad\":\"{}\"}}\n", "y".repeat(40)).as_bytes())
                .unwrap();
        }
        let gz_bytes = Arc::new(gz_enc.finish().unwrap());

        struct MockState {
            plain: Arc<Vec<u8>>,
            gz: Arc<Vec<u8>>,
            s3_ranges: std::sync::Mutex<Vec<(String, Option<String>)>>,
            sqs_deleted: std::sync::Mutex<Vec<String>>,
            sqs_queue: std::sync::Mutex<Vec<(String, String, String)>>,
            hec_received: std::sync::Mutex<Vec<Value>>,
            hec_fail_on_call: AtomicUsize,
            hec_calls: AtomicUsize,
        }

        let plain_notif = serde_json::json!({
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "s3": {
                    "bucket": { "name": "huge-bucket" },
                    "object": { "key": "logs/huge.ndjson" }
                }
            }]
        })
        .to_string();
        let gz_notif = serde_json::json!({
            "Records": [{
                "eventName": "ObjectCreated:Put",
                "s3": {
                    "bucket": { "name": "huge-bucket" },
                    "object": { "key": "logs/huge.ndjson.gz" }
                }
            }]
        })
        .to_string();

        let state = Arc::new(MockState {
            plain: plain_bytes,
            gz: gz_bytes,
            s3_ranges: std::sync::Mutex::new(Vec::new()),
            sqs_deleted: std::sync::Mutex::new(Vec::new()),
            sqs_queue: std::sync::Mutex::new(vec![(
                "m-plain".into(),
                "rh-plain".into(),
                plain_notif,
            )]),
            hec_received: std::sync::Mutex::new(Vec::new()),
            // Fail the 2nd HEC batch with 503 to force mid-object retry!
            hec_fail_on_call: AtomicUsize::new(2),
            hec_calls: AtomicUsize::new(0),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((io, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(io),
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let range_hdr = req
                                        .headers()
                                        .get("range")
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_string);
                                    let body_bytes = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .unwrap()
                                        .to_bytes();

                                    if path.starts_with("/services/collector") {
                                        let call_no = st.hec_calls.fetch_add(1, Ordering::SeqCst) + 1;
                                        if call_no == st.hec_fail_on_call.load(Ordering::SeqCst) {
                                            return Ok::<_, std::convert::Infallible>(
                                                hyper::Response::builder()
                                                    .status(503)
                                                    .body(Full::new(bytes::Bytes::from_static(
                                                        b"{\"text\":\"busy\",\"code\":9}",
                                                    )))
                                                    .unwrap(),
                                            );
                                        }
                                        let text = String::from_utf8_lossy(&body_bytes);
                                        let mut guard = st.hec_received.lock().unwrap();
                                        for line in text.lines().filter(|l| !l.trim().is_empty()) {
                                            if let Ok(v) = serde_json::from_str::<Value>(line) {
                                                guard.push(v);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"{\"text\":\"Success\",\"code\":0}",
                                            )))
                                            .unwrap());
                                    }

                                    if path.contains("/queue") {
                                        let form = String::from_utf8_lossy(&body_bytes);
                                        if form.contains("Action=ReceiveMessage") {
                                            let msgs = st.sqs_queue.lock().unwrap().clone();
                                            let mut xml = String::from("<ReceiveMessageResponse><ReceiveMessageResult>");
                                            for (id, rh, body) in msgs {
                                                let esc = body
                                                    .replace('&', "&amp;")
                                                    .replace('<', "&lt;")
                                                    .replace('>', "&gt;");
                                                xml.push_str(&format!(
                                                    "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{esc}</Body></Message>"
                                                ));
                                            }
                                            xml.push_str("</ReceiveMessageResult></ReceiveMessageResponse>");
                                            return Ok(hyper::Response::builder()
                                                .status(200)
                                                .body(Full::new(bytes::Bytes::from(xml)))
                                                .unwrap());
                                        }
                                        if form.contains("Action=DeleteMessage") {
                                            for pair in form.split('&') {
                                                if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                    let dec = percent_decode_str(rh).decode_utf8_lossy().into_owned();
                                                    st.sqs_deleted.lock().unwrap().push(dec.clone());
                                                    st.sqs_queue.lock().unwrap().retain(|(_, r, _)| r != &dec);
                                                }
                                            }
                                            return Ok(hyper::Response::builder()
                                                .status(200)
                                                .body(Full::new(bytes::Bytes::from_static(
                                                    b"<DeleteMessageResponse/>",
                                                )))
                                                .unwrap());
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<ChangeMessageVisibilityResponse/>",
                                            )))
                                            .unwrap());
                                    }

                                    // S3 object GET with HTTP Range support (206 Partial Content).
                                    st.s3_ranges
                                        .lock()
                                        .unwrap()
                                        .push((path.clone(), range_hdr.clone()));
                                    let data = if path.ends_with(".gz") {
                                        &st.gz
                                    } else {
                                        &st.plain
                                    };
                                    if let Some(r) = range_hdr.as_deref().and_then(|s| s.strip_prefix("bytes=")) {
                                        let (start_s, end_s) = r.split_once('-').unwrap_or((r, ""));
                                        let start = start_s.parse::<usize>().unwrap_or(0);
                                        if start >= data.len() {
                                            return Ok(hyper::Response::builder()
                                                .status(416)
                                                .body(Full::new(bytes::Bytes::new()))
                                                .unwrap());
                                        }
                                        let end = end_s
                                            .parse::<usize>()
                                            .ok()
                                            .map(|e| e.min(data.len() - 1))
                                            .unwrap_or(data.len() - 1);
                                        let slice = data[start..=end].to_vec();
                                        let cr = format!("bytes {start}-{end}/{}", data.len());
                                        return Ok(hyper::Response::builder()
                                            .status(206)
                                            .header("Content-Range", cr)
                                            .header("Content-Length", slice.len())
                                            .body(Full::new(bytes::Bytes::from(slice)))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .header("Content-Length", data.len())
                                        .body(Full::new(bytes::Bytes::copy_from_slice(data)))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-east-1",
                "s3-resume-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = AwsS3Config::from_connection_config(
            "s3-resume-test",
            &serde_json::json!({
                "sqs_queue_url": format!("{base}/111/queue"),
                "region": "us-east-1",
                "endpoint": base,
                "poll_secs": 1,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests()
        .with_streaming_threshold_bytes(4 * 1024)
        .with_streaming_chunk_bytes(4 * 1024);

        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("tok"),
                "aws_s3",
            ),
        )
        .unwrap();
        let checkpoints = Arc::new(crate::kafka_pull::MemoryCheckpointStore::new());
        let source_id = Uuid::new_v4();
        let driver = AwsS3Driver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("aws_s3_stream".into())),
            emitter,
        )
        .unwrap()
        .with_checkpoint_store(source_id, checkpoints.clone());

        // 1. Poll 1: emits first 500 lines (batch 1), persists exact byte offset, then fails on batch 2 (503)!
        let out1 = driver.poll_once().await.unwrap();
        assert!(out1.backpressured);
        assert_eq!(out1.messages_deleted, 0);
        assert_eq!(state.hec_received.lock().unwrap().len(), 500);

        let cursor_key = s3_object_cursor_key("huge-bucket", "logs/huge.ndjson");
        let saved_off = checkpoints
            .load_offset(source_id, &cursor_key)
            .await
            .unwrap()
            .expect("byte offset cursor must be persisted after batch 1");
        assert!(saved_off > 0, "persisted byte offset must be > 0");

        // 2. Poll 2: retries using HTTP `Range: bytes=<saved_off>-`, emits ONLY remaining 700 lines!
        let out2 = driver.poll_once().await.unwrap();
        assert!(!out2.backpressured);
        assert_eq!(out2.messages_deleted, 1);
        assert_eq!(out2.events_emitted, 700);
        assert_eq!(state.hec_received.lock().unwrap().len(), 1_200);
        // Verify S3 received `Range: bytes=<saved_off>-` on retry!
        {
            let ranges = state.s3_ranges.lock().unwrap();
            assert_eq!(ranges.len(), 2);
            assert_eq!(ranges[0].1, None);
            assert_eq!(ranges[1].1.as_deref(), Some(format!("bytes={saved_off}-").as_str()));
        }
        // Verify every sequence 0..1200 appeared EXACTLY ONCE (zero duplicates, zero drops!).
        {
            let evs = state.hec_received.lock().unwrap();
            let mut seqs: Vec<usize> = evs
                .iter()
                .map(|v| {
                    let raw = v["event"].as_str().unwrap();
                    let parsed: Value = serde_json::from_str(raw).unwrap();
                    parsed["seq"].as_u64().unwrap() as usize
                })
                .collect();
            seqs.sort_unstable();
            assert_eq!(seqs, (0..1_200).collect::<Vec<_>>());
        }

        // 3. Gzip streaming resume test: enqueue gzipped object, fail batch 2, verify zero prefix re-emission!
        state.hec_received.lock().unwrap().clear();
        state.hec_calls.store(0, Ordering::SeqCst);
        state.hec_fail_on_call.store(2, Ordering::SeqCst);
        state
            .sqs_queue
            .lock()
            .unwrap()
            .push(("m-gz".into(), "rh-gz".into(), gz_notif));

        let gz_out1 = driver.poll_once().await.unwrap();
        assert!(gz_out1.backpressured);
        assert_eq!(gz_out1.messages_deleted, 0);
        assert_eq!(state.hec_received.lock().unwrap().len(), 500);

        let gz_out2 = driver.poll_once().await.unwrap();
        assert!(!gz_out2.backpressured);
        assert_eq!(gz_out2.messages_deleted, 1);
        assert_eq!(gz_out2.events_emitted, 600);
        assert_eq!(state.hec_received.lock().unwrap().len(), 1_100);
        {
            let evs = state.hec_received.lock().unwrap();
            let mut seqs: Vec<usize> = evs
                .iter()
                .map(|v| {
                    let raw = v["event"].as_str().unwrap();
                    let parsed: Value = serde_json::from_str(raw).unwrap();
                    parsed["gseq"].as_u64().unwrap() as usize
                })
                .collect();
            seqs.sort_unstable();
            assert_eq!(seqs, (0..1_100).collect::<Vec<_>>());
        }

        srv.abort();
    }

    #[tokio::test]
    async fn s3_poison_notification_hits_dead_letter_cap_and_deletes_receipt() {
        use http_body_util::{BodyExt, Full};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        struct MockSqs {
            queue: Mutex<Vec<(String, String, String)>>,
            deleted: Mutex<Vec<String>>,
        }

        let state = Arc::new(MockSqs {
            queue: Mutex::new(vec![(
                "poison-msg-1".into(),
                "rh-poison-1".into(),
                "{{{not valid s3 notification json".into(),
            )]),
            deleted: Mutex::new(Vec::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = state.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st_srv.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = st.clone();
                                async move {
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let form = String::from_utf8_lossy(&body_bytes);
                                    if form.contains("Action=ReceiveMessage") {
                                        let msgs = st.queue.lock().unwrap().clone();
                                        let mut xml = String::from(
                                            "<ReceiveMessageResponse><ReceiveMessageResult>",
                                        );
                                        for (id, rh, body) in msgs {
                                            xml.push_str(&format!(
                                                "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{body}</Body></Message>"
                                            ));
                                        }
                                        xml.push_str(
                                            "</ReceiveMessageResult></ReceiveMessageResponse>",
                                        );
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(200)
                                                .body(Full::new(bytes::Bytes::from(xml)))
                                                .unwrap(),
                                        );
                                    }
                                    if form.contains("Action=DeleteMessage") {
                                        for pair in form.split('&') {
                                            if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                let dec = percent_decode_str(rh)
                                                    .decode_utf8_lossy()
                                                    .into_owned();
                                                st.deleted.lock().unwrap().push(dec.clone());
                                                st.queue
                                                    .lock()
                                                    .unwrap()
                                                    .retain(|(_, r, _)| r != &dec);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<DeleteMessageResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(b"<ok/>")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-east-1",
                "s3-poison-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = AwsS3Config::from_connection_config(
            "s3-poison-test",
            &serde_json::json!({
                "sqs_queue_url": format!("{base}/111/queue"),
                "region": "us-east-1",
                "endpoint": base,
                "poll_secs": 1,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("tok"),
                "aws_s3",
            ),
        )
        .unwrap();
        let driver = AwsS3Driver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("aws_s3_poison".into())),
            emitter,
        )
        .unwrap()
        .with_poison_max_attempts(3);

        // Attempts 1 & 2: fail parse, kept on queue (not yet dead-lettered).
        let o1 = driver.poll_once().await.unwrap();
        assert_eq!(o1.messages_deleted, 0);
        assert!(state.deleted.lock().unwrap().is_empty());

        let o2 = driver.poll_once().await.unwrap();
        assert_eq!(o2.messages_deleted, 0);
        assert!(state.deleted.lock().unwrap().is_empty());

        // Attempt 3: hits dead-letter cap -> receipt deleted cleanly so it never retries forever.
        let o3 = driver.poll_once().await.unwrap();
        assert_eq!(o3.messages_deleted, 1);
        assert_eq!(state.deleted.lock().unwrap().as_slice(), &["rh-poison-1"]);
        assert!(state.queue.lock().unwrap().is_empty());

        srv.abort();
    }

    #[test]
    fn aws_auth_status_ignores_sts_5xx_429_and_transport_errors() {
        assert_eq!(
            aws_auth_status(&AwsError::Auth(AwsAuthError::StsHttp {
                status: 503,
                detail: "ServiceUnavailable".into()
            })),
            None
        );
        assert_eq!(
            aws_auth_status(&AwsError::Auth(AwsAuthError::StsHttp {
                status: 429,
                detail: "Throttling".into()
            })),
            None
        );
        assert_eq!(
            aws_auth_status(&AwsError::Auth(AwsAuthError::Transport(
                "connection reset".into()
            ))),
            None
        );
        assert_eq!(
            aws_auth_status(&AwsError::Auth(AwsAuthError::StsHttp {
                status: 403,
                detail: "AccessDenied".into()
            })),
            Some(403)
        );
        assert_eq!(
            aws_auth_status(&AwsError::Auth(AwsAuthError::StsHttp {
                status: 400,
                detail: "ExpiredToken: token expired".into()
            })),
            Some(401)
        );
        assert!(is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 400,
                detail: "invalid json".into()
            }
        )));
        assert!(is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 413,
                detail: "payload too large".into()
            }
        )));
        assert!(is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 422,
                detail: "unprocessable entity".into()
            }
        )));
        // Infrastructure / routing / timeout codes MUST NEVER be treated as poison pills!
        assert!(!is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 404,
                detail: "load balancer 404".into()
            }
        )));
        assert!(!is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 408,
                detail: "request timeout".into()
            }
        )));
        assert!(!is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Rejected {
                status: 302,
                detail: "redirect".into()
            }
        )));
        assert!(!is_deterministic_aws_poison(&AwsError::Emit(
            EmitError::Backpressure {
                status: 503,
                retry_after: None,
            }
        )));
    }

    #[tokio::test]
    async fn s3_multi_object_notification_preserves_healthy_sibling_when_one_object_is_poison() {
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct MultiState {
            queue: std::sync::Mutex<Vec<(String, String, String)>>,
            deleted: std::sync::Mutex<Vec<String>>,
            emitted_bodies: std::sync::Mutex<Vec<String>>,
        }

        // Order `[good_1, bad, good_2]` tests BOTH:
        // - `good_1` BEFORE `bad` is emitted EXACTLY ONCE across retries (never duplicated 3x), and
        // - `good_2` AFTER `bad` is preserved and emitted EXACTLY ONCE once `bad` hits dead-letter cap.
        let notification = serde_json::json!({
            "Records": [
                {
                    "eventName": "ObjectCreated:Put",
                    "s3": {
                        "bucket": { "name": "test-bucket" },
                        "object": { "key": "logs/good_1.ndjson" }
                    }
                },
                {
                    "eventName": "ObjectCreated:Put",
                    "s3": {
                        "bucket": { "name": "test-bucket" },
                        "object": { "key": "logs/bad.json.gz" }
                    }
                },
                {
                    "eventName": "ObjectCreated:Put",
                    "s3": {
                        "bucket": { "name": "test-bucket" },
                        "object": { "key": "logs/good_2.ndjson" }
                    }
                }
            ]
        })
        .to_string();

        let state = Arc::new(MultiState::default());
        state.queue.lock().unwrap().push((
            "msg-multi-1".to_string(),
            "rh-multi-1".to_string(),
            notification,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                                    if method == hyper::Method::GET && path.ends_with("good_1.ndjson") {
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(200)
                                                .body(Full::new(bytes::Bytes::from_static(
                                                    b"{\"event\":\"sibling_before_poison\"}\n",
                                                )))
                                                .unwrap(),
                                        );
                                    }
                                    if method == hyper::Method::GET && path.ends_with("bad.json.gz") {
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"NOT_A_VALID_GZIP_STREAM",
                                            )))
                                            .unwrap());
                                    }
                                    if method == hyper::Method::GET && path.ends_with("good_2.ndjson") {
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"{\"event\":\"sibling_after_poison\"}\n",
                                            )))
                                            .unwrap());
                                    }
                                    if path.contains("/services/collector/event") {
                                        st.emitted_bodies.lock().unwrap().push(body_str);
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"{\"text\":\"Success\",\"code\":0}",
                                            )))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=ReceiveMessage") {
                                        let msgs = st.queue.lock().unwrap().clone();
                                        let mut xml = String::from(
                                            "<ReceiveMessageResponse><ReceiveMessageResult>",
                                        );
                                        for (id, rh, b) in msgs {
                                            let esc = b
                                                .replace('&', "&amp;")
                                                .replace('<', "&lt;")
                                                .replace('>', "&gt;")
                                                .replace('"', "&quot;");
                                            xml.push_str(&format!(
                                                "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{esc}</Body></Message>"
                                            ));
                                        }
                                        xml.push_str(
                                            "</ReceiveMessageResult></ReceiveMessageResponse>",
                                        );
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(xml)))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=DeleteMessage") {
                                        for pair in body_str.split('&') {
                                            if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                let dec = percent_decode_str(rh)
                                                    .decode_utf8_lossy()
                                                    .into_owned();
                                                st.deleted.lock().unwrap().push(dec.clone());
                                                st.queue
                                                    .lock()
                                                    .unwrap()
                                                    .retain(|(_, r, _)| r != &dec);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<DeleteMessageResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(b"<ok/>")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-east-1",
                "s3-multi-poison",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = AwsS3Config::from_connection_config(
            "s3-multi-poison",
            &serde_json::json!({
                "sqs_queue_url": format!("{base}/111/queue"),
                "region": "us-east-1",
                "endpoint": base,
                "poll_secs": 1,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("tok"),
                "aws_s3",
            ),
        )
        .unwrap();
        let driver = AwsS3Driver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("aws_s3_multi".into())),
            emitter,
        )
        .unwrap()
        .with_poison_max_attempts(3);

        // Attempt 1: good_1 emitted once; bad fails (1/3) -> receipt retained.
        let o1 = driver.poll_once().await.unwrap();
        assert_eq!(o1.messages_deleted, 0);
        assert!(state.deleted.lock().unwrap().is_empty());

        // Attempt 2: good_1 skipped (no duplication!); bad fails (2/3) -> receipt retained.
        let o2 = driver.poll_once().await.unwrap();
        assert_eq!(o2.messages_deleted, 0);
        assert!(state.deleted.lock().unwrap().is_empty());

        // Attempt 3: good_1 skipped; bad hits dead-letter cap (3/3) and is skipped;
        // good_2 is ingested once AND the SQS receipt is deleted cleanly!
        let o3 = driver.poll_once().await.unwrap();
        assert_eq!(o3.messages_deleted, 1);
        assert_eq!(o3.events_emitted, 1);
        assert_eq!(state.deleted.lock().unwrap().as_slice(), &["rh-multi-1"]);
        let bodies = state.emitted_bodies.lock().unwrap();
        let before_count = bodies
            .iter()
            .filter(|b| b.contains("sibling_before_poison"))
            .count();
        let after_count = bodies
            .iter()
            .filter(|b| b.contains("sibling_after_poison"))
            .count();
        assert_eq!(
            before_count, 1,
            "good_1 before poison sibling must be emitted EXACTLY ONCE (zero retry duplication)"
        );
        assert_eq!(
            after_count, 1,
            "good_2 after poison sibling must be emitted EXACTLY ONCE once poison hits cap"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn sqs_driver_dead_letters_deterministic_hec_rejected_message_at_cap() {
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct SqsState {
            queue: std::sync::Mutex<Vec<(String, String, String)>>,
            deleted: std::sync::Mutex<Vec<String>>,
        }

        let state = Arc::new(SqsState::default());
        state.queue.lock().unwrap().push((
            "msg-sqs-poison".to_string(),
            "rh-sqs-poison".to_string(),
            "oversized-unparseable-payload".to_string(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                                    if path.contains("/services/collector/event") {
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(400)
                                                .body(Full::new(bytes::Bytes::from_static(
                                                    b"{\"text\":\"Invalid data format\",\"code\":6}",
                                                )))
                                                .unwrap(),
                                        );
                                    }
                                    if body_str.contains("Action=ReceiveMessage") {
                                        let msgs = st.queue.lock().unwrap().clone();
                                        let mut xml = String::from(
                                            "<ReceiveMessageResponse><ReceiveMessageResult>",
                                        );
                                        for (id, rh, b) in msgs {
                                            xml.push_str(&format!(
                                                "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{b}</Body></Message>"
                                            ));
                                        }
                                        xml.push_str(
                                            "</ReceiveMessageResult></ReceiveMessageResponse>",
                                        );
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(xml)))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=DeleteMessage") {
                                        for pair in body_str.split('&') {
                                            if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                let dec = percent_decode_str(rh)
                                                    .decode_utf8_lossy()
                                                    .into_owned();
                                                st.deleted.lock().unwrap().push(dec.clone());
                                                st.queue
                                                    .lock()
                                                    .unwrap()
                                                    .retain(|(_, r, _)| r != &dec);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<DeleteMessageResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(b"<ok/>")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-east-1",
                "sqs-poison-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = AwsSqsConfig::from_connection_config(
            "sqs-poison-test",
            &serde_json::json!({
                "queue_url": format!("{base}/111/queue"),
                "region": "us-east-1",
                "endpoint": base,
                "poll_secs": 1,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("tok"),
                "aws_sqs",
            ),
        )
        .unwrap();
        let driver = AwsSqsDriver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("aws_sqs_poison".into())),
            emitter,
        )
        .unwrap()
        .with_poison_max_attempts(2);

        let o1 = driver.poll_once().await.unwrap();
        assert_eq!(o1.messages_deleted, 0);
        assert!(state.deleted.lock().unwrap().is_empty());

        let o2 = driver.poll_once().await.unwrap();
        assert_eq!(o2.messages_deleted, 1);
        assert_eq!(o2.messages_skipped, 1);
        assert_eq!(state.deleted.lock().unwrap().as_slice(), &["rh-sqs-poison"]);

        srv.abort();
    }

    #[tokio::test]
    async fn sqs_driver_never_deletes_healthy_message_on_404_routing_error() {
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct Sqs404State {
            queue: std::sync::Mutex<Vec<(String, String, String)>>,
            deleted: std::sync::Mutex<Vec<String>>,
        }

        let state = Arc::new(Sqs404State::default());
        state.queue.lock().unwrap().push((
            "msg-sqs-404".to_string(),
            "rh-sqs-404".to_string(),
            "{\"event\":\"healthy_event\"}".to_string(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                                    if path.contains("/services/collector/event") {
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(404)
                                                .body(Full::new(bytes::Bytes::from_static(
                                                    b"not found",
                                                )))
                                                .unwrap(),
                                        );
                                    }
                                    if body_str.contains("Action=ReceiveMessage") {
                                        let msgs = st.queue.lock().unwrap().clone();
                                        let mut xml = String::from(
                                            "<ReceiveMessageResponse><ReceiveMessageResult>",
                                        );
                                        for (id, rh, b) in msgs {
                                            xml.push_str(&format!(
                                                "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{b}</Body></Message>"
                                            ));
                                        }
                                        xml.push_str(
                                            "</ReceiveMessageResult></ReceiveMessageResponse>",
                                        );
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(xml)))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=DeleteMessage") {
                                        st.deleted.lock().unwrap().push(body_str);
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<DeleteMessageResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(b"<ok/>")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-east-1",
                "sqs-404-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = AwsSqsConfig::from_connection_config(
            "sqs-404-test",
            &serde_json::json!({
                "queue_url": format!("{base}/111/queue"),
                "region": "us-east-1",
                "endpoint": base,
                "poll_secs": 1,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("tok"),
                "aws_sqs",
            ),
        )
        .unwrap();
        let driver = AwsSqsDriver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("aws_sqs_404".into())),
            emitter,
        )
        .unwrap()
        .with_poison_max_attempts(2);

        // Even after 5 consecutive HTTP 404 responses (exceeding poison_max_attempts=2),
        // the healthy queued SQS message MUST NEVER be deleted!
        for _ in 0..5 {
            let out = driver.poll_once().await.unwrap();
            assert_eq!(out.messages_deleted, 0);
            assert!(
                state.deleted.lock().unwrap().is_empty(),
                "HTTP 404 load-balancer/routing error must NEVER dead-letter/delete queued SQS messages"
            );
        }

        srv.abort();
    }

    #[test]
    fn fdr_lookup_endpoint_and_token_resolution_precedence() {
        use std::collections::HashMap;

        let empty: HashMap<&str, &str> = HashMap::new();
        assert_eq!(
            resolve_fdr_lookups_endpoint_from(&|k| empty.get(k).map(|v| (*v).to_string())),
            None
        );

        let multi = HashMap::from([
            (
                "NANO_OCSF_INGEST_URLS",
                "http://nano-spool-1:18080/services/collector/event,http://nano-spool-2:18080",
            ),
            ("NANO_OCSF_URL", "http://legacy:18080"),
            ("NANO_FDR_LOOKUPS_TOKEN", "narrow-tok"),
            ("NANO_INTERNAL_CONTROL_TOKEN", "ctrl-tok"),
        ]);
        assert_eq!(
            resolve_fdr_lookups_endpoint_from(&|k| multi.get(k).map(|v| (*v).to_string())),
            Some((
                "http://nano-spool-1:18080/internal/entity-directory/fdr-lookups".to_string(),
                "narrow-tok".to_string(),
            ))
        );

        // R2-3: Unset or empty NANO_FDR_LOOKUPS_TOKEN returns None (even when URL or
        // NANO_INTERNAL_CONTROL_TOKEN is present) so lookups skip before S3 download.
        let url_without_token = HashMap::from([("NANO_OCSF_URL", "https://spool.local:18080/")]);
        assert_eq!(
            resolve_fdr_lookups_endpoint_from(&|k| url_without_token.get(k).map(|v| (*v).to_string())),
            None
        );
        let url_with_blank_token = HashMap::from([
            ("NANO_OCSF_URL", "https://spool.local:18080/"),
            ("NANO_FDR_LOOKUPS_TOKEN", "   "),
        ]);
        assert_eq!(
            resolve_fdr_lookups_endpoint_from(&|k| url_with_blank_token.get(k).map(|v| (*v).to_string())),
            None
        );
        let ctrl_only = HashMap::from([
            ("NANO_OCSF_URL", "https://spool.local:18080/"),
            ("NANO_INTERNAL_CONTROL_TOKEN", "ctrl-only"),
        ]);
        assert_eq!(
            resolve_fdr_lookups_endpoint_from(&|k| ctrl_only.get(k).map(|v| (*v).to_string())),
            None
        );

        assert_eq!(
            classify_fdr_lookup_error(&AwsError::Http {
                status: 401,
                detail: "unauth".into(),
            }),
            FdrLookupErrorDisposition::AuthFailureRetry { status: 401 }
        );
        assert_eq!(
            classify_fdr_lookup_error(&AwsError::Http {
                status: 403,
                detail: "forbidden".into(),
            }),
            FdrLookupErrorDisposition::AuthFailureRetry { status: 403 }
        );
        for st in [400u16, 413, 422] {
            assert_eq!(
                classify_fdr_lookup_error(&AwsError::Http {
                    status: st,
                    detail: "bad".into(),
                }),
                FdrLookupErrorDisposition::Poison
            );
        }
        assert_eq!(
            classify_fdr_lookup_error(&AwsError::Throttled { status: 429 }),
            FdrLookupErrorDisposition::TransientRetry
        );
        assert_eq!(
            classify_fdr_lookup_error(&AwsError::Transport("timeout".into())),
            FdrLookupErrorDisposition::TransientRetry
        );
    }

    #[test]
    fn fdr_lookup_retry_visibility_backoff_selection_and_clamping() {
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::AuthFailureRetry { status: 401 },
                300,
                0,
            ),
            Some(FDR_LOOKUP_AUTH_FAILURE_VISIBILITY_BACKOFF_SECS)
        );
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::AuthFailureRetry { status: 403 },
                300,
                0,
            ),
            Some(1_800)
        );
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::TransientRetry,
                300,
                0,
            ),
            Some(FDR_LOOKUP_TRANSIENT_VISIBILITY_BACKOFF_SECS)
        );
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(FdrLookupErrorDisposition::Poison, 300, 0),
            None
        );
        // Never shorten an operator-configured visibility timeout larger than the backoff floor.
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::TransientRetry,
                3_600,
                0,
            ),
            Some(3_600)
        );
        // P3-9: Clamp against remaining SQS 12h total message visibility budget (43200s - 60s margin).
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::AuthFailureRetry { status: 401 },
                99_999,
                0,
            ),
            Some(MAX_SQS_VISIBILITY_SECS - 60)
        );
        // Long-held message (11h48m20s elapsed): remaining = 43200 - (42500 + 60) = 640s.
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::AuthFailureRetry { status: 401 },
                300,
                42_500,
            ),
            Some(640)
        );
        // Near-exhausted budget (remaining = 10s > 0): floor at 30s (43130 + 30 = 43160 <= 43200).
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::TransientRetry,
                300,
                43_130,
            ),
            Some(30)
        );
        // Exhausted 12h visibility budget returns None so caller skips ChangeMessageVisibility.
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::AuthFailureRetry { status: 401 },
                300,
                43_140,
            ),
            None
        );
        assert_eq!(
            fdr_lookup_retry_visibility_timeout_secs(
                FdrLookupErrorDisposition::TransientRetry,
                300,
                50_000,
            ),
            None
        );
    }

    #[tokio::test]
    async fn fdr_lookup_poison_401_cutoff_and_telemetry_cursor_isolation() {
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct FdrMockState {
            queue: std::sync::Mutex<Vec<(String, String, String)>>,
            deleted: std::sync::Mutex<Vec<String>>,
            visibility_changes: std::sync::Mutex<Vec<(String, u32)>>,
            s3_objects: std::sync::Mutex<HashMap<String, Vec<u8>>>,
            s3_get_paths: std::sync::Mutex<Vec<String>>,
            lookup_status: AtomicU16,
            lookup_posts: AtomicUsize,
            lookup_seen_token: std::sync::Mutex<Option<String>>,
        }

        let state = Arc::new(FdrMockState::default());
        state.lookup_status.store(422, Ordering::SeqCst);

        let gzip_bytes = |s: &str| -> Vec<u8> {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(s.as_bytes()).unwrap();
            enc.finish().unwrap()
        };
        let lookup_gz = gzip_bytes("{\"aid\":\"a1\",\"ComputerName\":\"H1\",\"LocalAddressIP4\":\"10.0.0.1\"}\n");
        let events_gz = gzip_bytes("{\"event_simpleName\":\"ProcessRollup2\",\"aid\":\"a1\"}\n");
        {
            let mut objs = state.s3_objects.lock().unwrap();
            objs.insert("cid/fdrv2-aidmaster/old/part-0.gz".into(), lookup_gz.clone());
            objs.insert("cid/fdrv2-aidmaster/new/part-0.gz".into(), lookup_gz.clone());
            objs.insert("cid/fdrv2-aidmaster/auth/part-0.gz".into(), lookup_gz);
            objs.insert("cid/data/2026/part-0.gz".into(), events_gz);
        }

        let cutoff_ts = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let old_ts_ms = (cutoff_ts - chrono::Duration::hours(2)).timestamp_millis();
        let new_ts_ms = (cutoff_ts + chrono::Duration::hours(1)).timestamp_millis();

        let mk_manifest = |prefix: &str, path: &str, ts_ms: i64| -> String {
            serde_json::json!({
                "bucket": "cs-fdr",
                "pathPrefix": prefix,
                "timestamp": ts_ms,
                "files": [{ "path": path, "size": 64 }]
            })
            .to_string()
        };
        let escape_xml = |s: &str| -> String {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        };

        // Enqueue: (1) old telemetry manifest before moving cursor, (2) poison lookup manifest (422),
        // and (3) healthy sibling telemetry manifest in the SAME poll!
        {
            let mut q = state.queue.lock().unwrap();
            q.push((
                "msg-old-telemetry".into(),
                "rh-old-telemetry".into(),
                mk_manifest("cid/data/2026/old", "cid/data/2026/old/part-0.gz", old_ts_ms),
            ));
            q.push((
                "msg-poison-lookup".into(),
                "rh-poison-lookup".into(),
                mk_manifest("cid/fdrv2-aidmaster/new", "cid/fdrv2-aidmaster/new/part-0.gz", new_ts_ms),
            ));
            q.push((
                "msg-telemetry".into(),
                "rh-telemetry".into(),
                mk_manifest("cid/data/2026", "cid/data/2026/part-0.gz", new_ts_ms),
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_string();
                                    let tok_hdr = req
                                        .headers()
                                        .get("X-Nano-Internal-Token")
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_string);
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                                    if path == "/internal/entity-directory/fdr-lookups" {
                                        st.lookup_posts.fetch_add(1, Ordering::SeqCst);
                                        *st.lookup_seen_token.lock().unwrap() = tok_hdr;
                                        let code = st.lookup_status.load(Ordering::SeqCst);
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(code)
                                                .body(Full::new(bytes::Bytes::from_static(b"{}")))
                                                .unwrap(),
                                        );
                                    }
                                    if path.contains("/services/collector/event") {
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"{\"text\":\"Success\",\"code\":0}",
                                            )))
                                            .unwrap());
                                    }
                                    if method == hyper::Method::GET {
                                        let key = path
                                            .trim_start_matches('/')
                                            .strip_prefix("cs-fdr/")
                                            .unwrap_or(path.trim_start_matches('/'))
                                            .to_string();
                                        st.s3_get_paths.lock().unwrap().push(key.clone());
                                        let data = st
                                            .s3_objects
                                            .lock()
                                            .unwrap()
                                            .get(&key)
                                            .cloned()
                                            .unwrap_or_default();
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(data)))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=ReceiveMessage") {
                                        let msgs = st.queue.lock().unwrap().clone();
                                        let mut xml = String::from(
                                            "<ReceiveMessageResponse><ReceiveMessageResult>",
                                        );
                                        for (id, rh, b) in msgs {
                                            let b_esc = escape_xml(&b);
                                            xml.push_str(&format!(
                                                "<Message><MessageId>{id}</MessageId><ReceiptHandle>{rh}</ReceiptHandle><Body>{b_esc}</Body></Message>"
                                            ));
                                        }
                                        xml.push_str(
                                            "</ReceiveMessageResult></ReceiveMessageResponse>",
                                        );
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(xml)))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=ChangeMessageVisibility") {
                                        let mut rh_val = String::new();
                                        let mut vis_val: u32 = 0;
                                        for pair in body_str.split('&') {
                                            if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                rh_val = percent_decode_str(rh)
                                                    .decode_utf8_lossy()
                                                    .into_owned();
                                            } else if let Some(v) =
                                                pair.strip_prefix("VisibilityTimeout=")
                                            {
                                                vis_val = v.parse().unwrap_or(0);
                                            }
                                        }
                                        st.visibility_changes
                                            .lock()
                                            .unwrap()
                                            .push((rh_val, vis_val));
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<ChangeMessageVisibilityResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    if body_str.contains("Action=DeleteMessage") {
                                        for pair in body_str.split('&') {
                                            if let Some(rh) = pair.strip_prefix("ReceiptHandle=") {
                                                let dec = percent_decode_str(rh)
                                                    .decode_utf8_lossy()
                                                    .into_owned();
                                                st.deleted.lock().unwrap().push(dec.clone());
                                                st.queue
                                                    .lock()
                                                    .unwrap()
                                                    .retain(|(_, r, _)| r != &dec);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"<DeleteMessageResponse/>",
                                            )))
                                            .unwrap());
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(b"<ok/>")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let creds = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-west-2",
                "fdr-lookup-hardening-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let cfg = CrowdstrikeFdrConfig::from_connection_config(
            "fdr-lookup-hardening-test",
            &serde_json::json!({
                "queue_url": format!("{base}/111/fdr-queue"),
                "region": "us-west-2",
                "endpoint": base,
                "start_from": "cursor",
                "checksum": "off",
                "poll_secs": 1
            }),
            Some("tenant-a".into()),
        )
        .unwrap()
        .with_loopback_for_tests();
        let emitter = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("hec-tok"),
                "crowdstrike_fdr",
            ),
        )
        .unwrap();
        let cp_store = Arc::new(crate::kafka_pull::MemoryCheckpointStore::default());
        let src_id = Uuid::new_v4();
        cp_store
            .save_offset(src_id, FDR_CURSOR_KEY, cutoff_ts.timestamp_millis())
            .await
            .unwrap();
        let driver = CrowdstrikeFdrDriver::new(
            cfg,
            creds,
            CloudPullRouter::with_default(Some("crowdstrike_falcon".into())),
            emitter,
        )
        .unwrap()
        .with_checkpoint_store(src_id, cp_store.clone())
        .with_poison_max_attempts(2)
        .with_lookups_endpoint_for_tests(
            format!("{base}/internal/entity-directory/fdr-lookups"),
            Some("narrow-fdr-tok".into()),
        );

        // Poll 1:
        // - Old telemetry manifest skipped BEFORE S3 download & deleted!
        // - Telemetry manifest succeeds & advances `fdr:cursor` EVEN THOUGH poison lookup failed (422)!
        // - Poison lookup retained on attempt 1 of 2, and sent narrow token header!
        let o1 = driver.poll_once().await.unwrap();
        assert_eq!(o1.events_emitted, 1);
        assert_eq!(
            cp_store.load_offset(src_id, FDR_CURSOR_KEY).await.unwrap(),
            Some(new_ts_ms),
            "P2-21: lookup failure MUST NOT stall telemetry fdr:cursor advance!"
        );
        assert_eq!(
            state.lookup_seen_token.lock().unwrap().as_deref(),
            Some("narrow-fdr-tok")
        );
        {
            let gets = state.s3_get_paths.lock().unwrap();
            assert!(
                !gets.iter().any(|p| p.contains("/old/")),
                "telemetry manifest older than fdr:cursor MUST NOT be downloaded: {gets:?}"
            );
        }
        {
            let del = state.deleted.lock().unwrap();
            assert!(del.contains(&"rh-old-telemetry".to_string()));
            assert!(del.contains(&"rh-telemetry".to_string()));
            assert!(
                !del.contains(&"rh-poison-lookup".to_string()),
                "attempt 1 of 2 should retain receipt"
            );
        }

        // Poll 2: poison lookup hits dead-letter cap (attempt 2 of 2) and is deleted!
        let o2 = driver.poll_once().await.unwrap();
        assert_eq!(o2.messages_deleted, 1);
        assert_eq!(o2.messages_skipped, 1);
        assert!(state
            .deleted
            .lock()
            .unwrap()
            .contains(&"rh-poison-lookup".to_string()));

        // Poll 3 (R2-25): In `start_from = "cursor"` mode, a lookup manifest strictly older than
        // the advanced moving `fdr:cursor` MUST still be downloaded and forwarded (NOT skipped)!
        state.lookup_status.store(200, Ordering::SeqCst);
        let posts_before = state.lookup_posts.load(Ordering::SeqCst);
        state.queue.lock().unwrap().push((
            "msg-old-lookup-cursor".into(),
            "rh-old-lookup-cursor".into(),
            mk_manifest("cid/fdrv2-aidmaster/old", "cid/fdrv2-aidmaster/old/part-0.gz", old_ts_ms),
        ));
        let o3 = driver.poll_once().await.unwrap();
        assert_eq!(o3.messages_deleted, 1);
        assert_eq!(o3.messages_skipped, 0);
        assert_eq!(o3.events_emitted, 1);
        assert_eq!(
            state.lookup_posts.load(Ordering::SeqCst),
            posts_before + 1,
            "R2-25: lookup manifest older than moving fdr:cursor must still be forwarded"
        );
        assert!(
            state
                .s3_get_paths
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("fdrv2-aidmaster/old/")),
            "R2-25: lookup manifest older than moving fdr:cursor must be downloaded"
        );

        // Poll 4 (R2-3 + R3-5): 401/403 auth failure on lookup MUST retain SQS receipt for
        // redelivery AND extend visibility backoff (1800s) so multi-MB lookup files aren't
        // re-downloaded every default visibility timeout!
        state.visibility_changes.lock().unwrap().clear();
        state.lookup_status.store(401, Ordering::SeqCst);
        state.queue.lock().unwrap().push((
            "msg-401-lookup".into(),
            "rh-401-lookup".into(),
            mk_manifest("cid/fdrv2-aidmaster/auth", "cid/fdrv2-aidmaster/auth/part-0.gz", new_ts_ms),
        ));
        let o4 = driver.poll_once().await.unwrap();
        assert_eq!(o4.messages_deleted, 0, "R2-3: 401 MUST NOT delete SQS lookup receipt");
        assert_eq!(o4.messages_skipped, 0);
        assert!(
            !state
                .deleted
                .lock()
                .unwrap()
                .contains(&"rh-401-lookup".to_string()),
            "R2-3: 401 must retain lookup manifest for redelivery"
        );
        assert!(
            state
                .visibility_changes
                .lock()
                .unwrap()
                .contains(&(
                    "rh-401-lookup".to_string(),
                    FDR_LOOKUP_AUTH_FAILURE_VISIBILITY_BACKOFF_SECS
                )),
            "R3-5: 401 must extend SQS visibility timeout to 1800s"
        );

        // Poll 5a (R3-5): 503 transient failure retains receipt AND extends visibility backoff (900s).
        state.visibility_changes.lock().unwrap().clear();
        state.lookup_status.store(503, Ordering::SeqCst);
        let o5_transient = driver.poll_once().await.unwrap();
        assert_eq!(o5_transient.messages_deleted, 0, "503 MUST NOT delete SQS lookup receipt");
        assert!(
            state
                .visibility_changes
                .lock()
                .unwrap()
                .contains(&(
                    "rh-401-lookup".to_string(),
                    FDR_LOOKUP_TRANSIENT_VISIBILITY_BACKOFF_SECS
                )),
            "R3-5: transient failure must extend SQS visibility timeout to 900s"
        );

        // Poll 5b (R2-3 + R3-5): 403 also retains SQS receipt with 1800s backoff; once fixed to 200 it succeeds!
        state.visibility_changes.lock().unwrap().clear();
        state.lookup_status.store(403, Ordering::SeqCst);
        let o5 = driver.poll_once().await.unwrap();
        assert_eq!(o5.messages_deleted, 0, "R2-3: 403 MUST NOT delete SQS lookup receipt");
        assert!(
            state
                .visibility_changes
                .lock()
                .unwrap()
                .contains(&(
                    "rh-401-lookup".to_string(),
                    FDR_LOOKUP_AUTH_FAILURE_VISIBILITY_BACKOFF_SECS
                )),
            "R3-5: 403 must extend SQS visibility timeout to 1800s"
        );
        state.lookup_status.store(200, Ordering::SeqCst);
        let o6 = driver.poll_once().await.unwrap();
        assert_eq!(o6.messages_deleted, 1);
        assert_eq!(o6.events_emitted, 1);
        assert!(state
            .deleted
            .lock()
            .unwrap()
            .contains(&"rh-401-lookup".to_string()));

        // Poll 6 (R2-3 + R2-25): Static anchor (`start_from = "at"`) skips old lookup manifests
        // BEFORE S3 download, and missing/empty `NANO_FDR_LOOKUPS_TOKEN` skips new lookup manifests
        // BEFORE S3 download (0 S3 GETs, 0 HTTP POSTs)!
        state.s3_get_paths.lock().unwrap().clear();
        let posts_before_skip = state.lookup_posts.load(Ordering::SeqCst);
        state.queue.lock().unwrap().push((
            "msg-static-old-lookup".into(),
            "rh-static-old-lookup".into(),
            mk_manifest("cid/fdrv2-aidmaster/old", "cid/fdrv2-aidmaster/old/part-0.gz", old_ts_ms),
        ));
        state.queue.lock().unwrap().push((
            "msg-notok-lookup".into(),
            "rh-notok-lookup".into(),
            mk_manifest("cid/fdrv2-aidmaster/new", "cid/fdrv2-aidmaster/new/part-0.gz", new_ts_ms),
        ));
        let cfg_static = CrowdstrikeFdrConfig::from_connection_config(
            "fdr-lookup-static-notok-test",
            &serde_json::json!({
                "queue_url": format!("{base}/111/fdr-queue"),
                "region": "us-west-2",
                "endpoint": base,
                "start_from": cutoff_ts.to_rfc3339(),
                "checksum": "off",
                "poll_secs": 1
            }),
            Some("tenant-a".into()),
        )
        .unwrap()
        .with_loopback_for_tests();
        let creds_static = AwsCredentialsProvider::new(
            crate::cloud_pull::AwsAuthConfig::static_keys(
                "AKIA",
                crate::service::feed::Secret::new("secret"),
                None,
                "us-west-2",
                "fdr-lookup-static-notok-test",
            )
            .with_loopback_for_tests(None),
        )
        .unwrap();
        let emitter_static = CloudPullHecEmitter::new(
            crate::cloud_pull::CloudPullHecConfig::new(
                &base,
                crate::service::feed::Secret::new("hec-tok"),
                "crowdstrike_fdr",
            ),
        )
        .unwrap();
        let driver_notok = CrowdstrikeFdrDriver::new(
            cfg_static,
            creds_static,
            CloudPullRouter::with_default(Some("crowdstrike_falcon".into())),
            emitter_static,
        )
        .unwrap()
        .with_lookups_endpoint_for_tests(
            format!("{base}/internal/entity-directory/fdr-lookups"),
            None,
        );
        let o7 = driver_notok.poll_once().await.unwrap();
        assert_eq!(o7.messages_deleted, 2);
        assert_eq!(o7.messages_skipped, 2);
        assert!(
            state.s3_get_paths.lock().unwrap().is_empty(),
            "R2-3/R2-25: static-anchor-skipped and missing-token lookup manifests MUST NOT trigger S3 GET"
        );
        assert_eq!(
            state.lookup_posts.load(Ordering::SeqCst),
            posts_before_skip,
            "R2-3: missing NANO_FDR_LOOKUPS_TOKEN MUST NOT POST to /internal/entity-directory/fdr-lookups"
        );

        srv.abort();
    }

    #[test]
    fn streamed_gzip_bomb_is_cut_off_and_large_logs_are_not() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write as _;

        fn unpack(plain: &[u8], flat_cap: u64) -> (Result<(), AwsError>, u64) {
            let mut gz = GzEncoder::new(Vec::new(), Compression::best());
            gz.write_all(plain).unwrap();
            let gz = gz.finish().unwrap();
            let obj = S3ObjectRef {
                bucket: "b".into(),
                key: "k.gz".into(),
                event_name: None,
                region: None,
                event_time: None,
            };
            let mut lines = CappedGzipLines::new(StreamingLineAccumulator::new(0, 0, 0), flat_cap);
            let mut result = Ok(());
            for slice in gz.chunks(1024) {
                result = lines.push(slice, &obj);
                if result.is_err() {
                    break;
                }
                while lines.lines().take_batch(500, 1 << 20, false).is_some() {}
            }
            (result, lines.lines().stream_pos)
        }

        let flat_cap = 1024 * 1024;
        let bomb = [vec![b'a'; 1023], vec![b'\n']].concat().repeat(32 * 1024);
        let (result, unpacked) = unpack(&bomb, flat_cap);
        let err = result.unwrap_err();
        assert!(matches!(&err, AwsError::Oversize(m) if m.contains("exceeds cap")), "{err}");
        assert!(is_deterministic_aws_poison(&err));
        assert!(unpacked < bomb.len() as u64 / 4, "stopped early, at {unpacked}");

        // Far past the flat cap, at an ordinary ratio.
        let logs: String = (0..200_000u64)
            .map(|i| format!("{{\"seq\":{i},\"id\":\"{:x}\"}}\n", i.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        assert!(logs.len() as u64 > 4 * flat_cap);
        assert!(unpack(logs.as_bytes(), flat_cap).0.is_ok());
        // Under the flat cap any ratio is fine.
        assert!(unpack(&bomb, bomb.len() as u64).0.is_ok());
    }
}
