// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6104: Native Zero-Vector Cloud Pull Ingest.
//!
//! Direct, pure-Rust replacements for Vector's pull sources:
//! - AWS SQS (`aws_sqs`)
//! - AWS S3 via SQS event notifications (`aws_s3`)
//! - CrowdStrike Falcon Data Replicator (`crowdstrike_fdr`)
//! - GCP Pub/Sub (`gcp_pubsub`)
//!
//! Shared primitives in [`router`] (`PulledEvent`, `CloudPullRouter`,
//! `split_azure_records_batch`, `split_s3_object_lines`, `CloudPullHecEmitter`)
//! are also exported for reuse by sibling pull modules (e.g. `kafka_pull`).
//!
//! Durability invariant: every upstream message (SQS receipt handle or GCP
//! Pub/Sub `ackId`) is deleted/acknowledged ONLY AFTER every resulting HEC
//! batch receives HTTP `200 OK` from `nanostore` (synchronous WAL fsync).
//! Backpressure (`429` / `503`), auth failures (`401` / `403`), and transport
//! errors leave the upstream message unacknowledged so redelivery preserves
//! at-least-once semantics with zero silent drops.

pub mod aws;
pub mod aws_sigv4;
pub mod gcp_pubsub;
pub mod peek;
pub mod router;
pub mod supervisor;

pub use peek::{
    CloudPullPeekOutcome, CloudPullPeekRequest, peek_cloud_pull, sanitize_peek_error,
};
pub use supervisor::{
    CloudPullSupervisor, CloudPullSupervisorConfig, KafkaHecBatchSink, NATIVE_CLOUD_PULL_TYPES,
    is_native_cloud_pull_type,
};

pub use aws::{
    AwsError, AwsS3Config, AwsS3Driver, AwsSqsConfig, AwsSqsDriver, CrowdstrikeFdrConfig,
    CrowdstrikeFdrDriver, FDR_CURSOR_KEY, FDR_START_CUTOFF_KEY, FdrChecksumMode, FdrManifest,
    FdrManifestFile, FdrStartFrom, PollOutcome, S3Client, S3Notification, S3ObjectRef, SqsClient,
    SqsMessage, decode_s3_event_key, is_fdr_lookup_manifest, parse_s3_notification,
    region_from_queue_url,
};
pub use aws_sigv4::{
    AwsAuthConfig, AwsAuthError, AwsCredentials, AwsCredentialsProvider, SignOptions,
    aws_partition_suffix, role_session_name, sign_aws_request, sign_aws_request_with_options,
    validate_aws_endpoint,
};
pub use gcp_pubsub::{
    GcpAuthorizedUser, GcpError, GcpPubSubConfig, GcpPubSubDriver, GcpServiceAccount,
    GcpTokenProvider, PubSubPollOutcome, normalize_pubsub_subscription, sign_gcp_jwt,
};
pub use router::{
    AZURE_RECORDS_CAP, CloudPullHecConfig, CloudPullHecEmitter, CloudPullRouter,
    DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_STREAM_CHUNK_BYTES, DEFAULT_STREAM_CHUNK_LINES,
    EmitError, PulledEvent, RouterError, S3LineChunkReader, open_s3_line_chunk_reader,
    split_azure_records_batch, split_s3_object_lines, split_s3_object_lines_with_cap,
};

use std::time::Duration;

/// Grace window (5 minutes) matching `nanosiem_core::source_configs::point_forward::BACKLOG_CUTOFF_GRACE_MS`.
pub const POINT_FORWARD_GRACE_MS: i64 = 300_000;

/// Compute the point-forward backlog cutoff (unix milliseconds) for an
/// `aws_sqs`, `aws_s3`, or `gcp_pubsub` source configuration.
///
/// Returns `None` when `connection_config.include_backlog == true`; otherwise
/// returns `Some(source_created_at - 5 minutes)`.
pub fn compute_point_forward_cutoff_ms(
    conn: &serde_json::Value,
    source_created_at: chrono::DateTime<chrono::Utc>,
) -> Option<i64> {
    let include_backlog = conn
        .get("include_backlog")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if include_backlog {
        return None;
    }
    Some(
        source_created_at
            .timestamp_millis()
            .saturating_sub(POINT_FORWARD_GRACE_MS),
    )
}

/// Lightweight progress callback invoked by native AWS/GCP pull drivers after
/// each durably ingested HEC batch so `CloudPullSupervisor` can increment
/// `cloud_pull_leases.events_ingested` and `last_event_at`.
#[async_trait::async_trait]
pub trait BatchProgressRecorder: Send + Sync {
    async fn record_events(&self, events: usize);
}

/// Guard that aborts a spawned background task (e.g. SQS visibility heartbeat,
/// GCP `:modifyAckDeadline` heartbeat, or lease renewer) as soon as it is dropped.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Compute bounded exponential backoff with ±20% jitter, honoring an explicit
/// `Retry-After` duration when larger than zero (capped at `max`).
pub(crate) fn backoff_with_jitter(
    attempt: u32,
    base: Duration,
    max: Duration,
    retry_after: Option<Duration>,
) -> Duration {
    if let Some(ra) = retry_after {
        if !ra.is_zero() {
            return ra.min(max);
        }
    }
    let shift = attempt.saturating_sub(1).min(16);
    let exp = base.saturating_mul(1u32 << shift).min(max);
    let jitter = 0.8 + rand::random::<f64>() * 0.4;
    exp.mul_f64(jitter).min(max)
}

/// Resolve once `cancel` holds `true` (or its sender is dropped).
pub(crate) async fn wait_for_cancel(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
}

/// Await `fut`, returning `None` immediately if `cancel` is already `true` or
/// transitions to `true` before `fut` finishes.
pub(crate) async fn run_or_cancel<F, T>(
    fut: F,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    if *cancel.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = wait_for_cancel(cancel) => None,
        res = fut => Some(res),
    }
}

/// Sleep for `duration`, waking early with `true` if `cancel` transitions to `true`.
pub(crate) async fn sleep_or_cancel(
    duration: Duration,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = wait_for_cancel(cancel) => true,
        _ = tokio::time::sleep(duration) => *cancel.borrow(),
    }
}

/// Sanitize a `reqwest::Error` into a stable category without printing the URL
/// or any query parameters that might contain tokens or signatures.
pub(crate) fn sanitize_reqwest_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connect"
    } else if err.is_body() {
        "body"
    } else if err.is_decode() {
        "decode"
    } else if err.is_request() {
        "request"
    } else {
        "transport"
    }
}
