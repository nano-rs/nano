// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-destructive connection test & live sample peek for all 6 native cloud
//! pull drivers (`aws_sqs`, `aws_s3`, `crowdstrike_fdr`, `gcp_pubsub`,
//! `azure_event_hubs`, `kafka`).
//!
//! Safety invariants:
//! - NEVER deletes SQS messages or S3 objects (peeks SQS with `VisibilityTimeout=0`).
//! - NEVER acknowledges GCP Pub/Sub messages (immediately calls `:modifyAckDeadline(0)`).
//! - NEVER joins a Kafka/Event Hubs consumer group, commits offsets, or writes checkpoints.
//! - Enforces identical SSRF + DNS-pinning + egress-deny rules as production pull drivers
//!   (`allow_loopback_for_tests` is always `false` in production callers).
//! - Bounds every downloaded object (`4 MiB`), decompressed payload (`8 MiB`), sample count
//!   (`<= 12`), and per-sample length (`<= 32 KiB`).
//! - Redacts all secrets from every error message returned to callers.

use std::fmt;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cloud_pull::aws::{
    AwsError, AwsS3Config, AwsSqsConfig, CrowdstrikeFdrConfig, FdrManifest, S3Client,
    S3Notification, SqsClient, is_fdr_lookup_manifest, parse_s3_notification,
};
use crate::cloud_pull::aws_sigv4::{
    AwsAuthConfig, AwsAuthError, AwsCredentialsProvider, ambient_iam_env_opt_in,
};
use crate::cloud_pull::gcp_pubsub::{
    GcpError, GcpPubSubConfig, GcpTokenProvider, peek_pubsub_messages,
};
use crate::cloud_pull::router::open_s3_line_chunk_reader;
use crate::cloud_pull::supervisor::sanitize_supervisor_error;
use crate::kafka_pull::{KafkaPullConfig, KafkaPullError, WireError, peek_kafka_samples};

/// Hard ceiling on sample count returned by a single peek.
pub const MAX_PEEK_SAMPLES: usize = 12;
/// Default number of sample events requested when `max_samples` is omitted.
pub const DEFAULT_PEEK_SAMPLES: usize = 8;
/// Maximum byte length of a single returned sample line (`32 KiB`).
pub const MAX_SINGLE_SAMPLE_BYTES: usize = 32 * 1024;
/// Maximum compressed S3/FDR object bytes downloaded during a peek (`4 MiB`).
const MAX_PEEK_S3_OBJECT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum decompressed bytes read from a single S3/FDR object during a peek (`8 MiB`).
const MAX_PEEK_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum SQS notifications inspected when searching for a readable S3/FDR object.
const MAX_SQS_MESSAGES_TO_INSPECT: usize = 3;

/// Input to [`peek_cloud_pull`]. Custom `Debug` strictly redacts `credentials`.
#[derive(Clone)]
pub struct CloudPullPeekRequest {
    pub config_type: String,
    pub connection_config: Value,
    pub credentials: Option<Value>,
    pub max_samples: usize,
    /// When `true`, custom/third-party endpoints are rejected so callers cannot
    /// redirect host ambient roles or saved vault credentials to attacker servers.
    pub restrict_to_official_endpoints: bool,
    /// Test-only loopback override. Production callers MUST leave this `false`.
    pub allow_loopback_for_tests: bool,
}

impl fmt::Debug for CloudPullPeekRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudPullPeekRequest")
            .field("config_type", &self.config_type)
            .field("has_credentials", &self.credentials.is_some())
            .field("max_samples", &self.max_samples)
            .field(
                "restrict_to_official_endpoints",
                &self.restrict_to_official_endpoints,
            )
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .finish()
    }
}

/// Returns `true` only when `raw_url` is an HTTPS official AWS SQS host
/// (`sqs.<region>.amazonaws.com` or `sqs.<region>.amazonaws.com.cn`) with no userinfo.
pub fn is_official_aws_sqs_url(raw_url: &str) -> bool {
    let Ok(url) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some_and(|p| p != 443)
    {
        return false;
    }
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let Some(rest) = host.strip_prefix("sqs.") else {
        return false;
    };
    let Some((region, suffix)) = rest.split_once('.') else {
        return false;
    };
    !region.is_empty()
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && matches!(suffix, "amazonaws.com" | "amazonaws.com.cn")
}

/// Returns `true` only for Google's official Pub/Sub API host (`https://pubsub.googleapis.com`).
pub fn is_official_gcp_pubsub_endpoint(raw_url: &str) -> bool {
    let Ok(url) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("pubsub.googleapis.com"))
}

/// Returns `true` only for Google's official OAuth2 token endpoint.
pub fn is_official_gcp_token_uri(raw_url: &str) -> bool {
    let Ok(url) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("oauth2.googleapis.com")
                || h.eq_ignore_ascii_case("www.googleapis.com")
        })
}

fn validate_no_url_userinfo(raw_url: &str, field: &str) -> Result<(), (String, Option<String>)> {
    if let Ok(u) = url::Url::parse(raw_url.trim()) {
        if !u.username().is_empty() || u.password().is_some() {
            return Err((
                format!("{field} must not include URL credentials (user:pass@)"),
                Some("Remove embedded credentials from the URL and supply them in the credentials section.".into()),
            ));
        }
    }
    Ok(())
}

fn enforce_aws_endpoint_policy(
    queue_url: &str,
    endpoint: Option<&str>,
    auth: &AwsAuthConfig,
    req: &CloudPullPeekRequest,
    allow_ambient_iam: bool,
) -> Result<(), (String, Option<String>)> {
    validate_no_url_userinfo(queue_url, "queue_url")?;
    if let Some(ep) = endpoint {
        validate_no_url_userinfo(ep, "endpoint")?;
    }
    if req.allow_loopback_for_tests {
        return Ok(());
    }
    // C2/C3: Derive ambient-identity mode from the actual resolved `AwsAuthConfig`
    // (`access_key_id` + `secret_access_key` absent -> ambient mode!), NEVER from
    // `req.credentials.is_none()` alone (which could be bypassed via `{"external_id":"x"}`).
    let uses_ambient = auth.uses_ambient_identity();
    let must_be_official = req.restrict_to_official_endpoints || uses_ambient;
    if must_be_official {
        if endpoint.is_some() {
            return Err((
                "Custom AWS endpoints are blocked when testing with a saved credential or host IAM role"
                    .to_string(),
                Some(
                    "Remove the custom endpoint override, or enter explicit Access Key ID + Secret Access Key if testing an S3-compatible endpoint."
                        .to_string(),
                ),
            ));
        }
        if !is_official_aws_sqs_url(queue_url) {
            return Err((
                "SQS Queue URL must be an official https://sqs.<region>.amazonaws.com URL when using a saved credential or host IAM role"
                    .to_string(),
                Some(
                    "Use a standard AWS SQS queue URL (https://sqs.<region>.amazonaws.com/<account>/<queue>)."
                        .to_string(),
                ),
            ));
        }
    }
    if uses_ambient && !allow_ambient_iam {
        if auth.assume_role_arn.is_some() {
            return Err((
                "Caller-supplied assume_role_arn with host ambient IAM role is blocked unless NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true"
                    .to_string(),
                Some(
                    "Provide an explicit Access Key ID and Secret Access Key, or have an operator enable NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true."
                        .to_string(),
                ),
            ));
        }
        return Err((
            "Host ambient AWS IAM credentials are blocked for test-pull unless NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true"
                .to_string(),
            Some(
                "Enter an explicit Access Key ID and Secret Access Key, or have an operator enable NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true."
                    .to_string(),
            ),
        ));
    }
    Ok(())
}

/// Outcome returned by [`peek_cloud_pull`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudPullPeekOutcome {
    pub ok: bool,
    pub latency_ms: u64,
    pub provider: String,
    pub summary: String,
    pub samples: Vec<String>,
    pub messages_inspected: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Redact any credential material from error strings before returning to callers.
pub fn sanitize_peek_error(raw: &str) -> String {
    sanitize_supervisor_error(raw)
}

/// Truncate a sample string to at most `MAX_SINGLE_SAMPLE_BYTES` bytes on a valid
/// UTF-8 character boundary.
fn bound_sample(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_SINGLE_SAMPLE_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_SINGLE_SAMPLE_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 16);
    out.push_str(&trimmed[..end]);
    out.push_str("… [truncated]");
    out
}

fn bound_samples(raw: Vec<String>, max_samples: usize) -> Vec<String> {
    raw.into_iter()
        .map(|s| bound_sample(&s))
        .filter(|s| !s.is_empty())
        .take(max_samples)
        .collect()
}

/// Execute a real, non-destructive connectivity check and live sample peek for
/// any of the 6 native cloud pull drivers.
pub async fn peek_cloud_pull(req: CloudPullPeekRequest) -> CloudPullPeekOutcome {
    let started = Instant::now();
    let provider = req.config_type.trim().to_ascii_lowercase();
    let max_samples = if req.max_samples == 0 {
        DEFAULT_PEEK_SAMPLES
    } else {
        req.max_samples.clamp(1, MAX_PEEK_SAMPLES)
    };

    let result = match provider.as_str() {
        "aws_sqs" => peek_aws_sqs(&req, max_samples).await,
        "aws_s3" => peek_aws_s3(&req, max_samples).await,
        "crowdstrike_fdr" => peek_crowdstrike_fdr(&req, max_samples).await,
        "gcp_pubsub" => peek_gcp_pubsub(&req, max_samples).await,
        "kafka" => peek_kafka(&req, max_samples, false).await,
        "azure_event_hubs" => peek_kafka(&req, max_samples, true).await,
        other => Err((
            format!(
                "Unsupported pull provider `{other}`. Supported providers: aws_s3, aws_sqs, crowdstrike_fdr, gcp_pubsub, azure_event_hubs, kafka."
            ),
            None,
        )),
    };

    let latency_ms = started.elapsed().as_millis() as u64;

    match result {
        Ok(ok) => CloudPullPeekOutcome {
            ok: true,
            latency_ms,
            provider,
            summary: ok.summary,
            samples: bound_samples(ok.samples, max_samples),
            messages_inspected: ok.messages_inspected,
            error: None,
            hint: ok.hint,
        },
        Err((raw_err, hint)) => {
            let safe_err = sanitize_peek_error(&raw_err);
            CloudPullPeekOutcome {
                ok: false,
                latency_ms,
                provider,
                summary: "Connection test failed".to_string(),
                samples: Vec::new(),
                messages_inspected: 0,
                error: Some(safe_err),
                hint,
            }
        }
    }
}

struct PeekSuccess {
    summary: String,
    samples: Vec<String>,
    messages_inspected: usize,
    hint: Option<String>,
}

type PeekResult = Result<PeekSuccess, (String, Option<String>)>;

fn aws_error_with_hint(err: AwsError, needs_s3: bool) -> (String, Option<String>) {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let hint = match &err {
        AwsError::Auth(AwsAuthError::SsrfBlocked(_)) => Some(
            "Endpoint blocked by egress security policy (loopback, private IPs, and cloud metadata endpoints are disallowed)."
                .to_string(),
        ),
        AwsError::Auth(AwsAuthError::CredentialsUnavailable(_)) => Some(
            "No AWS credentials found. Enter an Access Key ID + Secret Access Key, or attach an IAM role to the Nano host."
                .to_string(),
        ),
        AwsError::Auth(AwsAuthError::StsHttp { .. }) => Some(if needs_s3 {
            "Check your AWS keys or AssumeRole trust policy, and confirm the principal has sqs:ReceiveMessage and s3:GetObject permissions."
                .to_string()
        } else {
            "Check your AWS keys or AssumeRole trust policy, and confirm the principal has sqs:ReceiveMessage permission on this queue."
                .to_string()
        }),
        AwsError::NotFound(_) => Some(
            "Verify the SQS Queue URL and AWS region match the queue in your AWS account."
                .to_string(),
        ),
        AwsError::Transport(_) => Some(
            "Could not reach AWS within the timeout. Check outbound HTTPS access, VPC endpoints, or custom endpoint URL."
                .to_string(),
        ),
        AwsError::Http { status: 403, .. } => Some(if needs_s3 {
            "AWS returned 403 Forbidden. Ensure the IAM principal has sqs:ReceiveMessage on the queue and s3:GetObject on the bucket."
                .to_string()
        } else {
            "AWS returned 403 Forbidden. Ensure the IAM principal has sqs:ReceiveMessage on this queue."
                .to_string()
        }),
        AwsError::Http { .. } if lower.contains("nonexistentqueue") => Some(
            "AWS could not find that SQS queue in the configured region. Double-check the queue URL and region."
                .to_string(),
        ),
        AwsError::Http { .. } if lower.contains("signaturedoesnotmatch") || lower.contains("invalidclienttokenid") => {
            Some("AWS rejected the access key or secret key. Double-check for typos or trailing spaces.".to_string())
        }
        _ => None,
    };
    (msg, hint)
}

async fn peek_aws_sqs(req: &CloudPullPeekRequest, max_samples: usize) -> PeekResult {
    let mut cfg = AwsSqsConfig::from_connection_config("test-pull", &req.connection_config, None)
        .map_err(|e| aws_error_with_hint(e, false))?;
    if req.allow_loopback_for_tests {
        cfg = cfg.with_loopback_for_tests();
    }
    let allow_ambient = req.allow_loopback_for_tests || ambient_iam_env_opt_in();
    let mut auth = AwsAuthConfig::from_source_creds(req.credentials.as_ref(), &cfg.region, "test-pull")
        .with_ambient_credentials_allowed(allow_ambient);
    enforce_aws_endpoint_policy(
        &cfg.queue_url,
        cfg.endpoint.as_deref(),
        &auth,
        req,
        allow_ambient,
    )?;
    if req.allow_loopback_for_tests {
        auth = auth.with_loopback_for_tests(None);
    }
    let creds = AwsCredentialsProvider::new(auth)
        .map_err(|e| aws_error_with_hint(AwsError::Auth(e), false))?;

    let sqs = SqsClient::new(
        &cfg.queue_url,
        &cfg.region,
        cfg.endpoint.as_deref(),
        creds,
        cfg.allow_loopback_for_tests,
    )
    .map_err(|e| aws_error_with_hint(e, false))?;

    // VisibilityTimeout=0 returns messages immediately to the queue and NEVER deletes them.
    let messages = sqs
        .receive_messages(max_samples.min(10) as u32, 2, Some(0))
        .await
        .map_err(|e| aws_error_with_hint(e, false))?;

    let count = messages.len();
    let samples: Vec<String> = messages
        .into_iter()
        .map(|m| m.body)
        .filter(|b| !b.trim().is_empty())
        .take(max_samples)
        .collect();

    let summary = if samples.is_empty() {
        "Connected to AWS SQS queue · 0 messages waiting right now".to_string()
    } else {
        format!(
            "Connected to AWS SQS queue · peeked {} sample{} (non-destructive)",
            samples.len(),
            if samples.len() == 1 { "" } else { "s" }
        )
    };

    Ok(PeekSuccess {
        summary,
        samples,
        messages_inspected: count,
        hint: (count == 0).then(|| {
            "Queue is reachable and authenticated. Send a test message or wait for traffic, then click Test & pull samples again."
                .to_string()
        }),
    })
}

async fn peek_aws_s3(req: &CloudPullPeekRequest, max_samples: usize) -> PeekResult {
    let mut cfg = AwsS3Config::from_connection_config("test-pull", &req.connection_config, None)
        .map_err(|e| aws_error_with_hint(e, true))?;
    if req.allow_loopback_for_tests {
        cfg = cfg.with_loopback_for_tests();
    }
    let allow_ambient = req.allow_loopback_for_tests || ambient_iam_env_opt_in();
    let mut auth = AwsAuthConfig::from_source_creds(req.credentials.as_ref(), &cfg.region, "test-pull")
        .with_ambient_credentials_allowed(allow_ambient);
    enforce_aws_endpoint_policy(
        &cfg.sqs_queue_url,
        cfg.endpoint.as_deref(),
        &auth,
        req,
        allow_ambient,
    )?;
    if req.allow_loopback_for_tests {
        auth = auth.with_loopback_for_tests(None);
    }
    let creds = AwsCredentialsProvider::new(auth)
        .map_err(|e| aws_error_with_hint(AwsError::Auth(e), true))?;

    let sqs = SqsClient::new(
        &cfg.sqs_queue_url,
        &cfg.region,
        cfg.endpoint.as_deref(),
        creds.clone(),
        cfg.allow_loopback_for_tests,
    )
    .map_err(|e| aws_error_with_hint(e, true))?;

    let s3 = S3Client::new(
        &cfg.region,
        cfg.endpoint.as_deref(),
        creds,
        cfg.allow_loopback_for_tests,
    )
    .map_err(|e| aws_error_with_hint(e, true))?;

    let messages = sqs
        .receive_messages(MAX_SQS_MESSAGES_TO_INSPECT as u32, 2, Some(0))
        .await
        .map_err(|e| aws_error_with_hint(e, true))?;

    let inspected = messages.len();
    if messages.is_empty() {
        return Ok(PeekSuccess {
            summary: "Connected to S3 notification queue · 0 file notifications waiting right now"
                .to_string(),
            samples: Vec::new(),
            messages_inspected: 0,
            hint: Some(
                "SQS queue is reachable and authenticated. Wait for a new object notification (or upload a test log file to your S3 bucket) to pull live samples."
                    .to_string(),
            ),
        });
    }

    let mut samples = Vec::new();
    let mut saw_test_event = false;
    let mut s3_read_error: Option<(String, Option<String>)> = None;
    let mut peeked_object_label: Option<String> = None;

    'outer: for msg in messages.into_iter().take(MAX_SQS_MESSAGES_TO_INSPECT) {
        match parse_s3_notification(&msg.body) {
            Ok(S3Notification::TestEvent) => {
                saw_test_event = true;
            }
            Ok(S3Notification::Objects(objects)) => {
                for obj in objects {
                    let bytes = match s3
                        .get_object_in_region(
                            &obj.bucket,
                            &obj.key,
                            obj.region.as_deref(),
                            MAX_PEEK_S3_OBJECT_BYTES,
                        )
                        .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            if s3_read_error.is_none() {
                                s3_read_error = Some(aws_error_with_hint(e, true));
                            }
                            continue;
                        }
                    };
                    peeked_object_label = Some(format!("s3://{}/{}", obj.bucket, obj.key));
                    let mut reader = open_s3_line_chunk_reader(
                        &bytes,
                        &obj.key,
                        cfg.compression.as_deref(),
                        MAX_PEEK_DECOMPRESSED_BYTES,
                    )
                    .map_err(|e| (format!("failed to decode S3 object {}: {e}", obj.key), None))?;
                    if let Some(chunk) = reader
                        .next_chunk(max_samples, 256 * 1024)
                        .map_err(|e| (format!("failed to read lines from {}: {e}", obj.key), None))?
                    {
                        for line in chunk {
                            samples.push(line);
                            if samples.len() >= max_samples {
                                break 'outer;
                            }
                        }
                    }
                    if !samples.is_empty() {
                        break 'outer;
                    }
                }
            }
            Err(_) => {
                // Non-S3 message on the queue — still surface raw body if nothing else matched.
                if samples.is_empty() && !msg.body.trim().is_empty() {
                    samples.push(msg.body);
                }
            }
        }
    }

    if samples.is_empty() {
        if let Some(err) = s3_read_error {
            return Err(err);
        }
        let summary = if saw_test_event {
            "Connected to S3 notification queue · saw s3:TestEvent (no log files queued yet)"
                .to_string()
        } else {
            format!(
                "Connected to S3 notification queue · inspected {inspected} notification(s), 0 readable log events yet"
            )
        };
        return Ok(PeekSuccess {
            summary,
            samples: Vec::new(),
            messages_inspected: inspected,
            hint: Some(
                "Queue is connected. Upload or wait for a log file in S3 so Nano can pull sample events."
                    .to_string(),
            ),
        });
    }

    let suffix = peeked_object_label
        .map(|o| format!(" from {o}"))
        .unwrap_or_default();
    Ok(PeekSuccess {
        summary: format!(
            "Connected to AWS S3 + SQS · peeked {} sample{}{suffix} (non-destructive)",
            samples.len(),
            if samples.len() == 1 { "" } else { "s" }
        ),
        samples,
        messages_inspected: inspected,
        hint: None,
    })
}

async fn peek_crowdstrike_fdr(req: &CloudPullPeekRequest, max_samples: usize) -> PeekResult {
    let mut cfg =
        CrowdstrikeFdrConfig::from_connection_config("test-pull", &req.connection_config, None)
            .map_err(|e| aws_error_with_hint(e, true))?;
    if req.allow_loopback_for_tests {
        cfg = cfg.with_loopback_for_tests();
    }
    let allow_ambient = req.allow_loopback_for_tests || ambient_iam_env_opt_in();
    let mut auth = AwsAuthConfig::from_source_creds(req.credentials.as_ref(), &cfg.region, "test-pull")
        .with_ambient_credentials_allowed(allow_ambient);
    enforce_aws_endpoint_policy(
        &cfg.queue_url,
        cfg.endpoint.as_deref(),
        &auth,
        req,
        allow_ambient,
    )?;
    if req.allow_loopback_for_tests {
        auth = auth.with_loopback_for_tests(None);
    }
    let creds = AwsCredentialsProvider::new(auth)
        .map_err(|e| aws_error_with_hint(AwsError::Auth(e), true))?;

    let sqs = SqsClient::new(
        &cfg.queue_url,
        &cfg.region,
        cfg.endpoint.as_deref(),
        creds.clone(),
        cfg.allow_loopback_for_tests,
    )
    .map_err(|e| aws_error_with_hint(e, true))?;

    let s3 = S3Client::new(
        &cfg.region,
        cfg.endpoint.as_deref(),
        creds,
        cfg.allow_loopback_for_tests,
    )
    .map_err(|e| aws_error_with_hint(e, true))?;

    let messages = sqs
        .receive_messages(MAX_SQS_MESSAGES_TO_INSPECT as u32, 2, Some(0))
        .await
        .map_err(|e| aws_error_with_hint(e, true))?;

    let inspected = messages.len();
    if messages.is_empty() {
        return Ok(PeekSuccess {
            summary: "Connected to CrowdStrike FDR SQS queue · 0 manifests waiting right now"
                .to_string(),
            samples: Vec::new(),
            messages_inspected: 0,
            hint: Some(
                "FDR SQS queue is reachable and authenticated. CrowdStrike delivers batch manifests every few minutes."
                    .to_string(),
            ),
        });
    }

    let mut samples = Vec::new();
    let mut s3_read_error: Option<(String, Option<String>)> = None;
    let mut skipped_lookups = 0usize;

    'outer: for msg in messages.into_iter().take(MAX_SQS_MESSAGES_TO_INSPECT) {
        let Ok(manifest) = serde_json::from_str::<FdrManifest>(&msg.body) else {
            continue;
        };
        if is_fdr_lookup_manifest(&manifest) {
            skipped_lookups += 1;
            continue;
        }
        for file in manifest.files.into_iter().take(2) {
            let bytes = match s3
                .get_object(&manifest.bucket, &file.path, MAX_PEEK_S3_OBJECT_BYTES)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    if s3_read_error.is_none() {
                        s3_read_error = Some(aws_error_with_hint(e, true));
                    }
                    continue;
                }
            };
            let mut reader = open_s3_line_chunk_reader(
                &bytes,
                &file.path,
                Some("auto"),
                MAX_PEEK_DECOMPRESSED_BYTES,
            )
            .map_err(|e| (format!("failed to decode FDR file {}: {e}", file.path), None))?;
            if let Some(chunk) = reader
                .next_chunk(max_samples, 256 * 1024)
                .map_err(|e| (format!("failed to read FDR lines from {}: {e}", file.path), None))?
            {
                for line in chunk {
                    samples.push(line);
                    if samples.len() >= max_samples {
                        break 'outer;
                    }
                }
            }
            if !samples.is_empty() {
                break 'outer;
            }
        }
    }

    if samples.is_empty() {
        if let Some(err) = s3_read_error {
            return Err(err);
        }
        let summary = if skipped_lookups > 0 {
            format!(
                "Connected to CrowdStrike FDR · saw {skipped_lookups} lookup snapshot(s), waiting for event batch manifest"
            )
        } else {
            format!("Connected to CrowdStrike FDR · inspected {inspected} message(s), 0 event lines yet")
        };
        return Ok(PeekSuccess {
            summary,
            samples: Vec::new(),
            messages_inspected: inspected,
            hint: None,
        });
    }

    Ok(PeekSuccess {
        summary: format!(
            "Connected to CrowdStrike FDR · peeked {} event{} (non-destructive)",
            samples.len(),
            if samples.len() == 1 { "" } else { "s" }
        ),
        samples,
        messages_inspected: inspected,
        hint: None,
    })
}

fn gcp_error_with_hint(err: GcpError) -> (String, Option<String>) {
    let msg = err.to_string();
    let hint = match &err {
        GcpError::SsrfBlocked(_) => Some(
            "Endpoint blocked by egress security policy (loopback, private IPs, and cloud metadata endpoints are disallowed)."
                .to_string(),
        ),
        GcpError::Signing(_) | GcpError::Config(_) => Some(
            "Paste the full GCP service account JSON downloaded from IAM & Admin → Service Accounts → Keys."
                .to_string(),
        ),
        GcpError::OAuthHttp { .. } => Some(
            "GCP rejected the service account key during OAuth2 token exchange. Confirm the key has not been revoked."
                .to_string(),
        ),
        GcpError::PubSubHttp { status: 401 | 403, .. } => Some(
            "Grant the service account the roles/pubsub.subscriber IAM role on this Pub/Sub subscription."
                .to_string(),
        ),
        GcpError::PubSubHttp { status: 404, .. } => Some(
            "Verify the GCP project ID and Pub/Sub subscription name exist in Google Cloud."
                .to_string(),
        ),
        GcpError::Transport(_) => Some(
            "Could not reach Google Pub/Sub within the timeout. Check outbound HTTPS access to pubsub.googleapis.com and oauth2.googleapis.com."
                .to_string(),
        ),
        _ => None,
    };
    (msg, hint)
}

async fn peek_gcp_pubsub(req: &CloudPullPeekRequest, max_samples: usize) -> PeekResult {
    let mut cfg =
        GcpPubSubConfig::from_connection_config("test-pull", &req.connection_config, None)
            .map_err(gcp_error_with_hint)?;
    if req.allow_loopback_for_tests {
        cfg = cfg.with_loopback_for_tests();
    } else if !is_official_gcp_pubsub_endpoint(&cfg.endpoint) {
        return Err((
            "Custom GCP Pub/Sub endpoints are disallowed; only https://pubsub.googleapis.com is permitted"
                .to_string(),
            Some("Leave the Pub/Sub endpoint at Google Cloud's official https://pubsub.googleapis.com.".to_string()),
        ));
    }

    let creds_json_str: Option<String> = req.credentials.as_ref().and_then(|c| {
        c.get("credentials_json")
            .and_then(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                Value::Object(_) => Some(v.to_string()),
                _ => None,
            })
            .or_else(|| {
                if c.get("private_key").is_some()
                    || c.get("refresh_token").is_some()
                    || c.get("type").is_some()
                {
                    Some(c.to_string())
                } else {
                    None
                }
            })
    });

    // Prevent SSRF / token-exchange redirection via a crafted `token_uri` inside service account JSON.
    if !req.allow_loopback_for_tests {
        if let Some(ref raw_sa) = creds_json_str {
            if let Ok(parsed) = serde_json::from_str::<Value>(raw_sa) {
                if let Some(uri) = parsed.get("token_uri").and_then(Value::as_str) {
                    if !is_official_gcp_token_uri(uri) {
                        return Err((
                            "GCP credentials JSON contains a non-Google token_uri (blocked by security policy)"
                                .to_string(),
                            Some("Use an unmodified Google Cloud service account key with token_uri = https://oauth2.googleapis.com/token.".to_string()),
                        ));
                    }
                }
            }
        }
    }

    let token_provider = if req.allow_loopback_for_tests {
        GcpTokenProvider::for_tests(creds_json_str.as_deref(), None).map_err(gcp_error_with_hint)?
    } else {
        GcpTokenProvider::from_credentials_json(creds_json_str.as_deref())
            .map_err(gcp_error_with_hint)?
    };

    let peek = peek_pubsub_messages(&cfg, &token_provider, max_samples)
        .await
        .map_err(gcp_error_with_hint)?;

    let summary = if peek.samples.is_empty() {
        "Connected to GCP Pub/Sub subscription · 0 messages waiting right now".to_string()
    } else {
        format!(
            "Connected to GCP Pub/Sub · peeked {} sample{} (immediately released, unacknowledged)",
            peek.samples.len(),
            if peek.samples.len() == 1 { "" } else { "s" }
        )
    };

    Ok(PeekSuccess {
        summary,
        samples: peek.samples,
        messages_inspected: peek.messages_inspected,
        hint: (peek.messages_inspected == 0).then(|| {
            "Subscription is reachable and authenticated. Publish a message to the topic, then re-test to pull live samples."
                .to_string()
        }),
    })
}

fn kafka_error_with_hint(err: KafkaPullError, is_azure: bool) -> (String, Option<String>) {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let hint = match &err {
        KafkaPullError::Sasl(_) | KafkaPullError::Wire(WireError::Sasl(_)) => Some(if is_azure {
            "Check your Event Hubs SAS connection string (must include Listen permission) or Entra ID client credentials."
                .to_string()
        } else {
            "Check your Kafka SASL mechanism, username, and password.".to_string()
        }),
        KafkaPullError::Wire(WireError::TlsHandshake(_)) | KafkaPullError::Wire(WireError::TlsConfig(_)) => {
            Some("TLS handshake failed. Verify whether the broker requires TLS and provide a custom CA cert if using a private CA.".to_string())
        }
        KafkaPullError::Wire(WireError::BrokerError { code: 3, .. }) => Some(if is_azure {
            "Connected to the Event Hubs namespace, but the Event Hub name was not found. Check the Event Hub name."
                .to_string()
        } else {
            "Connected to Kafka, but the topic was not found. Check the topic name spelling."
                .to_string()
        }),
        KafkaPullError::Wire(WireError::BrokerError { code: 29 | 31, .. }) => Some(if is_azure {
            "Authenticated, but access to this Event Hub was denied. Grant the Azure Event Hubs Data Receiver role or use a Listen SAS policy."
                .to_string()
        } else {
            "Authenticated, but Kafka ACLs denied Describe/Read on this topic.".to_string()
        }),
        KafkaPullError::Wire(WireError::Timeout(_)) | KafkaPullError::Wire(WireError::Io(_)) | KafkaPullError::NoReachableBrokers => {
            Some(if is_azure {
                "Could not connect to Event Hubs on port 9093. Ensure the namespace has Kafka protocol enabled (Standard/Premium/Dedicated tier) and firewall allows outbound 9093."
                    .to_string()
            } else {
                "Could not reach any Kafka bootstrap broker. Check host:port, security groups, and whether TLS should be enabled."
                    .to_string()
            })
        }
        KafkaPullError::InvalidConfig(_) if lower.contains("blocked") || lower.contains("not an azure") => {
            Some("Endpoint rejected by egress security policy (loopback, metadata, and unverified hosts are blocked).".to_string())
        }
        _ => None,
    };
    (msg, hint)
}

async fn peek_kafka(
    req: &CloudPullPeekRequest,
    max_samples: usize,
    is_azure: bool,
) -> PeekResult {
    let mut kcfg = if is_azure {
        KafkaPullConfig::from_azure_event_hubs_source(
            Uuid::nil(),
            &req.connection_config,
            req.credentials.as_ref(),
        )
        .map_err(|e| kafka_error_with_hint(e, true))?
    } else {
        KafkaPullConfig::from_kafka_source(
            Uuid::nil(),
            &req.connection_config,
            req.credentials.as_ref(),
        )
        .map_err(|e| kafka_error_with_hint(e, false))?
    };

    if req.allow_loopback_for_tests {
        kcfg.allow_loopback_for_tests = true;
    }

    let peek = peek_kafka_samples(kcfg, max_samples)
        .await
        .map_err(|e| kafka_error_with_hint(e, is_azure))?;

    let label = if is_azure {
        "Azure Event Hubs"
    } else {
        "Kafka"
    };
    let summary = if peek.samples.is_empty() {
        format!(
            "Connected to {label} ({} partition{}) · 0 recent events available right now",
            peek.partition_count,
            if peek.partition_count == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "Connected to {label} ({} partition{}) · peeked {} sample{} (read-only, no offsets committed)",
            peek.partition_count,
            if peek.partition_count == 1 { "" } else { "s" },
            peek.samples.len(),
            if peek.samples.len() == 1 { "" } else { "s" }
        )
    };

    let is_empty = peek.samples.is_empty();
    Ok(PeekSuccess {
        summary,
        samples: peek.samples,
        messages_inspected: peek.messages_inspected,
        hint: is_empty.then(|| {
            format!(
                "{label} is reachable and authenticated. Emit an event to this {}, then re-test to pull live samples.",
                if is_azure { "Event Hub" } else { "topic" }
            )
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Minimal HTTP/1.1 mock server over loopback `TcpListener` (zero extra dev-deps).
    async fn spawn_http_mock<F>(handler: F) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, String, String) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = headers_str.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    let content_len: usize = lines
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body = String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)])
                        .into_owned();
                    let (status, content_type, resp_body) = handler(method, path, body);
                    let resp_head = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp_head.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn peek_blocks_ssrf_imds_and_loopback_in_production_mode() {
        let outcome = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_sqs".into(),
            connection_config: json!({
                "queue_url": "http://169.254.169.254/latest/meta-data/",
                "region": "us-east-1"
            }),
            credentials: Some(json!({
                "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;

        assert!(!outcome.ok);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("ssrf")
                || outcome
                    .hint
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("egress"),
            "expected SSRF block, got: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn peek_blocks_burp_credential_redirect_and_kafka_port_scan() {
        // 1. Saved credential / ambient role redirected to attacker endpoint -> BLOCKED
        let aws_redirect = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_sqs".into(),
            connection_config: json!({
                "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/q",
                "endpoint": "https://attacker.example.com",
                "region": "us-east-1"
            }),
            credentials: None,
            max_samples: 5,
            restrict_to_official_endpoints: true,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!aws_redirect.ok);
        assert!(aws_redirect.error.as_deref().unwrap_or("").contains("blocked"));

        // 2. GCP Pub/Sub custom endpoint redirect -> BLOCKED
        let gcp_redirect = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "gcp_pubsub".into(),
            connection_config: json!({
                "project": "demo",
                "subscription": "sub",
                "endpoint": "https://attacker.example.com"
            }),
            credentials: None,
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!gcp_redirect.ok);
        assert!(gcp_redirect.error.as_deref().unwrap_or("").contains("disallowed"));

        // 3. GCP service account rogue token_uri -> BLOCKED
        let gcp_token_uri = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "gcp_pubsub".into(),
            connection_config: json!({
                "project": "demo",
                "subscription": "sub"
            }),
            credentials: Some(json!({
                "credentials_json": json!({
                    "type": "service_account",
                    "client_email": "x@y.iam.gserviceaccount.com",
                    "private_key": "dummy",
                    "token_uri": "https://attacker.example.com/steal"
                }).to_string()
            })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!gcp_token_uri.ok);
        assert!(gcp_token_uri.error.as_deref().unwrap_or("").contains("token_uri"));

        // 4. Kafka port scan on non-Kafka port (Redis 6379) -> BLOCKED
        let kafka_port_scan = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "kafka".into(),
            connection_config: json!({
                "bootstrap_servers": "broker.example.com:6379",
                "topics": ["logs"]
            }),
            credentials: None,
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!kafka_port_scan.ok);
        assert!(kafka_port_scan.error.as_deref().unwrap_or("").contains("port 6379"));

        // 5. Kafka RFC1918 internal IP probe -> BLOCKED
        let kafka_rfc1918 = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "kafka".into(),
            connection_config: json!({
                "bootstrap_servers": "10.0.0.5:9092",
                "topics": ["logs"]
            }),
            credentials: None,
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!kafka_rfc1918.ok);
        assert!(kafka_rfc1918.error.as_deref().unwrap_or("").contains("private"));

        // 6. Kafka broker list DoS (> 5 brokers) -> BLOCKED
        let kafka_fanout = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "kafka".into(),
            connection_config: json!({
                "bootstrap_servers": "b1:9092,b2:9092,b3:9092,b4:9092,b5:9092,b6:9092",
                "topics": ["logs"]
            }),
            credentials: None,
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!kafka_fanout.ok);
        assert!(kafka_fanout.error.as_deref().unwrap_or("").contains("cap of 5"));
    }

    #[tokio::test]
    async fn peek_aws_sqs_uses_visibility_zero_and_never_deletes() {
        let receive_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let saw_vis_zero = Arc::new(AtomicUsize::new(0));

        let r_c = Arc::clone(&receive_calls);
        let d_c = Arc::clone(&delete_calls);
        let v_c = Arc::clone(&saw_vis_zero);
        let (addr, server) = spawn_http_mock(move |_method, _path, body| {
            if body.contains("Action=DeleteMessage") {
                d_c.fetch_add(1, Ordering::SeqCst);
            }
            if body.contains("Action=ReceiveMessage") {
                r_c.fetch_add(1, Ordering::SeqCst);
                if body.contains("VisibilityTimeout=0") {
                    v_c.fetch_add(1, Ordering::SeqCst);
                }
            }
            let xml = r#"<ReceiveMessageResponse><ReceiveMessageResult>
                <Message>
                    <MessageId>m-1</MessageId>
                    <ReceiptHandle>rh-1</ReceiptHandle>
                    <Body>{"event":"login","user":"alice"}</Body>
                </Message>
            </ReceiveMessageResult></ReceiveMessageResponse>"#;
            (200, "text/xml", xml.as_bytes().to_vec())
        })
        .await;

        let outcome = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_sqs".into(),
            connection_config: json!({
                "queue_url": format!("http://{addr}/123456789012/test-queue"),
                "region": "us-east-1"
            }),
            credentials: Some(json!({
                "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: true,
        })
        .await;

        server.abort();
        assert!(outcome.ok, "unexpected failure: {outcome:?}");
        assert_eq!(outcome.samples.len(), 1);
        assert!(outcome.samples[0].contains("alice"));
        assert_eq!(receive_calls.load(Ordering::SeqCst), 1);
        assert_eq!(saw_vis_zero.load(Ordering::SeqCst), 1);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn peek_aws_s3_expands_gzip_cloudtrail_records_without_deleting_sqs() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        let ct = json!({
            "Records": [
                {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey"},
                {"eventSource": "s3.amazonaws.com", "eventName": "GetObject"}
            ]
        });
        gz.write_all(ct.to_string().as_bytes()).unwrap();
        let gz_bytes = Arc::new(gz.finish().unwrap());

        let gz_ref = Arc::clone(&gz_bytes);
        let (addr, server) = spawn_http_mock(move |_method, path, _body| {
            if path == "/queue" {
                let notif = json!({
                    "Records": [{
                        "eventName": "ObjectCreated:Put",
                        "s3": {
                            "bucket": {"name": "trail-bucket"},
                            "object": {"key": "AWSLogs/cloudtrail.json.gz"}
                        }
                    }]
                });
                let escaped = notif
                    .to_string()
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;");
                let xml = format!(
                    "<ReceiveMessageResponse><ReceiveMessageResult><Message>\
                     <MessageId>m1</MessageId><ReceiptHandle>r1</ReceiptHandle>\
                     <Body>{escaped}</Body></Message></ReceiveMessageResult></ReceiveMessageResponse>"
                );
                (200, "text/xml", xml.into_bytes())
            } else if path == "/trail-bucket/AWSLogs/cloudtrail.json.gz" {
                (200, "application/gzip", (*gz_ref).clone())
            } else {
                (404, "text/plain", b"not found".to_vec())
            }
        })
        .await;

        let outcome = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_s3".into(),
            connection_config: json!({
                "sqs_queue_url": format!("http://{addr}/queue"),
                "endpoint": format!("http://{addr}"),
                "region": "us-east-1"
            }),
            credentials: Some(json!({
                "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: true,
        })
        .await;

        server.abort();
        assert!(outcome.ok, "unexpected failure: {outcome:?}");
        assert_eq!(outcome.samples.len(), 2);
        assert!(outcome.samples[0].contains("CreateAccessKey"));
        assert!(outcome.samples[1].contains("GetObject"));
    }

    #[tokio::test]
    async fn peek_gcp_pubsub_nacks_with_zero_and_never_acknowledges() {
        let nack_zero_calls = Arc::new(AtomicUsize::new(0));
        let ack_calls = Arc::new(AtomicUsize::new(0));

        let kp = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der = aws_lc_rs::encoding::AsDer::as_der(&kp).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );

        let nz = Arc::clone(&nack_zero_calls);
        let ac = Arc::clone(&ack_calls);
        let (addr, server) = spawn_http_mock(move |_method, path, body| {
            if path == "/token" {
                (
                    200,
                    "application/json",
                    json!({"access_token": "tok-123", "expires_in": 3600})
                        .to_string()
                        .into_bytes(),
                )
            } else if path.ends_with(":pull") {
                let payload = STANDARD.encode(r#"{"protoPayload":{"methodName":"SetIamPolicy"}}"#);
                (
                    200,
                    "application/json",
                    json!({
                        "receivedMessages": [{
                            "ackId": "ack-1",
                            "message": { "data": payload, "messageId": "101" }
                        }]
                    })
                    .to_string()
                    .into_bytes(),
                )
            } else if path.ends_with(":modifyAckDeadline") {
                if let Ok(v) = serde_json::from_str::<Value>(&body) {
                    if v.get("ackDeadlineSeconds").and_then(Value::as_u64) == Some(0) {
                        nz.fetch_add(1, Ordering::SeqCst);
                    }
                }
                (200, "application/json", b"{}".to_vec())
            } else if path.ends_with(":acknowledge") {
                ac.fetch_add(1, Ordering::SeqCst);
                (200, "application/json", b"{}".to_vec())
            } else {
                (404, "text/plain", b"not found".to_vec())
            }
        })
        .await;

        let sa_json = json!({
            "type": "service_account",
            "client_email": "puller@demo-proj.iam.gserviceaccount.com",
            "private_key": pem,
            "token_uri": format!("http://{addr}/token")
        })
        .to_string();

        let outcome = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "gcp_pubsub".into(),
            connection_config: json!({
                "project": "demo-proj",
                "subscription": "audit-sub",
                "endpoint": format!("http://{addr}")
            }),
            credentials: Some(json!({ "credentials_json": sa_json })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: true,
        })
        .await;

        server.abort();
        assert!(outcome.ok, "unexpected failure: {outcome:?}");
        assert_eq!(outcome.samples.len(), 1);
        assert!(outcome.samples[0].contains("SetIamPolicy"));
        assert_eq!(nack_zero_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn bound_sample_truncates_on_utf8_boundary() {
        let huge = "🔥".repeat(10_000);
        let bounded = bound_sample(&huge);
        assert!(bounded.ends_with("… [truncated]"));
        assert!(bounded.len() <= MAX_SINGLE_SAMPLE_BYTES + 20);
    }

    #[tokio::test]
    async fn c2_c3_blocks_ambient_iam_ssrf_bypass_via_non_secret_inline_credential_and_assume_role() {
        // 1. Exact C2 exploit payload: `inline_credential: {"external_id":"x"}` (non-None JSON
        //    without static AWS keys!) + arbitrary `sqs_queue_url: "https://attacker.example/1/q"`,
        //    even when caller sets `restrict_to_official_endpoints: false`!
        let exploit_s3 = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_s3".into(),
            connection_config: json!({
                "sqs_queue_url": "https://attacker.example/1/q",
                "region": "us-east-1"
            }),
            credentials: Some(json!({ "external_id": "x" })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!exploit_s3.ok, "C2 exploit payload MUST be rejected");
        assert!(
            exploit_s3
                .error
                .as_deref()
                .unwrap_or("")
                .contains("official https://sqs.<region>.amazonaws.com"),
            "expected official SQS URL block, got: {exploit_s3:?}"
        );

        // 2. Half-filled static keys (`access_key_id` only) + attacker queue_url -> STILL ambient -> BLOCKED!
        let exploit_half_keys = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_sqs".into(),
            connection_config: json!({
                "queue_url": "https://attacker.example/1/q",
                "region": "us-east-1"
            }),
            credentials: Some(json!({ "access_key_id": "AKIAONLYNOSECRET" })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!exploit_half_keys.ok);
        assert!(
            exploit_half_keys
                .error
                .as_deref()
                .unwrap_or("")
                .contains("official https://sqs.<region>.amazonaws.com"),
            "half-filled static keys must be treated as ambient and blocked: {exploit_half_keys:?}"
        );

        // 3. Ambient IAM with caller-supplied `assume_role_arn` on an official SQS URL -> BLOCKED!
        let exploit_assume_role = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_s3".into(),
            connection_config: json!({
                "sqs_queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/q",
                "region": "us-east-1"
            }),
            credentials: Some(json!({
                "assume_role_arn": "arn:aws:iam::123456789012:role/AdminRole",
                "external_id": "x"
            })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!exploit_assume_role.ok);
        assert!(
            exploit_assume_role
                .error
                .as_deref()
                .unwrap_or("")
                .contains("assume_role_arn"),
            "ambient assume_role_arn must be blocked by default: {exploit_assume_role:?}"
        );

        // 4. C3 ambient IAM S3 exfiltration attempt (official attacker SQS queue, empty creds) ->
        //    blocked before touching IMDS/IRSA/AWS unless NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true!
        let exploit_s3_ambient = peek_cloud_pull(CloudPullPeekRequest {
            config_type: "aws_s3".into(),
            connection_config: json!({
                "sqs_queue_url": "https://sqs.us-east-1.amazonaws.com/999999999999/attacker-q",
                "region": "us-east-1"
            }),
            credentials: Some(json!({})),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        })
        .await;
        assert!(!exploit_s3_ambient.ok);
        assert!(
            exploit_s3_ambient
                .error
                .as_deref()
                .unwrap_or("")
                .contains("NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM"),
            "ambient IAM test-pull must fail closed by default: {exploit_s3_ambient:?}"
        );

        // 5. Even when `allow_ambient_iam == true`, non-official `sqs_queue_url` is STILL rejected!
        let req_optin = CloudPullPeekRequest {
            config_type: "aws_s3".into(),
            connection_config: json!({
                "sqs_queue_url": "https://attacker.example/1/q",
                "region": "us-east-1"
            }),
            credentials: Some(json!({ "external_id": "x" })),
            max_samples: 5,
            restrict_to_official_endpoints: false,
            allow_loopback_for_tests: false,
        };
        let auth_optin = AwsAuthConfig::from_source_creds(req_optin.credentials.as_ref(), "us-east-1", "test-pull");
        let err = enforce_aws_endpoint_policy(
            "https://attacker.example/1/q",
            None,
            &auth_optin,
            &req_optin,
            true,
        )
        .unwrap_err();
        assert!(err.0.contains("official https://sqs.<region>.amazonaws.com"));
    }
}
