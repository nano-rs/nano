// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scheduler Service
//!
//! Manages scheduled data fetch jobs including creation, execution,
//! and background scheduling.
//!
//! Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use thiserror::Error;
use tracing::{info, instrument, warn};
use uuid::Uuid;

use crate::inputlookup::SsrfValidator;
use crate::shutdown::ShutdownToken;

use super::repository::{JobStats, SchedulerRepository, SchedulerRepositoryError};
use super::types::*;

/// Maximum response size for scheduled fetches on large (>10 GiB) hosts (500 MiB).
/// Scaled down automatically on smaller containers (`64 MiB` on `<= 5_120 MiB`,
/// `256 MiB` on `<= 10_240 MiB`) and overridable via `NANO_SCHEDULER_MAX_RESPONSE_BYTES`.
const SCHEDULER_MAX_RESPONSE_SIZE: usize = 500 * 1024 * 1024;
const SCHEDULER_MAX_RESPONSE_SIZE_SMALL: usize = 64 * 1024 * 1024;
const SCHEDULER_MAX_RESPONSE_SIZE_MEDIUM: usize = 256 * 1024 * 1024;

fn detect_effective_container_memory_mib() -> Option<u64> {
    const MIB: u64 = 1024 * 1024;
    let cgroup_bytes = crate::system_health::read_local_process_memory().cgroup_limit_bytes;
    let host_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?;
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                Some(kb.saturating_mul(1024))
            })
        });
    let effective = match (cgroup_bytes, host_bytes) {
        (Some(cg), Some(host)) => Some(cg.min(host)),
        (Some(cg), None) => Some(cg),
        (None, Some(host)) => Some(host),
        (None, None) => None,
    }?;
    Some((effective / MIB).max(1))
}

fn default_scheduler_max_response_bytes_for_mem_mib(mem_mib: Option<u64>) -> usize {
    match mem_mib {
        Some(mib) if mib <= 5_120 => SCHEDULER_MAX_RESPONSE_SIZE_SMALL,
        Some(mib) if mib <= 10_240 => SCHEDULER_MAX_RESPONSE_SIZE_MEDIUM,
        _ => SCHEDULER_MAX_RESPONSE_SIZE,
    }
}

fn resolve_scheduler_max_response_size<F>(lookup: F, mem_mib: Option<u64>) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = lookup("NANO_SCHEDULER_MAX_RESPONSE_BYTES") {
        if let Some(bytes) = crate::system_health::parse_human_byte_size(&raw) {
            if bytes > 0 {
                return usize::try_from(bytes).unwrap_or(usize::MAX).max(1);
            }
        }
    }
    default_scheduler_max_response_bytes_for_mem_mib(mem_mib)
}

fn scheduler_max_response_size() -> usize {
    static EFFECTIVE_MEM_MIB: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    let mem_mib = *EFFECTIVE_MEM_MIB.get_or_init(detect_effective_container_memory_mib);
    resolve_scheduler_max_response_size(|key| std::env::var(key).ok(), mem_mib)
}

/// Request timeout for scheduled fetches (30 minutes)
/// Longer than typical since large feeds may take time to download
const SCHEDULER_FETCH_TIMEOUT_SECS: u64 = 30 * 60;

/// How much of a non-2xx feed response is kept for the run error. The read is
/// capped a little higher so the character-boundary cut has room.
const ERROR_EXCERPT_BYTES: usize = 200;
const ERROR_EXCERPT_READ_BYTES: usize = 4 * 1024;

#[derive(Error, Debug)]
pub enum SchedulerError {
    #[error("Repository error: {0}")]
    RepositoryError(#[from] SchedulerRepositoryError),

    #[error("Invalid cron expression: {0}")]
    InvalidCron(String),

    #[error("Job not found: {0}")]
    NotFound(Uuid),

    #[error("Fetch error: {0}")]
    FetchError(String),

    #[error("Upload error: {0}")]
    UploadError(String),

    #[error("Job is already running")]
    AlreadyRunning,

    #[error("Distributed job claim was lost")]
    ClaimLost,

    #[error("URL blocked by SSRF protection: {0}")]
    SsrfBlocked(String),

    #[error("Outbound scheduled fetches are disabled in air-gapped mode (AIRGAP_MODE=true)")]
    AirGapDisabled,
}

/// Scheduler service for managing scheduled data fetch jobs
#[derive(Clone)]
pub struct SchedulerService {
    pool: PgPool,
    repository: SchedulerRepository,
    node_id: Option<String>,
}

impl SchedulerService {
    /// Create a new scheduler service
    pub fn new(pool: PgPool) -> Self {
        Self {
            repository: SchedulerRepository::new(pool.clone()),
            pool,
            node_id: None,
        }
    }

    /// Create a scheduler service with a node ID for distributed claiming
    pub fn with_node_id(pool: PgPool, node_id: String) -> Self {
        Self {
            repository: SchedulerRepository::new(pool.clone()),
            pool,
            node_id: Some(node_id),
        }
    }

    /// Create a new scheduled job
    #[instrument(skip(self, job))]
    pub async fn create_job(&self, job: NewScheduledJob) -> Result<ScheduledJob, SchedulerError> {
        // Validate cron expression
        validate_cron(&job.cron_expression)?;

        // Calculate next run time
        let next_run_at = calculate_next_run(&job.cron_expression)?;

        info!(
            name = %job.name,
            cron = %job.cron_expression,
            next_run = ?next_run_at,
            "Creating scheduled job"
        );

        Ok(self.repository.create_job(&job, next_run_at).await?)
    }

    /// Get a scheduled job by ID
    #[instrument(skip(self))]
    pub async fn get_job(&self, id: Uuid) -> Result<ScheduledJob, SchedulerError> {
        Ok(self.repository.get_job(id).await?)
    }

    /// List all scheduled jobs with optional filters
    #[instrument(skip(self))]
    pub async fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<ScheduledJob>, SchedulerError> {
        Ok(self.repository.list_jobs(filter).await?)
    }

    /// Update a scheduled job
    #[instrument(skip(self, update))]
    pub async fn update_job(
        &self,
        id: Uuid,
        update: UpdateScheduledJob,
    ) -> Result<ScheduledJob, SchedulerError> {
        // If cron expression is being updated, validate it
        let next_run_at = if let Some(ref cron) = update.cron_expression {
            validate_cron(cron)?;
            calculate_next_run(cron)?
        } else {
            None
        };

        Ok(self.repository.update_job(id, &update, next_run_at).await?)
    }

    /// Delete a scheduled job
    #[instrument(skip(self))]
    pub async fn delete_job(&self, id: Uuid) -> Result<bool, SchedulerError> {
        Ok(self.repository.delete_job(id).await?)
    }

    /// Enable a scheduled job
    #[instrument(skip(self))]
    pub async fn enable_job(&self, id: Uuid) -> Result<ScheduledJob, SchedulerError> {
        let job = self.repository.get_job(id).await?;
        let next_run_at = calculate_next_run(&job.cron_expression)?;
        Ok(self.repository.enable_job(id, next_run_at).await?)
    }

    /// Disable a scheduled job
    #[instrument(skip(self))]
    pub async fn disable_job(&self, id: Uuid) -> Result<ScheduledJob, SchedulerError> {
        Ok(self.repository.disable_job(id).await?)
    }

    /// Get job statistics
    #[instrument(skip(self))]
    pub async fn get_stats(&self) -> Result<JobStats, SchedulerError> {
        Ok(self.repository.get_job_stats().await?)
    }

    /// Get the ingestion job for a lookup table (if any)
    #[instrument(skip(self))]
    pub async fn get_job_for_lookup_table(
        &self,
        lookup_table_name: &str,
    ) -> Result<Option<ScheduledJob>, SchedulerError> {
        Ok(self
            .repository
            .get_job_by_lookup_table(lookup_table_name)
            .await?)
    }

    /// Delete the ingestion job for a lookup table
    #[instrument(skip(self))]
    pub async fn delete_job_for_lookup_table(
        &self,
        lookup_table_name: &str,
    ) -> Result<bool, SchedulerError> {
        Ok(self
            .repository
            .delete_job_by_lookup_table(lookup_table_name)
            .await?)
    }

    /// Trigger the ingestion job for a lookup table
    #[instrument(skip(self))]
    pub async fn trigger_job_for_lookup_table(
        &self,
        lookup_table_name: &str,
    ) -> Result<JobExecution, SchedulerError> {
        let job = self
            .repository
            .get_job_by_lookup_table(lookup_table_name)
            .await?
            .ok_or_else(|| SchedulerError::NotFound(Uuid::nil()))?;

        if job.last_run_status == Some(JobStatus::Running) {
            return Err(SchedulerError::AlreadyRunning);
        }

        info!(job_id = %job.id, lookup_table = %lookup_table_name, "Manually triggering ingestion for lookup table");
        self.execute_job(&job).await
    }

    /// Manually trigger a job execution
    #[instrument(skip(self))]
    pub async fn trigger_job(&self, id: Uuid) -> Result<JobExecution, SchedulerError> {
        let job = self.repository.get_job(id).await?;

        // Check if job is already running
        if job.last_run_status == Some(JobStatus::Running) {
            return Err(SchedulerError::AlreadyRunning);
        }

        info!(job_id = %id, name = %job.name, "Manually triggering job");

        // Execute the job
        self.execute_job(&job).await
    }

    /// Execute a scheduled job
    #[instrument(skip(self, job), fields(job_id = %job.id, job_name = %job.name))]
    pub async fn execute_job(&self, job: &ScheduledJob) -> Result<JobExecution, SchedulerError> {
        let execution = JobExecution::running(job.id);

        // Mark job as running
        self.repository.mark_job_running(job.id).await?;

        // Execute the job with retry logic
        let result = self.execute_with_retry(job, Uuid::now_v7(), None).await;

        // Calculate next run time
        let next_run_at = if job.enabled {
            calculate_next_run(&job.cron_expression)?
        } else {
            None
        };

        // Update job status based on result
        match result {
            Ok((records_processed, records_ingested)) => {
                self.repository
                    .update_job_status(job.id, JobStatus::Success, None, next_run_at)
                    .await?;

                info!(
                    job_id = %job.id,
                    records_processed,
                    records_ingested,
                    "Job completed successfully"
                );

                Ok(execution.success(records_processed, records_ingested))
            }
            Err(e) => {
                let error_msg = e.to_string();
                self.repository
                    .update_job_status(job.id, JobStatus::Failed, Some(&error_msg), next_run_at)
                    .await?;

                warn!(job_id = %job.id, error = %error_msg, "Job failed");

                Ok(execution.failed(error_msg))
            }
        }
    }

    /// Execute job with retry logic
    async fn execute_with_retry(
        &self,
        job: &ScheduledJob,
        run_id: Uuid,
        claim: Option<(&str, i64)>,
    ) -> Result<(usize, usize), SchedulerError> {
        let mut last_error = None;
        let retry_policy = job.retry_policy.bounded();
        let max_attempts = retry_policy.max_retries + 1;

        for attempt in 1..=max_attempts {
            info!(
                job_id = %job.id,
                attempt,
                max_attempts,
                "Starting job execution attempt"
            );

            match self.fetch_and_process(job, run_id, claim).await {
                Ok(result) => {
                    if attempt > 1 {
                        info!(
                            job_id = %job.id,
                            attempt,
                            "Job succeeded after retry"
                        );
                    }
                    return Ok(result);
                }
                Err(e)
                    if matches!(
                        e,
                        SchedulerError::ClaimLost | SchedulerError::AirGapDisabled
                    ) =>
                {
                    return Err(e)
                }
                Err(e) => {
                    let error_msg = e.to_string();
                    last_error = Some(e);

                    if attempt < max_attempts {
                        warn!(
                            job_id = %job.id,
                            attempt,
                            max_attempts,
                            delay_secs = retry_policy.retry_delay_secs,
                            error = %error_msg,
                            "Job attempt failed, will retry after delay"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(
                            retry_policy.retry_delay_secs,
                        ))
                        .await;
                    } else {
                        warn!(
                            job_id = %job.id,
                            attempt,
                            max_attempts,
                            error = %error_msg,
                            "Job failed after all retry attempts"
                        );
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| SchedulerError::FetchError("Unknown error".to_string())))
    }

    /// Fetch data from URL and process it
    async fn fetch_and_process(
        &self,
        job: &ScheduledJob,
        run_id: Uuid,
        claim: Option<(&str, i64)>,
    ) -> Result<(usize, usize), SchedulerError> {
        // Air-gap transport chokepoint: refuse outbound scheduled fetches before
        // any DNS resolution or TCP connect when AIRGAP_MODE=true.
        ensure_scheduler_egress_allowed(crate::ai_provider::airgap_mode_enabled())?;

        info!(
            job_id = %job.id,
            url = %super::secrets::redact_url_for_audit(&job.url),
            "Fetching data from URL"
        );

        // NAN-2018 + WS4: SSRF-validate, resolve, and DNS-pin EVERY hop
        // (including redirects), refuse HTTPS -> HTTP downgrades, and strip
        // auth headers whenever a redirect crosses origin boundaries.
        //
        // Connection vault consolidation (backward-compatible):
        // - When `connection_id` is `Some(cid)`, decrypt from `cloud_credentials`
        //   (fail-closed if missing or undecryptable!), map vault auth fields to
        //   HTTP headers, then overlay any explicit `job.auth_headers`.
        // - When `connection_id` is `None`, run the existing `auth_headers` path
        //   100% unchanged.
        let auth_headers: Option<Vec<(String, String)>> = if let Some(cid) = job.connection_id {
            let crypto = crate::crypto::EncryptionService::try_from_env().map_err(|e| {
                SchedulerError::FetchError(format!(
                    "Failed to resolve vault connection {cid}: {e}"
                ))
            })?;
            let cred_repo =
                crate::credentials::CredentialRepository::with_crypto(self.pool.clone(), crypto);
            let payload = cred_repo.get_decrypted(cid).await.map_err(|e| {
                SchedulerError::FetchError(format!(
                    "Failed to resolve vault connection {cid}: {e}"
                ))
            })?;
            let _ = cred_repo.mark_used(cid).await;
            let resolved =
                build_auth_headers_from_credential(&payload, job.auth_headers.as_ref())?;
            if resolved.is_empty() {
                return Err(SchedulerError::FetchError(format!(
                    "vault connection {cid} produced no usable auth headers"
                )));
            }
            Some(resolved)
        } else {
            job.auth_headers
                .as_ref()
                .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        };
        let response = SsrfValidator::http_allowed_validator()
            .get_with_pinned_redirects(
                &job.url,
                std::time::Duration::from_secs(SCHEDULER_FETCH_TIMEOUT_SECS),
                crate::inputlookup::ProxyPolicy::Direct,
                5,
                auth_headers.as_deref(),
            )
            .await
            .map_err(|e| match e {
                crate::inputlookup::PinnedFetchError::Ssrf(ssrf) => {
                    SchedulerError::SsrfBlocked(ssrf.to_string())
                }
                crate::inputlookup::PinnedFetchError::Http(he) if he.is_timeout() => {
                    SchedulerError::FetchError("Request timed out".to_string())
                }
                crate::inputlookup::PinnedFetchError::Http(he) if he.is_connect() => {
                    SchedulerError::FetchError(format!("Connection failed: {}", he.without_url()))
                }
                // The URL can carry a key; the error is stored and shown.
                crate::inputlookup::PinnedFetchError::Http(he) => {
                    SchedulerError::FetchError(he.without_url().to_string())
                }
                other => SchedulerError::FetchError(other.to_string()),
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(http_status_error(status, response).await);
        }

        let max_response_size = scheduler_max_response_size();

        // Check Content-Length header before downloading (if available)
        if let Some(content_length) = response.content_length() {
            if content_length > max_response_size as u64 {
                return Err(SchedulerError::FetchError(format!(
                    "Response too large: Content-Length {} bytes exceeds maximum of {} bytes",
                    content_length, max_response_size
                )));
            }
        }

        // Validate Content-Type matches expected format
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let expected_format = &job.parser_config.format;
        if !is_content_type_compatible(content_type, expected_format) {
            warn!(
                job_id = %job.id,
                content_type = content_type,
                expected_format = ?expected_format,
                "Content-Type mismatch - proceeding with caution"
            );
        }

        // Stream with a running byte count: the Content-Length check above
        // does nothing for a chunked response (security review 2026-11-08).
        let content = crate::http_body::read_capped(response, max_response_size)
            .await
            .map_err(|e| match e {
                crate::http_body::BodyReadError::TooLarge { limit, .. } => {
                    SchedulerError::FetchError(format!(
                        "Response too large: exceeds maximum of {limit} bytes"
                    ))
                }
                crate::http_body::BodyReadError::Transport(e) => {
                    SchedulerError::FetchError(format!(
                        "Failed to read response body: {}",
                        e.without_url()
                    ))
                }
            })?;

        info!(
            job_id = %job.id,
            content_size = content.len(),
            "Data fetched successfully"
        );

        // Validate content size
        if content.is_empty() {
            return Err(SchedulerError::FetchError(
                "Empty response received".to_string(),
            ));
        }

        if content.len() > max_response_size {
            return Err(SchedulerError::FetchError(format!(
                "Response too large: {} bytes exceeds maximum of {} bytes",
                content.len(),
                max_response_size
            )));
        }

        // Transparently decompress bounded `.zip` / `.gz` feeds before format
        // validation, header detection, and upload (zero-copy for plain payloads).
        // Cap decompression to `min(max_response_size, MAX_FILE_SIZE)` so
        // `UploadService::upload` cannot fail on an oversized decompressed body,
        // and reject nested archives so no second decompression pass can occur.
        let max_decompressed = max_response_size.min(crate::upload::MAX_FILE_SIZE);
        let content = match crate::upload::decompress_bounded(
            &content,
            *expected_format,
            max_decompressed,
        )
        .map_err(|e| SchedulerError::FetchError(format!("Failed to decompress response: {e}")))?
        {
            std::borrow::Cow::Borrowed(_) => content,
            std::borrow::Cow::Owned(decompressed) => decompressed,
        };

        if content.is_empty() {
            return Err(SchedulerError::FetchError(
                "Empty response received after decompression".to_string(),
            ));
        }
        if crate::upload::is_archive(&content) {
            return Err(SchedulerError::FetchError(
                "Nested compressed archives are not supported".to_string(),
            ));
        }

        // Basic content format validation
        validate_content_format(&content, expected_format)?;

        // Fence the external write as close to its side-effect boundary as
        // possible. A reclaimed generation must never publish or complete.
        if let Some((node_id, generation)) = claim {
            let renewed = self
                .renew_job_claim_bounded(job.id, node_id, generation)
                .await?;
            if !renewed {
                return Err(SchedulerError::ClaimLost);
            }
        }

        // Resolve the first fetched payload once, then store that choice for
        // later runs. Explicit user settings remain authoritative.
        let mut parser_config = job.parser_config.clone();
        let detected_header = if parser_config.format == crate::upload::FileFormat::Csv && parser_config.has_header.is_none() {
            let value = crate::upload::FileParser::resolve_has_header(&content, &parser_config);
            parser_config.has_header = Some(value);
            Some(value)
        } else {
            None
        };

        // Process through upload service (move `content` directly to avoid doubling peak RAM).
        let upload_service = crate::upload::UploadService::new(self.pool.clone());
        let upload_request = crate::upload::UploadRequest {
            filename: format!("scheduled_{}_{}.data", job.name, Utc::now().timestamp()),
            content,
            destination: job.destination.clone(),
            config: parser_config,
            idempotency_key: Some(run_id),
        };

        let result = upload_service
            .upload(upload_request)
            .await
            .map_err(|e| SchedulerError::UploadError(e.to_string()))?;

        if let Some(has_header) = detected_header {
            if let Err(error) = self.repository.persist_detected_header(job.id, has_header).await {
                warn!(job_id = %job.id, ?error, "Could not persist detected lookup header setting");
            }
        }

        Ok((result.records_processed, result.records_ingested))
    }

    async fn maintain_job_lease(
        &self,
        job_id: Uuid,
        node_id: &str,
        generation: i64,
        stale_timeout_secs: i64,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), SchedulerError> {
        let renew_interval =
            std::time::Duration::from_secs((stale_timeout_secs.max(3) as u64 / 3).max(1));
        loop {
            tokio::select! {
                _ = &mut stop => return Ok(()),
                _ = tokio::time::sleep(renew_interval) => {
                    match self.renew_job_claim_bounded(job_id, node_id, generation).await {
                        Ok(true) => {}
                        Ok(false) => return Err(SchedulerError::ClaimLost),
                        Err(error) => {
                            warn!(job_id = %job_id, error = %error, "Scheduled-job lease renewal failed closed");
                            return Err(error.into());
                        }
                    }
                }
            }
        }
    }

    async fn renew_job_claim_bounded(
        &self,
        job_id: Uuid,
        node_id: &str,
        generation: i64,
    ) -> Result<bool, SchedulerError> {
        let timeout = Self::claim_database_timeout();
        let timeout_secs = timeout.as_secs();
        match tokio::time::timeout(
            timeout,
            self.repository.renew_job_claim(job_id, node_id, generation),
        )
        .await
        {
            Ok(result) => Ok(result?),
            Err(_) => {
                warn!(
                    job_id = %job_id,
                    generation,
                    timeout_secs,
                    "Scheduled-job lease renewal timed out; abandoning execution"
                );
                Err(SchedulerError::ClaimLost)
            }
        }
    }

    fn claim_database_timeout() -> std::time::Duration {
        let timeout_secs = std::env::var("SCHEDULER_LEASE_RENEW_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(5)
            .max(1);
        std::time::Duration::from_secs(timeout_secs)
    }

    async fn execute_claimed_job(
        &self,
        job: &ScheduledJob,
        node_id: &str,
        stale_timeout_secs: i64,
    ) -> Result<(usize, usize), SchedulerError> {
        let run_id = job.claim_run_id.ok_or(SchedulerError::ClaimLost)?;
        let generation = job.claim_generation;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let execution = self.execute_with_retry(job, run_id, Some((node_id, generation)));
        let lease =
            self.maintain_job_lease(job.id, node_id, generation, stale_timeout_secs, stop_rx);
        tokio::pin!(execution);
        tokio::pin!(lease);

        tokio::select! {
            result = &mut execution => {
                let _ = stop_tx.send(());
                lease.await?;
                result
            }
            lease_result = &mut lease => {
                lease_result?;
                Err(SchedulerError::ClaimLost)
            }
        }
    }

    /// Get jobs that are due to run
    #[instrument(skip(self))]
    pub async fn get_due_jobs(&self) -> Result<Vec<ScheduledJob>, SchedulerError> {
        Ok(self.repository.get_due_jobs().await?)
    }

    /// Run the scheduler loop (for background task).
    ///
    /// If a node_id is configured, uses SKIP LOCKED claiming for distributed execution.
    /// Otherwise falls back to the legacy get_due_jobs + mark_running pattern.
    pub async fn run_scheduler_loop(&self, poll_interval_secs: u64) {
        self.run_scheduler_loop_with_shutdown(poll_interval_secs, &ShutdownToken::new())
            .await;
    }

    /// Pure concurrency cap for scheduled inputlookup / BulkFeed jobs:
    /// - ClickHouse (`!nano_mode`): stays strictly at `1` to preserve ClickHouse mutation/HTTP pacing.
    /// - `nano/spool` (`nano_mode`): defaults to `2` on `<= 8 GiB` pods (so 6–8 GiB `jobs` pods do
    ///   not hold 4 × 256 MiB raw feed buffers simultaneously) and `4` above `8 GiB`, with explicit
    ///   `NANO_SCHEDULER_MAX_CONCURRENT_JOBS` override clamped to `1..=8`.
    pub fn max_concurrent_jobs_for(
        nano_mode: bool,
        mem_mib: u64,
        env_override: Option<&str>,
    ) -> usize {
        if !nano_mode {
            return 1;
        }
        if let Some(raw) = env_override {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
                if let Ok(parsed) = trimmed.parse::<usize>() {
                    return parsed.clamp(1, 8);
                }
            }
        }
        if mem_mib <= 8_192 { 2 } else { 4 }
    }

    fn configured_max_concurrent_jobs() -> usize {
        let nano_mode = crate::enrichment::nano_feeds::is_nano_ocsf_mode();
        let env_override = std::env::var("NANO_SCHEDULER_MAX_CONCURRENT_JOBS").ok();
        let mem_mib = nano_budget::RuntimeResourceBudget::detect().memory_mib();
        Self::max_concurrent_jobs_for(nano_mode, mem_mib, env_override.as_deref())
    }

    async fn execute_and_release_claimed_job(
        &self,
        job: ScheduledJob,
        node_id: &str,
        stale_timeout_secs: i64,
    ) {
        let result = self
            .execute_claimed_job(&job, node_id, stale_timeout_secs)
            .await;

        let next_run_at = if job.enabled {
            calculate_next_run(&job.cron_expression).ok().flatten()
        } else {
            None
        };

        let (status, error_msg) = match result {
            Ok((records_processed, records_ingested)) => {
                info!(
                    job_id = %job.id,
                    records_processed,
                    records_ingested,
                    "Job completed successfully"
                );
                (super::types::JobStatus::Success, None)
            }
            Err(e) => {
                let msg = e.to_string();
                warn!(job_id = %job.id, error = %msg, "Job failed");
                (super::types::JobStatus::Failed, Some(msg))
            }
        };

        match tokio::time::timeout(
            Self::claim_database_timeout(),
            self.repository.release_job_claim(
                job.id,
                node_id,
                job.claim_generation,
                status,
                error_msg.as_deref(),
                next_run_at,
            ),
        )
        .await
        {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => warn!(
                job_id = %job.id,
                generation = job.claim_generation,
                "Skipped stale scheduled-job completion"
            ),
            Ok(Err(e)) => {
                warn!(job_id = %job.id, "Failed to release job claim: {}", e)
            }
            Err(_) => warn!(
                job_id = %job.id,
                generation = job.claim_generation,
                "Timed out completing scheduled-job claim"
            ),
        }
    }

    /// Run the scheduler until cancellation, draining jobs already claimed by this node.
    pub async fn run_scheduler_loop_with_shutdown(
        &self,
        poll_interval_secs: u64,
        shutdown: &ShutdownToken,
    ) {
        // Stale timeout for scheduled jobs is longer (45 min) since feed fetches can be slow
        let minimum_stale_timeout = Self::claim_database_timeout()
            .as_secs()
            .saturating_mul(3)
            .min(i64::MAX as u64) as i64;
        let stale_timeout_secs: i64 = std::env::var("SCHEDULER_JOB_STALE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2700)
            .max(3)
            .max(minimum_stale_timeout); // 45 minutes by default

        let max_concurrent = Self::configured_max_concurrent_jobs();
        if let Some(ref node_id) = self.node_id {
            info!(
                poll_interval_secs,
                node_id = %node_id,
                max_concurrent,
                "Starting distributed scheduler loop (SKIP LOCKED)"
            );
        } else {
            info!(
                poll_interval_secs,
                max_concurrent,
                "Starting scheduler loop (legacy)"
            );
        }

        let mut inflight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

        loop {
            if shutdown.is_cancelled() {
                break;
            }

            let mut ran_distributed_job = false;
            if let Some(ref node_id) = self.node_id {
                if max_concurrent <= 1 {
                    // ClickHouse mode: claim strictly 1 job at a time and execute serially so
                    // a later feed never ages behind a slow fetch and ClickHouse mutation pacing
                    // stays untouched.
                    let claim = self
                        .repository
                        .claim_due_jobs(1, node_id, stale_timeout_secs);
                    match shutdown.run_until_cancelled(claim).await {
                        None => break,
                        Some(Ok(jobs)) => {
                            ran_distributed_job = !jobs.is_empty();
                            if !jobs.is_empty() {
                                info!(job_count = jobs.len(), node_id = %node_id, "Claimed due jobs");
                            }
                            for job in jobs {
                                self.execute_and_release_claimed_job(
                                    job,
                                    node_id,
                                    stale_timeout_secs,
                                )
                                .await;
                            }
                        }
                        Some(Err(e)) => {
                            warn!(error = %e, "Failed to claim due jobs");
                        }
                    }
                } else {
                    // `nano/spool` mode: bound concurrent feed jobs to `max_concurrent` (2–4),
                    // claiming only up to the currently free slots and spawning each job
                    // immediately so no claimed job sits waiting behind another slow fetch.
                    while let Some(res) = inflight.try_join_next() {
                        if let Err(err) = res {
                            tracing::error!(error = %err, "Scheduled job worker task panicked");
                        }
                    }
                    if inflight.len() >= max_concurrent {
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => break,
                            joined = inflight.join_next() => {
                                if let Some(Err(err)) = joined {
                                    tracing::error!(error = %err, "Scheduled job worker task panicked");
                                }
                                while let Some(res) = inflight.try_join_next() {
                                    if let Err(err) = res {
                                        tracing::error!(error = %err, "Scheduled job worker task panicked");
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    let available_slots = (max_concurrent - inflight.len()) as i64;
                    let claim = self.repository.claim_due_jobs(
                        available_slots,
                        node_id,
                        stale_timeout_secs,
                    );
                    match shutdown.run_until_cancelled(claim).await {
                        None => break,
                        Some(Ok(jobs)) => {
                            let claimed = jobs.len();
                            ran_distributed_job = claimed >= available_slots as usize;
                            if claimed > 0 {
                                info!(
                                    job_count = claimed,
                                    node_id = %node_id,
                                    inflight = inflight.len() + claimed,
                                    max_concurrent,
                                    "Claimed due jobs"
                                );
                            }
                            for job in jobs {
                                let svc = self.clone();
                                let node = node_id.clone();
                                inflight.spawn(async move {
                                    svc.execute_and_release_claimed_job(
                                        job,
                                        &node,
                                        stale_timeout_secs,
                                    )
                                    .await;
                                });
                            }
                        }
                        Some(Err(e)) => {
                            warn!(error = %e, "Failed to claim due jobs");
                        }
                    }
                }
            } else {
                // Legacy mode: get due jobs without locking
                match shutdown.run_until_cancelled(self.get_due_jobs()).await {
                    None => break,
                    Some(Ok(jobs)) => {
                        if !jobs.is_empty() {
                            info!(job_count = jobs.len(), "Found due jobs to execute");
                        }

                        if max_concurrent > 1 && jobs.len() > 1 {
                            use futures::stream::{self, StreamExt};
                            stream::iter(jobs)
                                .map(|job| async move {
                                    if let Err(e) = self.execute_job(&job).await {
                                        warn!(
                                            job_id = %job.id,
                                            job_name = %job.name,
                                            error = %e,
                                            "Failed to execute scheduled job"
                                        );
                                    }
                                })
                                .buffer_unordered(max_concurrent)
                                .collect::<Vec<()>>()
                                .await;
                        } else {
                            for job in jobs {
                                if let Err(e) = self.execute_job(&job).await {
                                    warn!(
                                        job_id = %job.id,
                                        job_name = %job.name,
                                        error = %e,
                                        "Failed to execute scheduled job"
                                    );
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        warn!(error = %e, "Failed to get due jobs");
                    }
                }
            }

            if ran_distributed_job {
                tokio::task::yield_now().await;
                continue;
            }

            // Sleep until next poll (or wake early on task completion / shutdown).
            if inflight.is_empty() {
                if shutdown
                    .run_until_cancelled(tokio::time::sleep(std::time::Duration::from_secs(
                        poll_interval_secs,
                    )))
                    .await
                    .is_none()
                {
                    break;
                }
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    joined = inflight.join_next() => {
                        if let Some(Err(err)) = joined {
                            tracing::error!(error = %err, "Scheduled job worker task panicked");
                        }
                        while let Some(res) = inflight.try_join_next() {
                            if let Err(err) = res {
                                tracing::error!(error = %err, "Scheduled job worker task panicked");
                            }
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(poll_interval_secs)) => {}
                }
            }
        }

        // Drain already-claimed jobs cleanly on shutdown so their PG claims are released.
        while let Some(res) = inflight.join_next().await {
            if let Err(err) = res {
                tracing::error!(error = %err, "Scheduled job worker task panicked");
            }
        }

        info!("Scheduled job loop stopped");
    }

    /// Start the scheduler as a background task
    /// Returns a JoinHandle that can be used to await or abort the task
    pub fn start_scheduler(&self, poll_interval_secs: u64) -> tokio::task::JoinHandle<()> {
        self.start_scheduler_with_shutdown(poll_interval_secs, ShutdownToken::new())
    }

    /// Start the scheduler with cooperative cancellation.
    pub fn start_scheduler_with_shutdown(
        &self,
        poll_interval_secs: u64,
        shutdown: ShutdownToken,
    ) -> tokio::task::JoinHandle<()> {
        let service = self.clone();
        tokio::spawn(async move {
            service
                .run_scheduler_loop_with_shutdown(poll_interval_secs, &shutdown)
                .await;
        })
    }

    /// Release all job claims held by this node (for graceful shutdown).
    pub async fn release_all_claims(&self) -> Result<u64, SchedulerError> {
        if let Some(ref node_id) = self.node_id {
            Ok(self.repository.release_all_job_claims(node_id).await?)
        } else {
            Ok(0)
        }
    }

    /// Run a single poll iteration (useful for testing)
    pub async fn poll_once(&self) -> Result<usize, SchedulerError> {
        let jobs = self.get_due_jobs().await?;
        let job_count = jobs.len();

        for job in jobs {
            if let Err(e) = self.execute_job(&job).await {
                warn!(
                    job_id = %job.id,
                    error = %e,
                    "Failed to execute scheduled job"
                );
            }
        }

        Ok(job_count)
    }
}

/// Normalize a cron expression to 6-field format (seconds included).
/// The cron crate requires 6 fields (sec min hour day month weekday)
/// but users typically write standard 5-field cron (min hour day month weekday).
pub fn normalize_cron(expression: &str) -> String {
    let parts: Vec<&str> = expression.split_whitespace().collect();
    if parts.len() == 5 {
        format!("0 {}", expression)
    } else {
        expression.to_string()
    }
}

/// Validate a cron expression
pub fn validate_cron(expression: &str) -> Result<(), SchedulerError> {
    let expr = normalize_cron(expression);
    cron::Schedule::from_str(&expr)
        .map_err(|e| SchedulerError::InvalidCron(format!("{}: {}", expression, e)))?;
    Ok(())
}

/// Calculate the next run time from a cron expression
pub fn calculate_next_run(expression: &str) -> Result<Option<DateTime<Utc>>, SchedulerError> {
    let expr = normalize_cron(expression);
    let schedule = cron::Schedule::from_str(&expr)
        .map_err(|e| SchedulerError::InvalidCron(format!("{}: {}", expression, e)))?;

    Ok(schedule.upcoming(Utc).next())
}

/// Most run times a cron preview returns (security review 2026-11-08,
/// NAN-5020). The UI asks for 5; 100 covers any reasonable preview.
pub const MAX_CRON_PREVIEW_COUNT: usize = 100;

/// Calculate the next N run times from a cron expression.
///
/// `count` is clamped to [`MAX_CRON_PREVIEW_COUNT`]: the iterator is
/// synchronous and an unbounded `take(count)` let one request allocate
/// gigabytes on an API worker.
pub fn calculate_next_runs(
    expression: &str,
    count: usize,
) -> Result<Vec<DateTime<Utc>>, SchedulerError> {
    let expr = normalize_cron(expression);
    let schedule = cron::Schedule::from_str(&expr)
        .map_err(|e| SchedulerError::InvalidCron(format!("{}: {}", expression, e)))?;

    Ok(schedule
        .upcoming(Utc)
        .take(count.min(MAX_CRON_PREVIEW_COUNT))
        .collect())
}

/// Get a human-readable description of a cron expression
pub fn describe_cron(expression: &str) -> Result<String, SchedulerError> {
    // Validate first
    validate_cron(expression)?;

    // Parse the normalized expression parts
    let normalized = normalize_cron(expression);
    let parts: Vec<&str> = normalized.split_whitespace().collect();
    if parts.len() != 6 {
        return Ok(format!("Custom schedule: {}", expression));
    }

    let (sec, min, hour, day, month, weekday) =
        (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);

    // Generate description based on common patterns
    match (sec, min, hour, day, month, weekday) {
        ("0", "0", "0", "*", "*", "*") => Ok("Daily at midnight".to_string()),
        ("0", "0", h, "*", "*", "*") if h != "*" => Ok(format!("Daily at {}:00", h)),
        ("0", m, "*", "*", "*", "*") if m.starts_with("*/") => {
            let interval = m.trim_start_matches("*/");
            Ok(format!("Every {} minutes", interval))
        }
        ("0", "0", "0", "1", "*", "*") => Ok("Monthly on the 1st at midnight".to_string()),
        ("0", "0", "0", "*", "*", "SUN") => Ok("Weekly on Sunday at midnight".to_string()),
        ("0", "0", "0", "*", "*", "MON") => Ok("Weekly on Monday at midnight".to_string()),
        _ => Ok(format!("Custom schedule: {}", expression)),
    }
}

/// Check if the Content-Type header is compatible with the expected format
fn is_content_type_compatible(
    content_type: &str,
    expected_format: &crate::upload::FileFormat,
) -> bool {
    use crate::upload::FileFormat;

    let ct_lower = content_type.to_lowercase();

    // Compressed archive feeds (`.zip`, `.gz`) and generic binary downloads are
    // valid carriers for any lookup format and are inspected via magic bytes.
    if ct_lower.contains("application/zip")
        || ct_lower.contains("application/x-zip-compressed")
        || ct_lower.contains("application/gzip")
        || ct_lower.contains("application/x-gzip")
        || ct_lower.contains("application/octet-stream")
    {
        return true;
    }

    match expected_format {
        FileFormat::Csv => {
            ct_lower.contains("text/csv")
                || ct_lower.contains("text/plain")
                || ct_lower.contains("application/csv")
                || ct_lower.is_empty() // Some servers don't set Content-Type
        }
        FileFormat::Json | FileFormat::Ndjson => {
            ct_lower.contains("application/json")
                || ct_lower.contains("text/json")
                || ct_lower.contains("application/x-ndjson")
                || ct_lower.contains("text/plain")
                || ct_lower.is_empty()
        }
    }
}

/// The run error for a non-2xx feed response.
///
/// Security review 2026-11-08 (NAN-5017): reads a bounded excerpt (not the
/// whole body) and cuts it on a character boundary. The old
/// `&error_body[..200]` panicked when a multi-byte character straddled byte
/// 200, and this runs inline in the supervised scheduler loop, so one feed
/// response exited nanosiem-jobs (and again on every reclaim).
async fn http_status_error(status: reqwest::StatusCode, response: reqwest::Response) -> SchedulerError {
    let excerpt = crate::http_body::read_prefix_lossy(response, ERROR_EXCERPT_READ_BYTES).await;
    SchedulerError::FetchError(format!(
        "HTTP error {}: {}",
        status,
        crate::text_bounds::truncate_with(&excerpt, ERROR_EXCERPT_BYTES, "...")
    ))
}

/// Validate that the content appears to be the expected format
fn validate_content_format(
    content: &[u8],
    expected_format: &crate::upload::FileFormat,
) -> Result<(), SchedulerError> {
    use crate::upload::FileFormat;

    // Check for binary content (null bytes in first 100 bytes)
    if content.iter().take(100).any(|&b| b == 0) {
        return Err(SchedulerError::FetchError(
            "Content appears to be binary, not text".to_string(),
        ));
    }

    // Only check first 1KB for format detection
    let sample = &content[..content.len().min(1024)];
    let sample_str = String::from_utf8_lossy(sample);
    let trimmed = sample_str.trim_start();

    match expected_format {
        FileFormat::Json => {
            if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
                return Err(SchedulerError::FetchError(
                    "Content does not appear to be JSON (expected '{' or '[')".to_string(),
                ));
            }
        }
        FileFormat::Ndjson => {
            // NDJSON should have lines starting with '{'
            if let Some(first_line) = trimmed.lines().next() {
                if !first_line.trim().starts_with('{') {
                    return Err(SchedulerError::FetchError(
                        "Content does not appear to be NDJSON (expected lines starting with '{')"
                            .to_string(),
                    ));
                }
            }
        }
        FileFormat::Csv => {
            // CSV is permissive - text content is fine
            // Could add header row validation if needed
        }
    }

    Ok(())
}

use std::str::FromStr;

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    async fn pre_cancelled_scheduler_stops_before_claiming() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:9/nanosiem")
            .unwrap();
        let service = SchedulerService::with_node_id(pool, "test-node".to_string());
        let shutdown = ShutdownToken::new();
        shutdown.cancel();

        let handle = service.start_scheduler_with_shutdown(30, shutdown);
        tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("cancelled scheduler must stop without polling Postgres")
            .expect("scheduler task must not panic");
    }

    #[test]
    fn test_validate_cron_valid() {
        // The cron crate uses 6-field format: sec min hour day month weekday
        // Weekday uses SUN-SAT or 1-7 (1=Monday in some implementations)
        assert!(validate_cron("0 0 0 * * *").is_ok()); // Daily at midnight
        assert!(validate_cron("0 */5 * * * *").is_ok()); // Every 5 minutes
        assert!(validate_cron("0 0 0 * * SUN").is_ok()); // Weekly on Sunday
        assert!(validate_cron("0 0 0 1 * *").is_ok()); // Monthly on 1st
    }

    #[test]
    fn test_validate_cron_invalid() {
        assert!(validate_cron("invalid").is_err());
        assert!(validate_cron("60 * * * * *").is_err()); // Invalid second
        assert!(validate_cron("* * * *").is_err()); // Missing fields
    }

    #[test]
    fn test_calculate_next_run() {
        // Use 6-field format
        let next = calculate_next_run("0 0 0 * * *").unwrap();
        assert!(next.is_some());

        let next_time = next.unwrap();
        assert!(next_time > Utc::now());
    }

    #[test]
    fn test_calculate_next_runs() {
        let runs = calculate_next_runs("0 0 0 * * *", 5).unwrap();
        assert_eq!(runs.len(), 5);

        // Verify they are in order
        for i in 1..runs.len() {
            assert!(runs[i] > runs[i - 1]);
        }
    }

    #[test]
    fn test_normalize_cron_pads_five_field() {
        // 5-field standard cron gets "0 " prepended for seconds.
        // Custom enrichment manifests (nano-enrichments) use this format
        // and were silently failing to schedule pre-NAN-1104.
        assert_eq!(normalize_cron("0 */6 * * *"), "0 0 */6 * * *");
        assert_eq!(normalize_cron("*/5 * * * *"), "0 */5 * * * *");
        // 6-field expressions pass through unchanged.
        assert_eq!(normalize_cron("0 */5 * * * *"), "0 */5 * * * *");
    }

    #[test]
    fn test_validate_cron_accepts_five_field() {
        // Regression for NAN-1104: 5-field manifests must validate without
        // the caller having to know about the seconds-padding contract.
        assert!(validate_cron("0 */6 * * *").is_ok());
        assert!(validate_cron("*/5 * * * *").is_ok());
        assert!(validate_cron("0 0 * * *").is_ok());
    }

    #[test]
    fn test_describe_cron() {
        assert_eq!(describe_cron("0 0 0 * * *").unwrap(), "Daily at midnight");
        assert_eq!(describe_cron("0 0 12 * * *").unwrap(), "Daily at 12:00");
        assert_eq!(describe_cron("0 */5 * * * *").unwrap(), "Every 5 minutes");
        assert_eq!(
            describe_cron("0 0 0 1 * *").unwrap(),
            "Monthly on the 1st at midnight"
        );
        assert_eq!(
            describe_cron("0 0 0 * * SUN").unwrap(),
            "Weekly on Sunday at midnight"
        );
    }

    #[test]
    fn test_is_content_type_compatible_accepts_zip_and_gzip() {
        use crate::upload::FileFormat;

        for fmt in [FileFormat::Csv, FileFormat::Json, FileFormat::Ndjson] {
            for ct in [
                "application/zip",
                "application/x-zip-compressed",
                "application/gzip",
                "application/x-gzip",
                "application/octet-stream",
                "APPLICATION/ZIP; charset=binary",
            ] {
                assert!(
                    is_content_type_compatible(ct, &fmt),
                    "expected '{ct}' to be compatible with {fmt:?}"
                );
            }
            assert!(
                !is_content_type_compatible("text/html; charset=utf-8", &fmt),
                "HTML error page must still warn for {fmt:?}"
            );
        }
    }
}

/// Build outbound HTTP authentication headers from a decrypted `cloud_credentials`
/// JSON object, overlaying any explicit per-job `auth_headers`.
///
/// Supported vault payload keys (matched case-insensitively across both lowercase and
/// uppercase connector spec names such as `API_TOKEN`, `SPUR_TOKEN`, `API_KEY`,
/// `BEARER_TOKEN`, `TOKEN`, `AUTHORIZATION`, `HEADERS`, `USERNAME`/`PASSWORD`, `HEADER_NAME`;
/// later keys overwrite same-name headers case-insensitively, and explicit `auth_headers`
/// always overlay last):
/// 1. `headers` / `HEADERS`: JSON object of `{ "Header-Name": "value" }`
/// 2. `username` + `password` (`USERNAME` + `PASSWORD`): HTTP Basic `Authorization: Basic <base64>`
/// 3. `spur_token` / `SPUR_TOKEN`: `<header_name>` (default `Token`)
/// 4. `header_name` + `api_key` (`HEADER_NAME` + `API_KEY`, default `X-API-Key`)
/// 5. `api_token` / `API_TOKEN`: `<header_name>` if set, else `Authorization: Bearer <token>`
/// 6. `bearer_token` / `token` (`BEARER_TOKEN` / `TOKEN`): `Authorization: Bearer <token>`
/// 7. `authorization` / `AUTHORIZATION`: verbatim `Authorization` header value
///
/// **Fail-closed (Fable R1 P1-4):** returns `Err(SchedulerError::FetchError(...))` if the
/// vault credential payload itself produces zero usable authentication headers — never
/// running a connection-bound job unauthenticated.
pub fn build_auth_headers_from_credential(
    payload: &serde_json::Value,
    explicit_headers: Option<&std::collections::HashMap<String, String>>,
) -> Result<Vec<(String, String)>, SchedulerError> {
    let Some(obj) = payload.as_object() else {
        return Err(SchedulerError::FetchError(
            "Vault credential payload must be a JSON object".to_string(),
        ));
    };

    let get_ci = |target: &str| -> Option<&serde_json::Value> {
        obj.get(target).or_else(|| {
            obj.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(target))
                .map(|(_, v)| v)
        })
    };
    let non_empty_ci = |target: &str| -> Option<&str> {
        get_ci(target)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let format_bearer = |tok: &str| -> String {
        if tok
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
        {
            tok.to_string()
        } else {
            format!("Bearer {tok}")
        }
    };

    // Case-insensitive header map preserving the winning header casing.
    let mut headers: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();
    let insert_header = |headers: &mut std::collections::BTreeMap<String, (String, String)>,
                         name: String,
                         value: String| {
        let trimmed_name = name.trim().to_string();
        if !trimmed_name.is_empty() && !value.is_empty() {
            headers.insert(trimmed_name.to_ascii_lowercase(), (trimmed_name, value));
        }
    };

    if let Some(map) = get_ci("headers").and_then(|v| v.as_object()) {
        for (k, v) in map {
            if let Some(val) = v.as_str() {
                insert_header(&mut headers, k.clone(), val.to_string());
            }
        }
    }

    if let (Some(user), Some(pass)) = (
        non_empty_ci("username"),
        get_ci("password").and_then(|v| v.as_str()),
    ) {
        let raw = format!("{user}:{pass}");
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw.as_bytes());
        insert_header(&mut headers, "Authorization".to_string(), format!("Basic {encoded}"));
    }

    let custom_header_name = non_empty_ci("header_name");

    if let Some(spur_tok) = non_empty_ci("spur_token") {
        let header_name = custom_header_name.unwrap_or("Token");
        insert_header(&mut headers, header_name.to_string(), spur_tok.to_string());
    }

    if let Some(api_key) = non_empty_ci("api_key") {
        let header_name = custom_header_name.unwrap_or("X-API-Key");
        insert_header(&mut headers, header_name.to_string(), api_key.to_string());
    }

    if let Some(api_tok) = non_empty_ci("api_token") {
        if let Some(header_name) = custom_header_name {
            insert_header(&mut headers, header_name.to_string(), api_tok.to_string());
        } else {
            insert_header(&mut headers, "Authorization".to_string(), format_bearer(api_tok));
        }
    }

    if let Some(tok) = non_empty_ci("bearer_token").or_else(|| non_empty_ci("token")) {
        insert_header(&mut headers, "Authorization".to_string(), format_bearer(tok));
    }

    if let Some(auth) = non_empty_ci("authorization") {
        insert_header(&mut headers, "Authorization".to_string(), auth.to_string());
    }

    // Fable R1 P1-4: Fail closed if the vault credential itself produced zero auth headers,
    // even when unrelated explicit headers are configured on the job.
    if headers.is_empty() {
        return Err(SchedulerError::FetchError(
            "vault connection produced no usable auth headers".to_string(),
        ));
    }

    if let Some(explicit) = explicit_headers {
        for (k, v) in explicit {
            insert_header(&mut headers, k.clone(), v.clone());
        }
    }

    Ok(headers.into_values().collect())
}

/// Refuse outbound scheduled feed fetches when `AIRGAP_MODE=true`.
pub(crate) fn ensure_scheduler_egress_allowed(air_gapped: bool) -> Result<(), SchedulerError> {
    if air_gapped {
        return Err(SchedulerError::AirGapDisabled);
    }
    Ok(())
}

#[cfg(test)]
#[path = "service_error_excerpt_tests.rs"]
mod error_excerpt_tests;

#[cfg(test)]
mod airgap_tests {
    use super::*;

    #[test]
    fn scheduler_egress_guard_refuses_when_air_gapped() {
        assert!(ensure_scheduler_egress_allowed(false).is_ok());
        assert!(matches!(
            ensure_scheduler_egress_allowed(true),
            Err(SchedulerError::AirGapDisabled)
        ));
    }

    #[test]
    fn scheduler_max_response_bytes_scales_with_container_ram_and_env_override() {
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, Some(4_096)),
            64 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, Some(5_120)),
            64 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, Some(8_192)),
            256 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, Some(10_240)),
            256 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, Some(16_384)),
            500 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(|_| None, None),
            500 * 1024 * 1024
        );
        assert_eq!(
            resolve_scheduler_max_response_size(
                |k| (k == "NANO_SCHEDULER_MAX_RESPONSE_BYTES").then(|| "128MiB".to_string()),
                Some(4_096),
            ),
            128 * 1024 * 1024
        );
    }

    #[test]
    fn vault_connection_auth_header_mapping_and_explicit_overlay_precedence() {
        use std::collections::HashMap;

        // 1. Bearer token + explicit header overlay (explicit wins on collision, adds new headers).
        let payload = serde_json::json!({
            "bearer_token": "vault-secret-tok",
            "headers": {
                "X-Tenant": "acme",
                "X-Override": "from-vault"
            }
        });
        let explicit = HashMap::from([
            ("x-override".to_string(), "from-explicit".to_string()),
            ("X-Extra".to_string(), "extra-val".to_string()),
        ]);
        let headers: HashMap<String, String> =
            build_auth_headers_from_credential(&payload, Some(&explicit))
                .expect("valid vault payload")
                .into_iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect();
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer vault-secret-tok")
        );
        assert_eq!(headers.get("x-tenant").map(String::as_str), Some("acme"));
        assert_eq!(
            headers.get("x-override").map(String::as_str),
            Some("from-explicit")
        );
        assert_eq!(
            headers.get("x-extra").map(String::as_str),
            Some("extra-val")
        );

        // 2. API key header (`header_name` + `api_key`).
        let api_key_payload = serde_json::json!({
            "header_name": "Token",
            "api_key": "spur-api-key"
        });
        let headers = build_auth_headers_from_credential(&api_key_payload, None).unwrap();
        assert_eq!(
            headers,
            vec![("Token".to_string(), "spur-api-key".to_string())]
        );

        // 3. Basic auth (`username` + `password`).
        let basic_payload = serde_json::json!({
            "username": "alice",
            "password": "s3cr3t"
        });
        let headers = build_auth_headers_from_credential(&basic_payload, None).unwrap();
        assert_eq!(
            headers,
            vec![("Authorization".to_string(), "Basic YWxpY2U6czNjcjN0".to_string())]
        );

        // 4. Verbatim `authorization` takes precedence over `token`.
        let verbatim_payload = serde_json::json!({
            "token": "ignored-tok",
            "authorization": "ApiKey custom-scheme"
        });
        let headers = build_auth_headers_from_credential(&verbatim_payload, None).unwrap();
        assert_eq!(
            headers,
            vec![("Authorization".to_string(), "ApiKey custom-scheme".to_string())]
        );

        // 5. Non-object vault payload fails closed.
        assert!(build_auth_headers_from_credential(&serde_json::json!("not-an-object"), None).is_err());

        // 6. Uppercase / case-insensitive spec keys (`API_TOKEN`, `SPUR_TOKEN`, `API_KEY`,
        // `BEARER_TOKEN`, `TOKEN`, `AUTHORIZATION`, `HEADERS`, `USERNAME`/`PASSWORD`, `HEADER_NAME`).
        let api_token_headers =
            build_auth_headers_from_credential(&serde_json::json!({ "API_TOKEN": "okta-tok-1" }), None)
                .unwrap();
        assert_eq!(
            api_token_headers,
            vec![("Authorization".to_string(), "Bearer okta-tok-1".to_string())]
        );

        let spur_headers =
            build_auth_headers_from_credential(&serde_json::json!({ "SPUR_TOKEN": "spur-tok-1" }), None)
                .unwrap();
        assert_eq!(
            spur_headers,
            vec![("Token".to_string(), "spur-tok-1".to_string())]
        );

        let custom_key_headers = build_auth_headers_from_credential(
            &serde_json::json!({ "HEADER_NAME": "X-Custom-Auth", "API_KEY": "k-123" }),
            None,
        )
        .unwrap();
        assert_eq!(
            custom_key_headers,
            vec![("X-Custom-Auth".to_string(), "k-123".to_string())]
        );

        let upper_basic = build_auth_headers_from_credential(
            &serde_json::json!({ "USERNAME": "alice", "PASSWORD": "s3cr3t" }),
            None,
        )
        .unwrap();
        assert_eq!(
            upper_basic,
            vec![("Authorization".to_string(), "Basic YWxpY2U6czNjcjN0".to_string())]
        );

        let upper_headers = build_auth_headers_from_credential(
            &serde_json::json!({ "HEADERS": { "X-Feed-Key": "val-1" } }),
            None,
        )
        .unwrap();
        assert_eq!(
            upper_headers,
            vec![("X-Feed-Key".to_string(), "val-1".to_string())]
        );

        // 7. P1-4 Fail-closed: an unmappable / empty vault payload MUST error — NEVER return empty/None
        // even when explicit headers are supplied on the job.
        let unmappable = serde_json::json!({ "CLIENT_SECRET": "oauth-only", "TENANT_ID": "abc" });
        let err = build_auth_headers_from_credential(&unmappable, Some(&explicit))
            .expect_err("unmappable vault payload must fail closed");
        assert!(
            err.to_string().contains("no usable auth headers"),
            "unexpected error: {err}"
        );
        let empty_err = build_auth_headers_from_credential(&serde_json::json!({}), None)
            .expect_err("empty vault payload must fail closed");
        assert!(
            empty_err.to_string().contains("no usable auth headers"),
            "unexpected error: {empty_err}"
        );
    }

    #[tokio::test]
    async fn scheduled_job_with_missing_connection_id_fails_closed() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:9/nanosiem")
            .unwrap();
        let service = SchedulerService::new(pool);
        let now = Utc::now();
        let job = ScheduledJob {
            id: Uuid::now_v7(),
            name: "vault-backed-lookup".to_string(),
            description: None,
            cron_expression: "0 * * * *".to_string(),
            url: "https://example.invalid/feed.csv".to_string(),
            auth_headers: None,
            connection_id: Some(Uuid::now_v7()),
            destination: crate::upload::UploadDestination::LookupTable {
                table_name: "t".to_string(),
                primary_key: None,
                mode: crate::upload::LookupMode::Replace,
            },
            parser_config: crate::upload::ParserConfig::default(),
            retry_policy: RetryPolicy {
                max_retries: 0,
                retry_delay_secs: 1,
            },
            enabled: true,
            last_run_at: None,
            last_run_status: None,
            last_run_error: None,
            next_run_at: None,
            lookup_table_name: "t".to_string(),
            created_at: now,
            updated_at: now,
            claim_generation: 0,
            claim_run_id: None,
        };
        let err = service
            .fetch_and_process(&job, Uuid::now_v7(), None)
            .await
            .expect_err("unreachable/missing vault connection_id must fail closed before HTTP fetch");
        assert!(
            err.to_string().contains("Failed to resolve vault connection"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn max_concurrent_jobs_keeps_clickhouse_serial_and_scales_nanostore() {
        // ClickHouse always stays strictly at 1 regardless of pod RAM or env override.
        assert_eq!(SchedulerService::max_concurrent_jobs_for(false, 4_096, None), 1);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(false, 32_768, None), 1);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(false, 32_768, Some("4")), 1);

        // nano/spool scales 2 on <= 8 GiB, 4 above, and honors explicit overrides clamped 1..=8.
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 4_096, None), 2);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 6_144, None), 2);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 8_192, None), 2);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 12_288, None), 4);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 16_384, Some("auto")), 4);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 4_096, Some("6")), 6);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 4_096, Some("20")), 8);
        assert_eq!(SchedulerService::max_concurrent_jobs_for(true, 8_192, Some("0")), 1);
    }
}
