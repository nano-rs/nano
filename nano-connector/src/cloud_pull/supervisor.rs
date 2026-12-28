// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6104: Postgres-driven supervisor for all 6 native zero-Vector cloud pull
//! drivers (`aws_s3`, `aws_sqs`, `crowdstrike_fdr`, `gcp_pubsub`,
//! `azure_event_hubs`, `kafka`).
//!
//! Runs inside `nano-connector-runner` when `nanostore` mode (or
//! `NANO_CLOUD_PULL_ENABLED=1`) is active:
//! - Discovers deployed, enabled `source_configurations` + `routing_rules` from
//!   PostgreSQL every `poll_interval` (default `5s`).
//! - Claims per-source leases in `public.cloud_pull_leases` so multi-replica
//!   `connector-runner` pods never double-consume a queue/bucket/topic.
//! - Renews leases periodically and immediately cancels a local driver task if
//!   lease ownership is lost.
//! - Fingerprints config + routing rules + credential version/rotation timestamp
//!   so live edits or credential rotations transparently restart only the
//!   affected source without touching sibling sources.
//! - Emits every pulled batch synchronously to `nanostore`
//!   `/services/collector/event` (`Authorization: Splunk <token>`) and delegates
//!   at-least-once post-WAL ack/delete/checkpoint semantics to each driver.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use serde_json::{Map, Value};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use nanosiem_core::crypto::EncryptionService;
use nanosiem_core::credentials::CredentialRepository;
use nanosiem_core::source_configs::repository::SourceConfigRepository;
use nanosiem_core::source_configs::types::{RoutingRule, SourceConfiguration};

use crate::cloud_pull::{
    AbortOnDrop, AwsAuthConfig, AwsCredentialsProvider, AwsS3Config, AwsS3Driver, AwsSqsConfig,
    AwsSqsDriver, BatchProgressRecorder, CloudPullHecConfig, CloudPullHecEmitter, CloudPullRouter,
    CrowdstrikeFdrConfig, CrowdstrikeFdrDriver, EmitError, GcpPubSubConfig, GcpPubSubDriver,
    GcpTokenProvider, PulledEvent, sleep_or_cancel,
};
use crate::kafka_pull::{
    BatchSink, CloudPullLeaseStore, KafkaBatchEvent, KafkaPullConfig, KafkaPullDriver,
    KafkaPullError, PgCheckpointStore, SinkError, kafka_broker_circuit_key, kafka_hec_circuit_key,
    kafka_source_circuit_prefix,
};
use crate::service::feed::Secret;

/// `source_configurations.config_type` values handled natively by this supervisor.
pub const NATIVE_CLOUD_PULL_TYPES: &[&str] = &[
    "aws_s3",
    "aws_sqs",
    "crowdstrike_fdr",
    "gcp_pubsub",
    "azure_event_hubs",
    "kafka",
];

/// Returns `true` when `config_type` is one of the 6 native cloud pull drivers.
pub fn is_native_cloud_pull_type(config_type: &str) -> bool {
    NATIVE_CLOUD_PULL_TYPES
        .iter()
        .any(|t| t.eq_ignore_ascii_case(config_type.trim()))
}

/// Configuration for [`CloudPullSupervisor`].
#[derive(Clone)]
pub struct CloudPullSupervisorConfig {
    /// Stable node identifier written into `cloud_pull_leases.owner_node`.
    pub node_id: String,
    /// Primary `nanostore` HEC endpoint URL (base or `/services/collector/event`).
    pub ingest_url: String,
    /// Optional multi-endpoint list (`NANO_OCSF_INGEST_URLS`) for round-robin
    /// and Multi-VM failover across sibling `nanostore` ingest nodes.
    pub ingest_urls: Vec<String>,
    /// Ingest bearer/Splunk token. Never logged.
    pub ingest_token: Secret,
    /// Optional explicit tenant header stamped on emitted HEC requests.
    pub tenant_id: Option<String>,
    /// How often Postgres `source_configurations` is reconciled (default `5s`).
    pub poll_interval: Duration,
    /// Lease TTL in `cloud_pull_leases` (default `45s`; renewed every `ttl / 3`).
    pub lease_ttl: Duration,
    /// Optional liveness file (`CONNECTOR_HEALTH_FILE`) touched after every
    /// successful reconciliation tick.
    pub health_file: Option<PathBuf>,
}

impl std::fmt::Debug for CloudPullSupervisorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudPullSupervisorConfig")
            .field("node_id", &self.node_id)
            .field("ingest_url", &self.ingest_url)
            .field("ingest_urls", &self.ingest_urls)
            .field("ingest_token", &"<redacted>")
            .field("tenant_id", &self.tenant_id)
            .field("poll_interval", &self.poll_interval)
            .field("lease_ttl", &self.lease_ttl)
            .field("health_file", &self.health_file)
            .finish()
    }
}

impl CloudPullSupervisorConfig {
    pub fn new(
        node_id: impl Into<String>,
        ingest_url: impl Into<String>,
        ingest_token: Secret,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            ingest_url: ingest_url.into(),
            ingest_urls: Vec::new(),
            ingest_token,
            tenant_id: None,
            poll_interval: Duration::from_secs(5),
            lease_ttl: Duration::from_secs(45),
            health_file: None,
        }
    }

    /// Configure multiple sibling `nanostore` HEC endpoints for failover.
    pub fn with_ingest_urls(mut self, urls: Vec<String>) -> Self {
        if let Some(first) = urls.first() {
            self.ingest_url = first.clone();
        }
        self.ingest_urls = urls;
        self
    }

    /// Configure the optional container liveness heartbeat file (`CONNECTOR_HEALTH_FILE`).
    pub fn with_health_file(mut self, path: Option<PathBuf>) -> Self {
        self.health_file = path;
        self
    }
}

/// Sanitize error messages before logging OR persisting to `cloud_pull_leases.last_error`,
/// preventing secrets (`Splunk `, `Bearer `, `x-amz-security-token`, `private_key`,
/// `refresh_token`, `assertion=`, `SharedAccessKey=`, etc.) from leaking into logs/DB.
pub(crate) fn sanitize_supervisor_error(raw: &str) -> String {
    let mut s = crate::kafka_pull::checkpoint::sanitize_error_message(raw);
    for needle in [
        "splunk ",
        "x-amz-security-token",
        "private_key",
        "refresh_token",
        "assertion=",
        "secret_access_key",
    ] {
        let lower = s.to_ascii_lowercase();
        if let Some(idx) = lower.find(needle) {
            let prefix = &s[..idx + needle.len()];
            s = format!("{prefix}[REDACTED]");
        }
    }
    s
}

/// Lightweight [`BatchProgressRecorder`] incrementing `cloud_pull_leases.events_ingested`
/// and updating `last_event_at` for AWS & GCP native pull drivers.
struct LeaseProgressRecorder {
    source_id: Uuid,
    node_id: String,
    lease_store: CloudPullLeaseStore,
}

#[async_trait::async_trait]
impl BatchProgressRecorder for LeaseProgressRecorder {
    async fn record_events(&self, events: usize) {
        if events == 0 {
            return;
        }
        if let Err(err) = self
            .lease_store
            .record_progress(self.source_id, &self.node_id, events as i64, "running", None)
            .await
        {
            let safe = sanitize_supervisor_error(&err);
            tracing::debug!(
                source_id = %self.source_id,
                error = %safe,
                "failed to update cloud_pull_leases progress after AWS/GCP batch"
            );
        }
    }
}

/// Bridge adapting `kafka_pull::BatchSink` onto [`CloudPullRouter`] +
/// [`CloudPullHecEmitter`] with strict post-WAL durability and lease progress
/// accounting.
pub struct KafkaHecBatchSink {
    source_id: Uuid,
    node_id: String,
    router: Arc<CloudPullRouter>,
    emitter: Arc<CloudPullHecEmitter>,
    lease_store: CloudPullLeaseStore,
    credential_fingerprint: Option<String>,
    health_pool: Option<PgPool>,
}

impl KafkaHecBatchSink {
    pub fn new(
        source_id: Uuid,
        node_id: String,
        router: Arc<CloudPullRouter>,
        emitter: Arc<CloudPullHecEmitter>,
        lease_store: CloudPullLeaseStore,
    ) -> Self {
        Self {
            source_id,
            node_id,
            router,
            emitter,
            lease_store,
            credential_fingerprint: None,
            health_pool: None,
        }
    }

    pub fn with_auth_circuit_context(
        mut self,
        credential_fingerprint: String,
        health_pool: PgPool,
    ) -> Self {
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }
}

#[async_trait::async_trait]
impl BatchSink for KafkaHecBatchSink {
    async fn emit_batch(&self, events: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
        if events.is_empty() {
            return Ok(());
        }

        let mut pulled = Vec::with_capacity(events.len());
        for ev in events {
            let mut item = PulledEvent::new(ev.message);
            item.fields
                .insert("topic".to_string(), Value::String(ev.topic));
            item.fields
                .insert("partition".to_string(), Value::from(ev.partition));
            item.fields
                .insert("offset".to_string(), Value::from(ev.offset));
            if let Some(hub) = ev.event_hub_name {
                item.fields
                    .insert("event_hub_name".to_string(), Value::String(hub));
            }
            if !ev.headers.is_empty() {
                let mut props = Map::with_capacity(ev.headers.len());
                for (k, v) in ev.headers {
                    let s = String::from_utf8_lossy(&v).into_owned();
                    props.insert(k, Value::String(s));
                }
                item.fields
                    .insert("properties".to_string(), Value::Object(props.clone()));
                item.fields
                    .insert("headers".to_string(), Value::Object(props));
            }
            if ev.is_truncation_marker {
                item.fields.insert(
                    "nano_pull_error".to_string(),
                    Value::String("azure_records_truncated".to_string()),
                );
            }
            pulled.push(item);
        }

        self.router.route_all(&mut pulled);
        let count = pulled.len() as i64;

        self.emitter.emit(&pulled).await.map_err(|e| match e {
            EmitError::Backpressure { retry_after, .. } => SinkError::Backpressure { retry_after },
            EmitError::Auth { status } => SinkError::Auth(format!("HTTP {status}")),
            EmitError::Transport(msg) => SinkError::Transient(msg),
            EmitError::Rejected { status, detail } => {
                SinkError::Fatal(format!("HTTP {status}: {detail}"))
            }
            EmitError::Invalid(msg) => SinkError::Fatal(msg),
        })?;

        // Batch delivery succeeded end-to-end: clear ONLY the HEC sink auth
        // circuit (`cloud_pull:<source_id>:hec`) in RAM + PG, never the broker key.
        let hec_circuit_key = kafka_hec_circuit_key(self.source_id);
        let closed = nanosiem_core::system_health::global_auth_circuit_registry().record_success(
            &hec_circuit_key,
            chrono::Utc::now(),
            self.credential_fingerprint.as_deref(),
        );
        if let Some(pool) = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool)
        {
            nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                &pool,
                &hec_circuit_key,
                closed,
            )
            .await;
        }

        if let Err(err) = self
            .lease_store
            .record_progress(self.source_id, &self.node_id, count, "running", None)
            .await
        {
            let safe = sanitize_supervisor_error(&err);
            tracing::debug!(
                source_id = %self.source_id,
                error = %safe,
                "failed to update cloud_pull_leases progress after Kafka/EventHubs batch"
            );
        }
        Ok(())
    }
}

struct ActivePullTask {
    name: String,
    config_type: String,
    fingerprint: String,
    cancel_tx: watch::Sender<bool>,
    join: JoinHandle<()>,
}

/// Postgres-driven supervisor reconciling all deployed native cloud pull sources.
pub struct CloudPullSupervisor {
    pool: PgPool,
    cfg: CloudPullSupervisorConfig,
    crypto: Option<EncryptionService>,
}

impl CloudPullSupervisor {
    pub fn new(pool: PgPool, cfg: CloudPullSupervisorConfig) -> Self {
        Self {
            pool,
            cfg,
            crypto: None,
        }
    }

    /// Supply an explicit [`EncryptionService`] (e.g. loaded via
    /// `EncryptionService::try_from_env()` supporting `NANOSIEM_ENCRYPTION_KEY_FILE`
    /// and JSON key rings).
    pub fn with_crypto(mut self, crypto: EncryptionService) -> Self {
        self.crypto = Some(crypto);
        self
    }

    /// Run until `shutdown` transitions to `true`, draining active drivers and
    /// releasing held leases cleanly on exit.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let source_repo = SourceConfigRepository::new(self.pool.clone());
        let cred_repo = match &self.crypto {
            Some(c) => CredentialRepository::with_crypto(self.pool.clone(), c.clone()),
            None => CredentialRepository::new(self.pool.clone()),
        };
        let lease_store = CloudPullLeaseStore::new(self.pool.clone());
        let checkpoints = Arc::new(PgCheckpointStore::new_fenced(
            self.pool.clone(),
            self.cfg.node_id.clone(),
        ));

        let mut active: HashMap<Uuid, ActivePullTask> = HashMap::new();
        let poll_interval = self.cfg.poll_interval.max(Duration::from_secs(1));
        let mut paused_logged = false;

        tracing::info!(
            node = %self.cfg.node_id,
            poll_secs = poll_interval.as_secs(),
            lease_ttl_secs = self.cfg.lease_ttl.as_secs(),
            endpoints = self.cfg.ingest_urls.len().max(1),
            "native cloud pull supervisor started (aws_s3, aws_sqs, crowdstrike_fdr, gcp_pubsub, azure_event_hubs, kafka)"
        );

        loop {
            if *shutdown.borrow() {
                break;
            }

            // 1. Reap exited tasks so they can be re-evaluated/re-claimed on this tick.
            let finished_ids: Vec<Uuid> = active
                .iter()
                .filter_map(|(id, task)| task.join.is_finished().then_some(*id))
                .collect();
            for id in finished_ids {
                if let Some(task) = active.remove(&id) {
                    let _ = task.join.await;
                    tracing::info!(
                        source_id = %id,
                        name = %task.name,
                        driver = %task.config_type,
                        "cloud pull worker task exited; eligible for re-claim on next cycle"
                    );
                }
            }

            // 2. Reconcile against Postgres `source_configurations` and `system_settings.ingestion_paused`.
            match self
                .reconcile_once(
                    &source_repo,
                    &cred_repo,
                    &lease_store,
                    &checkpoints,
                    &mut active,
                    &mut paused_logged,
                )
                .await
            {
                Ok(()) => {
                    if let Some(ref path) = self.cfg.health_file {
                        if let Err(e) = std::fs::write(path, "ready\n") {
                            tracing::warn!(
                                error = %sanitize_supervisor_error(&e.to_string()),
                                "cloud pull supervisor health heartbeat failed"
                            );
                        }
                    }
                }
                Err(err) => {
                    let safe = sanitize_supervisor_error(&err);
                    tracing::warn!(error = %safe, "cloud pull supervisor reconciliation tick failed");
                    metrics::counter!("nano_cloud_pull_errors_total", "driver" => "supervisor", "kind" => "reconcile")
                        .increment(1);
                }
            }

            if sleep_or_cancel(poll_interval, &mut shutdown).await {
                break;
            }
        }

        // Graceful drain of all active driver tasks BEFORE releasing leases so
        // two workers for the same source NEVER overlap across pods.
        tracing::info!(
            active_count = active.len(),
            "cloud pull supervisor shutting down; draining active drivers"
        );
        for (_, task) in &active {
            let _ = task.cancel_tx.send(true);
        }
        for (id, task) in active {
            stop_and_release_task(
                id,
                task,
                &lease_store,
                &self.cfg.node_id,
                Duration::from_secs(15),
            )
            .await;
        }
        tracing::info!("cloud pull supervisor stopped cleanly");
    }

    async fn is_ingestion_paused(&self) -> bool {
        match sqlx::query_scalar::<_, bool>(
            "SELECT ingestion_paused FROM public.system_settings WHERE id = 'default'",
        )
        .fetch_optional(&self.pool)
        .await
        {
            Ok(paused) => paused.unwrap_or(false),
            Err(err) => {
                let safe = sanitize_supervisor_error(&err.to_string());
                tracing::warn!(
                    error = %safe,
                    "cloud pull supervisor: system_settings.ingestion_paused unreadable; not pausing"
                );
                false
            }
        }
    }

    async fn reconcile_once(
        &self,
        source_repo: &SourceConfigRepository,
        cred_repo: &CredentialRepository,
        lease_store: &CloudPullLeaseStore,
        checkpoints: &Arc<PgCheckpointStore>,
        active: &mut HashMap<Uuid, ActivePullTask>,
        paused_logged: &mut bool,
    ) -> Result<(), String> {
        // Pull P1-5: honor cluster-wide `system_settings.ingestion_paused` (same
        // check as `Runner::tick`) — stop and hold all cloud pull workers while
        // paused so we don't keep polling cloud APIs into `503`.
        if self.is_ingestion_paused().await {
            if !*paused_logged {
                tracing::warn!(
                    active_count = active.len(),
                    "ingestion is paused: stopping and holding native cloud pull workers until resumed"
                );
                *paused_logged = true;
            }
            let all_ids: Vec<Uuid> = active.keys().copied().collect();
            for id in all_ids {
                if let Some(task) = active.remove(&id) {
                    stop_and_release_task(
                        id,
                        task,
                        lease_store,
                        &self.cfg.node_id,
                        Duration::from_secs(10),
                    )
                    .await;
                }
            }
            metrics::gauge!("nano_cloud_pull_active_workers").set(0.0);
            return Ok(());
        }
        if *paused_logged {
            tracing::info!("ingestion resumed: native cloud pull workers eligible to claim leases again");
            *paused_logged = false;
        }

        let deployed = source_repo
            .list_deployed()
            .await
            .map_err(|e| format!("list_deployed: {e}"))?;

        // Canonical active set matches `SourceConfigRepository::list_deployed()`:
        // newly created source configurations default `enabled = false` in SQL
        // and become live when deployed (`deployed = true`).
        let desired: Vec<SourceConfiguration> = deployed
            .into_iter()
            .filter(|c| is_native_cloud_pull_type(&c.config_type))
            .collect();

        let desired_ids: Vec<Uuid> = desired.iter().map(|c| c.id).collect();
        let desired_set: HashSet<Uuid> = desired_ids.iter().copied().collect();

        let rules_by_cfg = if desired_ids.is_empty() {
            HashMap::new()
        } else {
            source_repo
                .list_rules_for_configs(&desired_ids)
                .await
                .map_err(|e| format!("list_rules_for_configs: {e}"))?
        };

        // Metadata-only lookup of credential versions/updated_at so credential
        // rotations trigger a clean restart of bound pull drivers.
        let cred_stamps: HashMap<Uuid, (i32, i64)> = if desired.iter().any(|c| c.credential_id.is_some()) {
            match cred_repo.list().await {
                Ok(list) => list
                    .into_iter()
                    .map(|c| (c.id, (c.active_version, c.updated_at.timestamp_millis())))
                    .collect(),
                Err(e) => {
                    let safe = sanitize_supervisor_error(&e.to_string());
                    tracing::debug!(error = %safe, "failed to list credential metadata for rotation fingerprint");
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };

        // Compute desired fingerprints.
        let mut desired_fps: HashMap<Uuid, String> = HashMap::with_capacity(desired.len());
        for cfg in &desired {
            let rules = rules_by_cfg.get(&cfg.id).map(Vec::as_slice).unwrap_or(&[]);
            let cred_stamp = cfg.credential_id.and_then(|cid| cred_stamps.get(&cid).copied());
            desired_fps.insert(cfg.id, compute_config_fingerprint(cfg, rules, cred_stamp));
        }

        // Stop tasks that were undeployed, disabled, deleted, or modified —
        // ALWAYS awaiting full task termination BEFORE releasing the lease.
        let to_stop: Vec<(Uuid, bool)> = active
            .iter()
            .filter_map(|(id, task)| {
                let removed = !desired_set.contains(id);
                let changed = desired_fps
                    .get(id)
                    .is_some_and(|fp| fp != &task.fingerprint);
                (removed || changed).then_some((*id, removed))
            })
            .collect();

        let hec_fp = compute_hec_token_fingerprint(&self.cfg);
        let auth_circuits = nanosiem_core::system_health::global_auth_circuit_registry();

        for (id, removed) in to_stop {
            if let Some(task) = active.remove(&id) {
                tracing::info!(
                    source_id = %id,
                    name = %task.name,
                    driver = %task.config_type,
                    "stopping cloud pull worker due to config change or undeploy"
                );
                stop_and_release_task(
                    id,
                    task,
                    lease_store,
                    &self.cfg.node_id,
                    Duration::from_secs(10),
                )
                .await;
                if removed {
                    // Deleted/undeployed source: clear both broker (`cloud_pull:<id>`)
                    // and child sink (`cloud_pull:<id>:hec`) circuits in RAM + PG.
                    let now = chrono::Utc::now();
                    let broker_key = kafka_broker_circuit_key(id);
                    let child_prefix = kafka_source_circuit_prefix(id);
                    let _ = auth_circuits.reset_on_credential_update(&broker_key, now);
                    let _ = auth_circuits.reset_prefix_on_credential_update(&child_prefix, now);
                    nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                        &self.pool,
                        &broker_key,
                        true,
                    )
                    .await;
                    nanosiem_core::system_health::resolve_auth_circuit_prefix(
                        &self.pool,
                        &child_prefix,
                    )
                    .await;
                }
            }
        }

        // Claim and spawn any desired config not currently active on this node.
        for cfg in desired {
            if active.contains_key(&cfg.id) {
                continue;
            }
            let fp_preview = desired_fps.get(&cfg.id).cloned().unwrap_or_default();
            if let Err((scope, consecutive_failures, retry_after_secs)) =
                cloud_pull_circuits_allow_spawn(
                    auth_circuits,
                    cfg.id,
                    &fp_preview,
                    &hec_fp,
                    chrono::Utc::now(),
                )
            {
                tracing::debug!(
                    source_id = %cfg.id,
                    name = %cfg.name,
                    driver = %cfg.config_type,
                    circuit_scope = scope,
                    consecutive_failures,
                    retry_after_secs,
                    "skipping cloud pull worker respawn while auth circuit breaker is open"
                );
                continue;
            }

            let claimed_at = Instant::now();
            let claimed = match lease_store
                .try_claim(cfg.id, &self.cfg.node_id, self.cfg.lease_ttl)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    release_cloud_pull_probe_leases(auth_circuits, cfg.id, chrono::Utc::now());
                    return Err(e);
                }
            };
            if !claimed {
                release_cloud_pull_probe_leases(auth_circuits, cfg.id, chrono::Utc::now());
                continue;
            }

            let creds: Option<Value> = match cfg.credential_id {
                Some(cid) => match cred_repo.get_decrypted(cid).await {
                    Ok(v) => Some(v),
                    Err(err) => {
                        release_cloud_pull_probe_leases(auth_circuits, cfg.id, chrono::Utc::now());
                        let safe = sanitize_supervisor_error(&format!(
                            "credential decrypt failed: {err}"
                        ));
                        tracing::warn!(
                            source_id = %cfg.id,
                            name = %cfg.name,
                            driver = %cfg.config_type,
                            error = %safe,
                            "cannot start cloud pull worker"
                        );
                        let _ = lease_store
                            .record_progress(cfg.id, &self.cfg.node_id, 0, "error", Some(&safe))
                            .await;
                        let _ = lease_store.release(cfg.id, &self.cfg.node_id).await;
                        continue;
                    }
                },
                None => None,
            };

            let rules = rules_by_cfg.get(&cfg.id).cloned().unwrap_or_default();
            let fp = desired_fps
                .remove(&cfg.id)
                .unwrap_or_default();

            let (cancel_tx, cancel_rx) = watch::channel(false);
            let task = match self.spawn_driver_task(
                cfg.clone(),
                rules,
                creds,
                checkpoints.clone(),
                lease_store.clone(),
                fp.clone(),
                hec_fp.clone(),
                claimed_at,
                cancel_tx.clone(),
                cancel_rx,
            ) {
                Ok(join) => ActivePullTask {
                    name: cfg.name.clone(),
                    config_type: cfg.config_type.clone(),
                    fingerprint: fp,
                    cancel_tx,
                    join,
                },
                Err(err) => {
                    release_cloud_pull_probe_leases(auth_circuits, cfg.id, chrono::Utc::now());
                    let safe = sanitize_supervisor_error(&err);
                    tracing::warn!(
                        source_id = %cfg.id,
                        name = %cfg.name,
                        driver = %cfg.config_type,
                        error = %safe,
                        "failed to build native cloud pull driver"
                    );
                    let _ = lease_store
                        .record_progress(cfg.id, &self.cfg.node_id, 0, "error", Some(&safe))
                        .await;
                    let _ = lease_store.release(cfg.id, &self.cfg.node_id).await;
                    continue;
                }
            };

            tracing::info!(
                source_id = %cfg.id,
                name = %cfg.name,
                driver = %cfg.config_type,
                "claimed lease and started native cloud pull worker"
            );
            active.insert(cfg.id, task);
        }

        metrics::gauge!("nano_cloud_pull_active_workers").set(active.len() as f64);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_driver_task(
        &self,
        cfg: SourceConfiguration,
        rules: Vec<RoutingRule>,
        creds: Option<Value>,
        checkpoints: Arc<PgCheckpointStore>,
        lease_store: CloudPullLeaseStore,
        config_fingerprint: String,
        hec_fingerprint: String,
        claimed_at: Instant,
        cancel_tx: watch::Sender<bool>,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, String> {
        let driver_kind = cfg.config_type.trim().to_ascii_lowercase();
        let default_st = match cfg.default_source_type.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(s.to_string()),
            _ if driver_kind == "crowdstrike_fdr" => Some("crowdstrike_falcon".to_string()),
            _ => None,
        };
        let router = CloudPullRouter::compile(&rules, default_st)
            .map_err(|e| format!("routing rules compile failed: {e}"))?;

        let mut hec_cfg = if !self.cfg.ingest_urls.is_empty() {
            CloudPullHecConfig::with_endpoints(
                self.cfg.ingest_urls.clone(),
                self.cfg.ingest_token.clone(),
                driver_kind.clone(),
            )
        } else {
            CloudPullHecConfig::new(
                self.cfg.ingest_url.clone(),
                self.cfg.ingest_token.clone(),
                driver_kind.clone(),
            )
        };
        hec_cfg.tenant_id = self.cfg.tenant_id.clone();
        hec_cfg.source_label = Some(cfg.name.clone());
        let emitter =
            CloudPullHecEmitter::new(hec_cfg).map_err(|e| format!("HEC emitter init failed: {e}"))?;

        let source_id = cfg.id;
        let source_name = cfg.name.clone();
        let node_id = self.cfg.node_id.clone();
        let lease_ttl = self.cfg.lease_ttl;
        let progress_recorder: Arc<dyn BatchProgressRecorder> = Arc::new(LeaseProgressRecorder {
            source_id,
            node_id: node_id.clone(),
            lease_store: lease_store.clone(),
        });

        // Pre-construct the driver synchronously so config / SSRF / credential
        // errors are immediately recorded without spawning a doomed task.
        enum BuiltDriver {
            AwsSqs(AwsSqsDriver),
            AwsS3(AwsS3Driver),
            CrowdstrikeFdr(CrowdstrikeFdrDriver),
            GcpPubSub(GcpPubSubDriver),
            Kafka(Box<KafkaPullDriver<PgCheckpointStore, KafkaHecBatchSink>>),
        }

        let built = match driver_kind.as_str() {
            "aws_sqs" => {
                let dcfg = AwsSqsConfig::from_connection_config(
                    &cfg.name,
                    &cfg.connection_config,
                    self.cfg.tenant_id.clone(),
                )
                .map_err(|e| e.to_string())?
                .with_point_forward_from_created_at(cfg.created_at);
                let auth = AwsAuthConfig::from_source_creds(creds.as_ref(), &dcfg.region, &cfg.name);
                let provider = AwsCredentialsProvider::new(auth).map_err(|e| e.to_string())?;
                BuiltDriver::AwsSqs(
                    AwsSqsDriver::new(dcfg, provider, router, emitter)
                        .map_err(|e| e.to_string())?
                        .with_progress_recorder(progress_recorder)
                        .with_auth_circuit_context(
                            cfg.id,
                            config_fingerprint.clone(),
                            self.pool.clone(),
                        ),
                )
            }
            "aws_s3" => {
                let dcfg = AwsS3Config::from_connection_config(
                    &cfg.name,
                    &cfg.connection_config,
                    self.cfg.tenant_id.clone(),
                )
                .map_err(|e| e.to_string())?
                .with_point_forward_from_created_at(cfg.created_at);
                let auth = AwsAuthConfig::from_source_creds(creds.as_ref(), &dcfg.region, &cfg.name);
                let provider = AwsCredentialsProvider::new(auth).map_err(|e| e.to_string())?;
                BuiltDriver::AwsS3(
                    AwsS3Driver::new(dcfg, provider, router, emitter)
                        .map_err(|e| e.to_string())?
                        .with_progress_recorder(progress_recorder)
                        .with_auth_circuit_context(
                            cfg.id,
                            config_fingerprint.clone(),
                            self.pool.clone(),
                        ),
                )
            }
            "crowdstrike_fdr" => {
                let dcfg = CrowdstrikeFdrConfig::from_connection_config(
                    &cfg.name,
                    &cfg.connection_config,
                    self.cfg.tenant_id.clone(),
                )
                .map_err(|e| e.to_string())?
                .with_source_created_at(cfg.created_at);
                let auth = AwsAuthConfig::from_source_creds(creds.as_ref(), &dcfg.region, &cfg.name);
                let provider = AwsCredentialsProvider::new(auth).map_err(|e| e.to_string())?;
                BuiltDriver::CrowdstrikeFdr(
                    CrowdstrikeFdrDriver::new(dcfg, provider, router, emitter)
                        .map_err(|e| e.to_string())?
                        .with_checkpoint_store(cfg.id, checkpoints.clone())
                        .with_progress_recorder(progress_recorder)
                        .with_auth_circuit_context(
                            cfg.id,
                            config_fingerprint.clone(),
                            self.pool.clone(),
                        ),
                )
            }
            "gcp_pubsub" => {
                let dcfg = GcpPubSubConfig::from_connection_config(
                    &cfg.name,
                    &cfg.connection_config,
                    self.cfg.tenant_id.clone(),
                )
                .map_err(|e| e.to_string())?
                .with_point_forward_from_created_at(cfg.created_at);
                let creds_json_str: Option<String> = creds.as_ref().and_then(|c| {
                    c.get("credentials_json")
                        .and_then(|v| match v {
                            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                            Value::Object(_) => Some(v.to_string()),
                            _ => None,
                        })
                        .or_else(|| {
                            // Support service_account / authorized_user JSON stored directly at top level.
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
                let provider =
                    GcpTokenProvider::from_credentials_json(creds_json_str.as_deref())
                        .map_err(|e| e.to_string())?;
                BuiltDriver::GcpPubSub(
                    GcpPubSubDriver::new(dcfg, provider, router, emitter)
                        .map_err(|e| e.to_string())?
                        .with_progress_recorder(progress_recorder)
                        .with_auth_circuit_context(
                            cfg.id,
                            config_fingerprint.clone(),
                            self.pool.clone(),
                        ),
                )
            }
            "kafka" => {
                let kcfg = KafkaPullConfig::from_kafka_source(
                    cfg.id,
                    &cfg.connection_config,
                    creds.as_ref(),
                )
                .map_err(|e| e.to_string())?;
                let sink = Arc::new(
                    KafkaHecBatchSink::new(
                        source_id,
                        node_id.clone(),
                        Arc::new(router),
                        Arc::new(emitter),
                        lease_store.clone(),
                    )
                    .with_auth_circuit_context(hec_fingerprint.clone(), self.pool.clone()),
                );
                let driver = KafkaPullDriver::new(kcfg, checkpoints, sink)
                    .map_err(|e| e.to_string())?
                    .with_auth_circuit_context(
                        cfg.id,
                        config_fingerprint.clone(),
                        self.pool.clone(),
                    )
                    .with_hec_credential_fingerprint(hec_fingerprint.clone());
                BuiltDriver::Kafka(Box::new(driver))
            }
            "azure_event_hubs" => {
                let kcfg = KafkaPullConfig::from_azure_event_hubs_source(
                    cfg.id,
                    &cfg.connection_config,
                    creds.as_ref(),
                )
                .map_err(|e| e.to_string())?;
                let sink = Arc::new(
                    KafkaHecBatchSink::new(
                        source_id,
                        node_id.clone(),
                        Arc::new(router),
                        Arc::new(emitter),
                        lease_store.clone(),
                    )
                    .with_auth_circuit_context(hec_fingerprint.clone(), self.pool.clone()),
                );
                let driver = KafkaPullDriver::new(kcfg, checkpoints, sink)
                    .map_err(|e| e.to_string())?
                    .with_auth_circuit_context(
                        cfg.id,
                        config_fingerprint.clone(),
                        self.pool.clone(),
                    )
                    .with_hec_credential_fingerprint(hec_fingerprint.clone());
                BuiltDriver::Kafka(Box::new(driver))
            }
            other => {
                return Err(format!("unsupported native cloud pull driver `{other}`"));
            }
        };

        let health_pool = self.pool.clone();
        let join = tokio::spawn(async move {
            // Lease renewer task: tracks local monotonic `lease_expires_at` updated
            // ONLY on `renew() == Ok(true)` and immediately cancels the local driver
            // if ownership is lost OR persistent DB errors bring us within one
            // `renew_interval` of expiry (preventing multi-pod split-brain).
            let renew_interval = (lease_ttl / 3).max(Duration::from_secs(3));
            let renew_lease_store = lease_store.clone();
            let renew_node_id = node_id.clone();
            let renew_cancel_tx = cancel_tx.clone();
            let renew_cancel_rx = cancel_rx.clone();
            let cancel_check = cancel_rx.clone();
            let _renew_guard = AbortOnDrop(tokio::spawn(async move {
                let renew_node_id_cb = renew_node_id.clone();
                run_lease_renewer(
                    source_id,
                    &renew_node_id,
                    lease_ttl,
                    renew_interval,
                    claimed_at,
                    renew_cancel_tx,
                    renew_cancel_rx,
                    move || {
                        let store = renew_lease_store.clone();
                        let node = renew_node_id_cb.clone();
                        async move { store.renew(source_id, &node, lease_ttl).await }
                    },
                )
                .await;
            }));

            enum DriverExitError {
                /// Downstream sink auth error already recorded by the driver on its
                /// dedicated `:hec` circuit key; supervisor must not double-count or
                /// overwrite the broker circuit key.
                AlreadyTrackedAuth(String),
                Other(String),
            }

            let run_result: Result<(), DriverExitError> = match built {
                BuiltDriver::AwsSqs(d) => d
                    .run(cancel_rx)
                    .await
                    .map_err(|e| DriverExitError::Other(e.to_string())),
                BuiltDriver::AwsS3(d) => d
                    .run(cancel_rx)
                    .await
                    .map_err(|e| DriverExitError::Other(e.to_string())),
                BuiltDriver::CrowdstrikeFdr(d) => d
                    .run(cancel_rx)
                    .await
                    .map_err(|e| DriverExitError::Other(e.to_string())),
                BuiltDriver::GcpPubSub(d) => d
                    .run(cancel_rx)
                    .await
                    .map_err(|e| DriverExitError::Other(e.to_string())),
                BuiltDriver::Kafka(mut d) => d.run(cancel_rx).await.map_err(|e| match &e {
                    KafkaPullError::Sink(SinkError::Auth(_)) => {
                        DriverExitError::AlreadyTrackedAuth(e.to_string())
                    }
                    _ => DriverExitError::Other(e.to_string()),
                }),
            };

            let was_cancelled = *cancel_check.borrow();
            let _ = cancel_tx.send(true);
            drop(_renew_guard);

            let circuit_key = kafka_broker_circuit_key(source_id);
            let auth_circuits = nanosiem_core::system_health::global_auth_circuit_registry();
            match run_result {
                Ok(()) => {
                    if was_cancelled {
                        // Graceful stop / lease loss / config reload: never falsely clear
                        // an open auth circuit; only release any in-flight probe lease.
                        release_cloud_pull_probe_leases(
                            auth_circuits,
                            source_id,
                            chrono::Utc::now(),
                        );
                    } else {
                        let closed = auth_circuits.record_success(
                            &circuit_key,
                            chrono::Utc::now(),
                            Some(config_fingerprint.as_str()),
                        );
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            &health_pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    let _ = lease_store
                        .record_progress(source_id, &node_id, 0, "stopped", None)
                        .await;
                }
                Err(DriverExitError::AlreadyTrackedAuth(err)) => {
                    // Release any broker half-open probe without resetting or
                    // double-counting the `:hec` circuit that the driver recorded.
                    auth_circuits.record_non_auth_error(&circuit_key, chrono::Utc::now());
                    let safe = sanitize_supervisor_error(&err);
                    tracing::error!(
                        source_id = %source_id,
                        name = %source_name,
                        driver = %driver_kind,
                        error = %safe,
                        "native cloud pull worker terminated on downstream HEC auth failure"
                    );
                    let _ = lease_store
                        .record_progress(source_id, &node_id, 0, "error", Some(&safe))
                        .await;
                }
                Err(DriverExitError::Other(err)) => {
                    let safe = sanitize_supervisor_error(&err);
                    if let Some(status) =
                        nanosiem_core::system_health::extract_auth_status_from_error(&safe)
                    {
                        let outcome = auth_circuits.record_auth_failure(
                            &circuit_key,
                            &format!("{driver_kind} ({source_name})"),
                            status,
                            &safe,
                            chrono::Utc::now(),
                            Some(config_fingerprint.as_str()),
                        );
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            &health_pool,
                            auth_circuits,
                            &circuit_key,
                            &outcome,
                            "cloud_pull_supervisor",
                        )
                        .await;
                    } else {
                        release_cloud_pull_probe_leases(
                            auth_circuits,
                            source_id,
                            chrono::Utc::now(),
                        );
                    }
                    tracing::error!(
                        source_id = %source_id,
                        name = %source_name,
                        driver = %driver_kind,
                        error = %safe,
                        "native cloud pull worker terminated with error"
                    );
                    let _ = lease_store
                        .record_progress(source_id, &node_id, 0, "error", Some(&safe))
                        .await;
                }
            }
            let _ = lease_store.release(source_id, &node_id).await;
        });

        Ok(join)
    }
}

/// Cancel `task`, await clean termination (aborting & awaiting if the grace
/// window expires), and ONLY THEN release the Postgres lease so two tasks for
/// the same source can NEVER overlap.
async fn stop_and_release_task(
    id: Uuid,
    mut task: ActivePullTask,
    lease_store: &CloudPullLeaseStore,
    node_id: &str,
    grace: Duration,
) {
    let _ = task.cancel_tx.send(true);
    if tokio::time::timeout(grace, &mut task.join).await.is_err() {
        tracing::warn!(
            source_id = %id,
            name = %task.name,
            driver = %task.config_type,
            grace_secs = grace.as_secs(),
            "cloud pull worker did not exit within grace window; aborting task before releasing lease"
        );
        task.join.abort();
        let _ = task.join.await;
    }
    let _ = lease_store.release(id, node_id).await;
}

/// Monotonic deadline-tracked lease renewer loop.
///
/// Updates `lease_expires_at` ONLY on `renew() == Ok(true)`. If `renew()` fails
/// (or times out before expiry) and `Instant::now() + renew_interval >= lease_expires_at`,
/// IMMEDIATELY sends `true` on `cancel_tx` so the local driver halts BEFORE
/// another pod can legally claim the expired lease.
#[allow(clippy::too_many_arguments)]
async fn run_lease_renewer<F, Fut>(
    source_id: Uuid,
    node_id: &str,
    lease_ttl: Duration,
    renew_interval: Duration,
    claimed_at: Instant,
    cancel_tx: watch::Sender<bool>,
    mut cancel_rx: watch::Receiver<bool>,
    mut renew_fn: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<bool, String>>,
{
    let mut lease_expires_at = claimed_at + lease_ttl;

    loop {
        if sleep_or_cancel(renew_interval, &mut cancel_rx).await {
            break;
        }
        let attempt_started = Instant::now();
        let remaining_before_expiry = lease_expires_at.saturating_duration_since(attempt_started);
        if remaining_before_expiry.is_zero() {
            tracing::error!(
                source_id = %source_id,
                node = %node_id,
                "local cloud_pull_leases deadline already elapsed; cancelling local driver to prevent split-brain"
            );
            let _ = cancel_tx.send(true);
            break;
        }

        let renew_outcome = match tokio::time::timeout(remaining_before_expiry, renew_fn()).await {
            Ok(res) => res,
            Err(_) => Err("lease renew timed out before local lease expiry".to_string()),
        };

        match renew_outcome {
            Ok(true) => {
                lease_expires_at = attempt_started + lease_ttl;
            }
            Ok(false) => {
                tracing::warn!(
                    source_id = %source_id,
                    node = %node_id,
                    "lost cloud_pull_leases ownership; stopping local driver"
                );
                let _ = cancel_tx.send(true);
                break;
            }
            Err(err) => {
                let safe = sanitize_supervisor_error(&err);
                let remaining = lease_expires_at.saturating_duration_since(Instant::now());
                if remaining <= renew_interval {
                    tracing::error!(
                        source_id = %source_id,
                        node = %node_id,
                        remaining_ms = remaining.as_millis() as u64,
                        error = %safe,
                        "cloud_pull_leases renewal failed near/past local expiry; immediately cancelling local driver to prevent split-brain"
                    );
                    let _ = cancel_tx.send(true);
                    break;
                }
                tracing::warn!(
                    source_id = %source_id,
                    node = %node_id,
                    remaining_ms = remaining.as_millis() as u64,
                    error = %safe,
                    "failed to renew cloud_pull_leases; retrying before local expiry"
                );
            }
        }
    }
}

/// Deterministic SHA-256 fingerprint of a source configuration + its routing
/// rules + its bound credential version so any live update restarts cleanly.
pub(crate) fn compute_config_fingerprint(
    cfg: &SourceConfiguration,
    rules: &[RoutingRule],
    cred_stamp: Option<(i32, i64)>,
) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(cfg.id.as_bytes());
    ctx.update(b"|");
    ctx.update(cfg.config_type.as_bytes());
    ctx.update(b"|");
    ctx.update(&cfg.updated_at.timestamp_millis().to_be_bytes());
    ctx.update(b"|");
    if let Some(cid) = cfg.credential_id {
        ctx.update(cid.as_bytes());
    }
    ctx.update(b"|");
    if let Some((ver, ts)) = cred_stamp {
        ctx.update(&ver.to_be_bytes());
        ctx.update(&ts.to_be_bytes());
    }
    ctx.update(b"|");
    if let Some(ref st) = cfg.default_source_type {
        ctx.update(st.as_bytes());
    }
    ctx.update(b"|");
    if let Ok(conn_json) = serde_json::to_string(&cfg.connection_config) {
        ctx.update(conn_json.as_bytes());
    }
    let mut sorted_rules: Vec<&RoutingRule> = rules.iter().collect();
    sorted_rules.sort_by_key(|r| (r.priority, r.id));
    for r in sorted_rules {
        ctx.update(b"|R:");
        ctx.update(r.id.as_bytes());
        ctx.update(&r.priority.to_be_bytes());
        ctx.update(r.match_field.as_bytes());
        ctx.update(b":");
        ctx.update(r.match_type.as_bytes());
        ctx.update(b":");
        if let Some(ref mv) = r.match_value {
            ctx.update(mv.as_bytes());
        }
        ctx.update(b"->");
        ctx.update(r.target_source_type.as_bytes());
    }
    hex::encode(ctx.finish().as_ref())
}

/// Deterministic SHA-256 fingerprint of the supervisor's HEC ingest token and
/// target endpoints so rotating the HEC token resets open `:hec` circuits
/// without resetting broker circuits (and vice versa).
pub(crate) fn compute_hec_token_fingerprint(cfg: &CloudPullSupervisorConfig) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(b"hec:");
    ctx.update(cfg.ingest_url.as_bytes());
    for url in &cfg.ingest_urls {
        ctx.update(b"|");
        ctx.update(url.as_bytes());
    }
    ctx.update(b"|");
    ctx.update(cfg.ingest_token.expose().as_bytes());
    hex::encode(&ctx.finish().as_ref()[..16])
}

/// Gate worker respawn against BOTH the upstream broker circuit
/// (`cloud_pull:<id>`) and the downstream HEC sink circuit
/// (`cloud_pull:<id>:hec`). Releases any broker half-open probe lease if the
/// `:hec` circuit blocks respawn.
pub(crate) fn cloud_pull_circuits_allow_spawn(
    registry: &nanosiem_core::system_health::AuthCircuitRegistry,
    source_id: Uuid,
    broker_fp: &str,
    hec_fp: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), (&'static str, u32, u64)> {
    let broker_key = kafka_broker_circuit_key(source_id);
    if let nanosiem_core::system_health::AuthCircuitDecision::Blocked {
        consecutive_failures,
        retry_after_secs,
        ..
    } = registry.allow_request(&broker_key, now, Some(broker_fp))
    {
        return Err(("broker", consecutive_failures, retry_after_secs));
    }

    let hec_key = kafka_hec_circuit_key(source_id);
    if let nanosiem_core::system_health::AuthCircuitDecision::Blocked {
        consecutive_failures,
        retry_after_secs,
        ..
    } = registry.allow_request(&hec_key, now, Some(hec_fp))
    {
        // Release any broker half-open probe we just claimed so it isn't stuck.
        registry.record_non_auth_error(&broker_key, now);
        return Err(("hec", consecutive_failures, retry_after_secs));
    }

    Ok(())
}

/// Release any in-flight half-open probe leases on both broker and `:hec`
/// circuits when worker startup aborts or cancels before proving auth.
fn release_cloud_pull_probe_leases(
    registry: &nanosiem_core::system_health::AuthCircuitRegistry,
    source_id: Uuid,
    now: chrono::DateTime<chrono::Utc>,
) {
    registry.record_non_auth_error(&kafka_broker_circuit_key(source_id), now);
    registry.record_non_auth_error(&kafka_hec_circuit_key(source_id), now);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_six_native_cloud_pull_types() {
        for kind in [
            "aws_s3",
            "aws_sqs",
            "crowdstrike_fdr",
            "gcp_pubsub",
            "azure_event_hubs",
            "kafka",
            "AWS_S3",
        ] {
            assert!(is_native_cloud_pull_type(kind), "{kind} should be native");
        }
        for push in ["http", "vector", "splunk_hec", "otlp", ""] {
            assert!(!is_native_cloud_pull_type(push), "{push} should not be native pull");
        }
    }

    #[test]
    fn config_fingerprint_changes_on_credential_rotation_or_rule_change() {
        let now = chrono::Utc::now();
        let cfg = SourceConfiguration {
            id: Uuid::new_v4(),
            name: "prod-s3".into(),
            description: None,
            config_type: "aws_s3".into(),
            connection_config: serde_json::json!({"sqs_queue_url": "https://sqs.us-east-1.amazonaws.com/123/q"}),
            credential_id: Some(Uuid::new_v4()),
            enabled: true,
            deployed: true,
            deployed_at: Some(now),
            created_at: now,
            updated_at: now,
            default_source_type: Some("aws_cloudtrail".into()),
            events_24h: None,
            bytes_per_day_24h: None,
            last_event_at: None,
            last_deployment: None,
        };
        let fp1 = compute_config_fingerprint(&cfg, &[], Some((1, 1000)));
        let fp2 = compute_config_fingerprint(&cfg, &[], Some((2, 2000)));
        assert_ne!(fp1, fp2, "credential rotation must invalidate fingerprint");

        let rule = RoutingRule {
            id: Uuid::new_v4(),
            source_configuration_id: cfg.id,
            priority: 10,
            match_field: "bucket".into(),
            match_type: "exact".into(),
            match_value: Some("ct-bucket".into()),
            target_source_type: "aws_cloudtrail".into(),
            created_at: now,
            fires_24h: None,
            last_fired_at: None,
        };
        let fp3 = compute_config_fingerprint(&cfg, &[rule], Some((1, 1000)));
        assert_ne!(fp1, fp3, "routing rule addition must invalidate fingerprint");
    }

    #[tokio::test]
    async fn lease_renewer_cancels_before_expiry_on_persistent_db_errors() {
        let (tx, rx) = watch::channel(false);
        let claimed_at = Instant::now();
        let lease_ttl = Duration::from_millis(180);
        let renew_interval = Duration::from_millis(50);

        let started = Instant::now();
        run_lease_renewer(
            Uuid::new_v4(),
            "node-a",
            lease_ttl,
            renew_interval,
            claimed_at,
            tx,
            rx.clone(),
            || async { Err("postgres connection refused".to_string()) },
        )
        .await;

        assert!(
            *rx.borrow(),
            "renewer must cancel local driver on persistent DB errors"
        );
        assert!(
            started.elapsed() < lease_ttl + Duration::from_millis(50),
            "renewer must cancel before/at local lease expiry, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn sanitize_supervisor_error_scrubs_all_secret_needles() {
        for (raw, leaked) in [
            ("auth failed: Authorization: Splunk super-secret-hec-tok", "super-secret-hec-tok"),
            ("header x-amz-security-token: IQoJb3JpZ2luX2Vjsecret", "IQoJb3JpZ2luX2Vjsecret"),
            ("bad private_key=-----BEGIN PRIVATE KEY-----abc", "BEGIN PRIVATE KEY"),
            ("oauth refresh_token=1//very-secret-rt", "very-secret-rt"),
            ("body grant_type=jwt&assertion=eyJhbGci.secret.sig", "eyJhbGci.secret.sig"),
            ("Bearer ya29.secret-gcp-token", "ya29.secret-gcp-token"),
        ] {
            let clean = sanitize_supervisor_error(raw);
            assert!(
                !clean.contains(leaked),
                "expected secret `{leaked}` redacted from `{clean}`"
            );
            assert!(clean.contains("[REDACTED]"), "expected [REDACTED] marker in `{clean}`");
        }
    }

    #[test]
    fn supervisor_respawn_gate_blocks_on_open_hec_circuit_even_when_broker_is_healthy() {
        let registry = nanosiem_core::system_health::AuthCircuitRegistry::default();
        let source_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let broker_key = kafka_broker_circuit_key(source_id);
        let hec_key = kafka_hec_circuit_key(source_id);

        // Simulate 5 restarts: each time Kafka broker connects cleanly, then HEC returns 401.
        for _ in 0..5 {
            assert!(
                cloud_pull_circuits_allow_spawn(&registry, source_id, "broker-fp", "hec-fp", now)
                    .is_ok()
            );
            registry.record_success(&broker_key, now, Some("broker-fp"));
            registry.record_auth_failure(
                &hec_key,
                "kafka HEC",
                401,
                "HTTP 401",
                now,
                Some("hec-fp"),
            );
        }

        // Broker circuit remains healthy, while HEC circuit is OPEN and blocks supervisor respawn!
        assert!(!registry.is_open(&broker_key));
        assert!(registry.is_open(&hec_key));
        let blocked =
            cloud_pull_circuits_allow_spawn(&registry, source_id, "broker-fp", "hec-fp", now)
                .expect_err("open :hec circuit must block supervisor respawn");
        assert_eq!(blocked.0, "hec");
        assert_eq!(blocked.1, 5);

        // Rotating ONLY the broker fingerprint does NOT clear the open :hec circuit.
        let still_blocked = cloud_pull_circuits_allow_spawn(
            &registry,
            source_id,
            "broker-fp-v2",
            "hec-fp",
            now,
        )
        .expect_err("broker rotation must not reset open :hec circuit");
        assert_eq!(still_blocked.0, "hec");

        // Rotating the HEC token fingerprint cleanly allows a probe!
        assert!(
            cloud_pull_circuits_allow_spawn(
                &registry,
                source_id,
                "broker-fp-v2",
                "hec-fp-v2",
                now,
            )
            .is_ok()
        );
    }
}
