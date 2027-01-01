// SPDX-License-Identifier: AGPL-3.0-or-later

use super::AppState;

use crate::handlers::AuditExt;
use nanosiem_core::audit::actions::{
    PARSER_REPO_CREATED, PARSER_REPO_SYNCED, PARSER_REPO_UPDATED, RULE_REPO_CREATED,
    RULE_REPO_SYNCED, RULE_REPO_UPDATED,
};
use nanosiem_core::audit::{AuditEvent, AuditSource};
#[cfg(feature = "enterprise")]
use nanosiem_core::crypto::EncryptionService;
use nanosiem_core::identity::IdentitySyncScheduler;
use nanosiem_core::marketplace::MarketplaceSyncService;
use nanosiem_core::mitre::{MitreRepository, MitreSync, MitreSyncOutcome};
use nanosiem_core::models::detection_rule::DetectionMode;
use nanosiem_parsers::parser_repository::ParserRepositoryService;
use nanosiem_rules::rule_repository::RuleRepositoryService;
use nanosiem_rules::tuning::versions::{PendingRuntimeSync, RuleVersionManager};
use nanosiem_core::DistributedSchedulerConfig;
use nanosiem_rules::DistributedDetectionScheduler;
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::custom_enrichment::scheduler::CustomEnrichmentScheduler;
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::integrations::CollectorScheduler;
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::melod::ModelCatalogScheduler;
use std::sync::Arc;

/// NAN-5886: consecutive failed post-migration refresh passes (one a minute)
/// before a non-transient failure is reported at ERROR.
const MIGRATION_REFRESH_REPORT_AFTER_PASSES: u64 = 3;

/// Structured metadata describing a ClickHouse-specific background scheduler that
/// is intentionally parked when `nanostore` mode is active (`A8.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParkedSchedulerSpec {
    pub scheduler: &'static str,
    pub reason: &'static str,
    pub nanostore_delegate: &'static str,
}

#[cfg(any(feature = "enterprise", test))]
pub(crate) const PARKED_HUNT_RECON_SPEC: ParkedSchedulerSpec = ParkedSchedulerSpec {
    scheduler: "hunt_recon",
    reason: "clickhouse_direct_client_census_not_applicable_in_nanostore",
    nanostore_delegate: "on_demand_nanostore_search_profile_and_census",
};

pub(crate) const PARKED_IDENTITY_SYNC_SPEC: ParkedSchedulerSpec = ParkedSchedulerSpec {
    scheduler: "identity_sync",
    reason: "vector_enrichment_lane_and_clickhouse_user_registry_absent_in_nanostore",
    nanostore_delegate: "postgres_and_nanostore_identity_lookup_tables",
};

pub(crate) const PARKED_MIGRATION_REFRESH_SPEC: ParkedSchedulerSpec = ParkedSchedulerSpec {
    scheduler: "migration_refresh",
    reason: "clickhouse_materialized_view_and_dictionary_refresh_absent_in_nanostore",
    nanostore_delegate: "nanostore_stateless_segment_catalog",
};

/// Record structured startup diagnostics + Prometheus status metrics when a
/// ClickHouse-only scheduler is intentionally parked under `nanostore`.
pub(crate) fn record_parked_scheduler_status(spec: ParkedSchedulerSpec, node_id: &str) {
    metrics::gauge!(
        "nanosiem_scheduler_parked",
        "scheduler" => spec.scheduler,
        "engine" => "nanostore",
        "reason" => spec.reason,
        "delegate" => spec.nanostore_delegate
    )
    .set(1.0);
    metrics::counter!(
        "nanosiem_scheduler_parked_transitions_total",
        "scheduler" => spec.scheduler,
        "engine" => "nanostore",
        "reason" => spec.reason
    )
    .increment(1);
    tracing::info!(
        scheduler = spec.scheduler,
        status = "parked",
        engine = "nanostore",
        reason = spec.reason,
        nanostore_delegate = spec.nanostore_delegate,
        node_id = %node_id,
        "Scheduler intentionally parked in nanostore mode"
    );
}

/// Clear the parked-scheduler gauge when a scheduler starts actively on the given engine.
pub(crate) fn record_active_scheduler_status(scheduler: &'static str, engine: &'static str) {
    metrics::gauge!(
        "nanosiem_scheduler_parked",
        "scheduler" => scheduler,
        "engine" => engine,
        "reason" => "active",
        "delegate" => "self"
    )
    .set(0.0);
}

/// Clear the parked-scheduler gauge when a scheduler starts actively in ClickHouse mode.
fn record_active_clickhouse_scheduler_status(spec: ParkedSchedulerSpec) {
    record_active_scheduler_status(spec.scheduler, "clickhouse");
}

/// Park a ClickHouse-only scheduler cleanly until graceful shutdown so leader/component
/// supervisors observe a live parked handle rather than an early task exit.
pub(crate) fn park_nanostore_scheduler(
    spec: ParkedSchedulerSpec,
    node_id: &str,
    shutdown: nanosiem_core::shutdown::ShutdownToken,
) -> tokio::task::JoinHandle<()> {
    record_parked_scheduler_status(spec, node_id);
    tokio::spawn(async move {
        shutdown.cancelled().await;
    })
}

impl AppState {
    /// Start the enterprise tenant-health exporter on the jobs leader.
    ///
    /// Configuration is default-off. Air-gap mode returns before constructing
    /// an HTTP client or task, even if stale exporter variables are present.
    /// Runs natively on both ClickHouse and zero-ClickHouse `nano/spool`
    /// (`nanostore`) deployments.
    #[cfg(feature = "enterprise")]
    pub fn start_tenant_health_exporter(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let nano_mode = self.nano_ocsf.is_some()
            || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode();
        record_active_scheduler_status(
            "tenant_health_exporter",
            if nano_mode { "nanostore" } else { "clickhouse" },
        );
        let config = match nanosiem_enterprise::health_exporter::HealthExporterConfig::from_env(
            self.config.airgap,
            self.config.deployment_id.as_deref(),
        ) {
            Ok(Some(config)) => config,
            Ok(None) => {
                tracing::info!(
                    "Tenant health export disabled; no exporter client or task constructed"
                );
                return Vec::new();
            }
            Err(error) => {
                tracing::error!(%error, "Tenant health export configuration rejected");
                return Vec::new();
            }
        };
        let engine = match self.nano_ocsf.as_ref() {
            Some(nano) => nanosiem_enterprise::health_exporter::HealthCollectorEngine::NanoStore(
                nanosiem_enterprise::health_exporter::NanoStoreHealthSource::from_env(Some(
                    nano.store().data_dir().to_path_buf(),
                )),
            ),
            None if nano_mode => {
                nanosiem_enterprise::health_exporter::HealthCollectorEngine::NanoStore(
                    nanosiem_enterprise::health_exporter::NanoStoreHealthSource::from_env(None),
                )
            }
            None => nanosiem_enterprise::health_exporter::HealthCollectorEngine::ClickHouse,
        };
        nanosiem_enterprise::health_exporter::start_for_engine(
            config,
            self.dual_pool.clone(),
            self.config.schema_id,
            Arc::clone(&self.license_status),
            self.config.is_license_enabled(),
            engine,
        )
    }

    /// Complete durable refresh-view invalidations created by ClickHouse
    /// migrations. Run immediately on leadership acquisition, then retry every
    /// minute; failures stay durable and are surfaced by SIEM Health.
    pub fn start_migration_refresh_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let shutdown = self.shutdown_token();
        if self.nano_ocsf.is_some() {
            return park_nanostore_scheduler(
                PARKED_MIGRATION_REFRESH_SPEC,
                &self.node_id,
                shutdown,
            );
        }
        record_active_clickhouse_scheduler_status(PARKED_MIGRATION_REFRESH_SPEC);
        let admin = self.dual_pool.clickhouse_admin().clone();
        let runtime = self.dual_pool.clickhouse().clone();
        let database =
            std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "nanosiem".to_string());

        tokio::spawn(async move {
            // NAN-5886: the pass retries every minute. A ClickHouse outage
            // warns until it has lasted the report threshold; any other
            // failure is reported once it failed three passes in a row.
            let mut failures = nanosiem_core::transient_outage::OutageTracker::default()
                .with_persistent_after_failures(MIGRATION_REFRESH_REPORT_AFTER_PASSES);
            loop {
                let result = nanosiem_core::db::migration_refresh::process_pending(
                    &admin, &runtime, &database,
                )
                .await;
                let now = std::time::Instant::now();
                match result {
                    Ok(summary) => {
                        if let Some(ended) = failures.record_success(now) {
                            tracing::info!(
                                failed_passes = ended.failures,
                                outage_secs = ended.elapsed.as_secs(),
                                "Post-migration refresh activation pass recovered"
                            );
                        }
                        if summary.attempted > 0 {
                            tracing::info!(
                                attempted = summary.attempted,
                                succeeded = summary.succeeded,
                                failed = summary.failed,
                                exhausted = summary.exhausted,
                                "Processed durable post-migration refresh activations"
                            );
                        }
                    }
                    Err(error) => {
                        let transient = nanosiem_core::transient_outage::is_transient_anyhow(&error);
                        match failures.record_error(now, transient) {
                            nanosiem_core::transient_outage::OutageStep::Report { failures, elapsed } => {
                                tracing::error!(
                                    %error,
                                    failed_passes = failures,
                                    failing_secs = elapsed.as_secs(),
                                    "Post-migration refresh activation pass still failing after retries; will keep retrying"
                                )
                            }
                            nanosiem_core::transient_outage::OutageStep::Warn { failures, .. } => {
                                tracing::warn!(
                                    %error,
                                    failed_passes = failures,
                                    transient,
                                    "Post-migration refresh activation pass failed; will retry"
                                )
                            }
                        }
                    }
                }

                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
            }
        })
    }

    /// Start distributed schedulers (detection rules + scheduled jobs via SKIP LOCKED).
    ///
    /// These run on ALL nodes, not just the leader. Each node competes for work
    /// via `SELECT FOR UPDATE SKIP LOCKED`, providing automatic load balancing.
    pub async fn start_distributed_schedulers(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::new();

        // --- Distributed detection scheduler ---
        if let Some(ref nano_ocsf) = self.nano_ocsf {
            // Ensure core GDPR and enterprise EvidencePack services built via legacy `::new()`
            // constructors route through the SearchService external executor (`NanoOcsfCoreSearchExecutor`),
            // and wire PostgreSQL into the GDPR read-time redaction cache (`NAN-6063` / `W10-P1-3b`).
            nanosiem_core::search::external_executor::install_gdpr_redaction_pool(
                self.pool.clone(),
            );
            nanosiem_core::gdpr::AnonymizationService::install_default_search_service(
                self.search_service.clone(),
            );
            #[cfg(feature = "enterprise")]
            nanosiem_enterprise::evidence_pack::EvidencePackService::install_default_search_service(
                self.search_service.clone(),
            );
            let signal_processor = self.shared_nano_signal_processor();
            // NAN-6033 / P1-8 + Wave 2 #7: Tier-0 real-time signal draining runs leader-only (in
            // `start_leader_schedulers` under `LeaderFence`); Tier-1 scheduled rules run
            // distributed across all replicas via PG `FOR UPDATE SKIP LOCKED`, while leader
            // late-arrival backchecks & 15m RT safety-net run in their own decoupled task so
            // heavy backchecks never freeze 5s scheduled claims.
            handles.extend(self.start_nano_ocsf_detection_scheduler(
                Arc::clone(nano_ocsf),
                signal_processor,
            ));
            self.spawn_nano_baseline_definitions_sync();
            tracing::info!(
                node_id = %self.node_id,
                "Stateless nanostore distributed Tier-1 detection scheduler started (SKIP LOCKED, zero ClickHouse)"
            );
        } else {
            let config = DistributedSchedulerConfig::from_env();
            tracing::info!(
                node_id = %self.node_id,
                poll_interval = config.poll_interval_secs,
                batch_size = config.batch_size,
                max_concurrent = config.max_concurrent_executions,
                stale_timeout = config.stale_claim_timeout_secs,
                "Starting distributed detection scheduler"
            );

            let scheduler = Arc::new(
                DistributedDetectionScheduler::new(
                    self.detection_service.clone(),
                    self.pool.clone(),
                    config,
                    self.node_id.clone(),
                )
                .with_developer_settings(self.pool.clone()),
            );

            // Backfill next_run_at for any rules missing it
            if let Err(e) = scheduler.backfill_next_run_at().await {
                tracing::warn!("Failed to backfill next_run_at: {}", e);
            }

            // Store reference for graceful shutdown
            {
                let mut guard = self.distributed_scheduler.write().await;
                *guard = Some(scheduler.clone());
            }

            handles.push(scheduler.start_with_shutdown(self.shutdown_token()));
            tracing::info!("Distributed detection scheduler started");
        }

        // D30-17 (F-11): Query changes and rollbacks commit a durable reconciliation
        // job with PostgreSQL state. Run on ALL nodes in BOTH ClickHouse and NanoStore
        // modes (`reconcile_rule_runtime_sync` fans out Tier-0 sync in NanoStore mode
        // and updates ClickHouse MVs in ClickHouse mode).
        handles.push(self.start_rule_runtime_sync_reconciler());
        tracing::info!("Distributed rule runtime reconciliation started");

        // NAN-4954: deliver security-critical audit events whose inline
        // ClickHouse write failed from the PostgreSQL outbox. Every node drains
        // (SKIP LOCKED claims), and it keeps the backlog health event current.
        handles.push(
            Arc::new(nanosiem_core::audit::AuditOutboxDrainer::new(
                self.audit_emitter.clone(),
                self.pool.clone(),
            ))
            .start(self.shutdown_token()),
        );
        tracing::info!("Security audit outbox drainer started (all nodes, 10s tick)");

        // v2.7.3-rc.5 (P1-3): deliver cross-domain risk signals (baselines + hunts)
        // durably from `risk_signal_outbox` across all replicas via SKIP LOCKED.
        handles.push(crate::state::risk_signals::start_risk_signal_outbox_drainer(self));
        tracing::info!("Risk signal outbox drainer started (all nodes, 15s tick)");

        // --- Distributed scheduled jobs ---
        // These are inputlookup ingestion jobs that fetch remote feed URLs over
        // the network (see SchedulerService::fetch_and_process). That's an egress
        // path, so the loop must NOT run in air-gap mode. The detection scheduler
        // above is internal (ClickHouse/PG only) and keeps running regardless.
        if !self.config.egress_jobs_enabled() {
            tracing::info!(
                "AIRGAP_MODE: skipping distributed scheduled jobs loop (remote inputlookup feed ingestion)"
            );
        } else {
            handles.extend(self.start_distributed_ingest_scheduler());
        }

        // --- Distributed scheduled reports (NAN-1793) ---
        // Runs on ALL nodes via SKIP LOCKED (same pattern as scheduled jobs).
        // Report execution is internal (ClickHouse + PostgreSQL only); the
        // completion `report_ready` webhook is best-effort and SSRF-guarded, so
        // unlike the feed-fetch jobs loop this is NOT egress-gated — reports
        // still generate (and notify in-app) in air-gap mode.
        {
            let report_service = nanosiem_core::ReportService::with_node_id(
                self.pool.clone(),
                self.search_service.clone(),
                self.node_id.clone(),
            )
            .with_denied_source_audit(
                nanosiem_core::search::denied_source_audit::EmitterDeniedSourceAuditSink::new(
                    self.audit_emitter.clone(),
                ),
            );
            let poll_interval: u64 = std::env::var("REPORT_SCHEDULER_POLL_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30);
            handles.push(
                report_service.start_scheduler_with_shutdown(poll_interval, self.shutdown_token()),
            );
            tracing::info!(
                "Distributed report scheduler started ({}s poll)",
                poll_interval
            );
        }

        handles
    }

    /// Return the single shared [`nanosiem_search::nano_ocsf::signals::NanoSignalProcessor`]
    /// instance owned by [`AppState`] so Tier-0 real-time draining, Tier-1 scheduled/gap/backcheck
    /// sweeps, and manual rule triggers share the exact same suppression cache, retry buffer, and
    /// in-memory Tier-0 gap state.
    pub(crate) fn shared_nano_signal_processor(
        &self,
    ) -> Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor> {
        Arc::clone(
            self.nano_signal_processor
                .get_or_init(|| Arc::new(self.build_nano_signal_processor())),
        )
    }

    /// Construct a [`nanosiem_search::nano_ocsf::signals::NanoSignalProcessor`] wired with
    /// PostgreSQL persistence, webhooks, Multi-VM `Tier0IngestClient`s carrying
    /// `NANO_INTERNAL_CONTROL_TOKEN` + `NANO_INGEST_TOKEN`, and enterprise case-grouping /
    /// shadow-investigation hooks.
    pub(crate) fn build_nano_signal_processor(
        &self,
    ) -> nanosiem_search::nano_ocsf::signals::NanoSignalProcessor {
        use nano_spool::detection::Tier0IngestClient;
        use nanosiem_core::webhooks::{WebhookRepository, WebhookService};
        use nanosiem_search::nano_ocsf::signals::{
            NanoSignalProcessor, NanoSignalProcessorConfig,
        };

        let mut cfg = NanoSignalProcessorConfig::from_env();
        if cfg.effective_ingest_urls().is_empty() {
            let fallback_urls = crate::handlers::parsers_forge::resolve_forge_ingest_base_urls();
            cfg.ingest_url = fallback_urls.first().cloned();
            cfg.ingest_urls = fallback_urls;
        }
        let internal_token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let ingest_token = nanosiem_core::audit::AuditEmitter::resolve_nano_ingest_token();
        let clients: Vec<Tier0IngestClient> = cfg
            .effective_ingest_urls()
            .into_iter()
            .filter_map(|url| match Tier0IngestClient::from_ingest_url(&url) {
                Ok(client) => Some(
                    client
                        .with_internal_control_token(internal_token.clone())
                        .with_ingest_token(ingest_token.clone()),
                ),
                Err(err) => {
                    tracing::warn!(url, error = %err, "Invalid NANO_OCSF_INGEST_URL(S) entry for NanoSignalProcessor");
                    None
                }
            })
            .collect();

        #[allow(unused_mut)]
        let mut processor = NanoSignalProcessor::new(self.pool.clone(), cfg)
            .with_ingest_clients(clients)
            .with_shadow_investigation(Arc::clone(&self.shadow_investigation_hook))
            .with_webhook_service(WebhookService::new(WebhookRepository::new(
                self.pool.clone(),
            )));

        #[cfg(feature = "enterprise")]
        {
            let case_grouping = licensed_case_grouping_hook(
                nanosiem_enterprise::cases::case_grouping_hook(
                    self.pool.clone(),
                    self.dual_pool.clone(),
                    self.shadow_investigation_service.clone(),
                ),
                self.license_status.clone(),
                self.detection_service.case_storm_breaker().clone(),
                self.pool.clone(),
                "nano_signal_processor",
            );
            processor = processor.with_case_grouping(case_grouping);
        }

        processor
    }

    /// Round 3 #13 (R2 D10): best-effort push of every enabled log source's `timezone` to all
    /// nanostore nodes after a log-source change. The leader's ingest watchdog re-pushes every
    /// tick, so a node that restarts or misses this push converges within 30 s.
    pub(crate) fn spawn_nano_source_timezone_sync(&self) {
        if self.nano_ocsf.is_none() {
            return;
        }
        let internal_token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let pool = self.pool.clone();
        tokio::spawn(async move {
            nanosiem_core::nanostore_control_plane::notify_control_plane(
                &pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_TIMEZONES,
            )
            .await;
            let endpoints =
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&pool).await;
            if endpoints.is_empty() {
                return;
            }
            let Ok(client) = build_internal_tier0_http_client() else {
                return;
            };
            if let Err(err) =
                push_source_timezones_to_nanostore(&pool, &client, &endpoints, internal_token.as_deref()).await
            {
                tracing::debug!(error = %err, "source timezone push deferred to the watchdog loop");
            }
        });
    }

    /// Synchronously push active Tier-0 real-time rules to ALL configured `nanostore` ingest
    /// nodes (`PUT /internal/detections/tier0/rules` with `X-Nano-Internal-Token`), serialized
    /// behind [`Tier0RulesSyncCoordinator`] with a monotonic revision check so concurrent rule
    /// mutations never overwrite a newer ruleset with a stale snapshot.
    ///
    /// Returns `Ok(())` ONLY when every configured ingest endpoint succeeded (or when no ingest
    /// endpoints are configured so RealTime rules fall back to Tier-1).
    pub(crate) async fn sync_nano_tier0_rules_now(&self) -> Result<(), String> {
        if self.nano_ocsf.is_none() {
            return Ok(());
        }
        let internal_token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let pool = self.pool.clone();
        let coordinator = Arc::clone(&self.tier0_rules_sync);
        let target_rev = coordinator.bump_requested_revision();
        coordinator
            .sync_to_revision(target_rev, || async move {
                let repo = nanosiem_core::db::repository::DetectionRuleRepository::new(pool.clone());
                let rules = repo
                    .list_active()
                    .await
                    .map_err(|e| format!("failed to load active detection rules for Tier-0 sync: {e}"))?;
                let specs = nanosiem_search::nano_ocsf::signals::build_tier0_rule_specs(&rules);
                let cp_payload = serde_json::json!({ "rules": &specs });
                if let Err(err) = nanosiem_core::nanostore_control_plane::publish_control_state(
                    &pool,
                    nanosiem_core::nanostore_control_plane::DOMAIN_TIER0_RULES,
                    &cp_payload,
                )
                .await
                {
                    tracing::warn!(error = %err, "Failed publishing tier0_rules to nanostore_control_state");
                }
                let endpoints =
                    crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&pool)
                        .await;
                if endpoints.is_empty() {
                    return Ok(());
                }
                let client = build_internal_tier0_http_client()
                    .map_err(|e| format!("failed to build Tier-0 HTTP client: {e}"))?;
                let outcomes =
                    fanout_tier0_rule_sync(&client, &endpoints, &specs, internal_token.as_deref())
                        .await;
                let failures: Vec<String> = outcomes
                    .into_iter()
                    .filter_map(|(endpoint, res)| res.err().map(|err| format!("{endpoint}: {err}")))
                    .collect();
                if failures.is_empty() {
                    Ok(())
                } else {
                    Err(format!(
                        "Tier-0 rule sync failed on {}/{} ingest endpoint(s): {}",
                        failures.len(),
                        endpoints.len(),
                        failures.join("; ")
                    ))
                }
            })
            .await
    }

    /// Best-effort, non-blocking fan-out push of active Tier-0 real-time rules to ALL configured
    /// `nanostore` ingest nodes (`PUT /internal/detections/tier0/rules` with `X-Nano-Internal-Token`)
    /// after a rule CRUD / lifecycle mutation (`P1-1`), serialized via [`Tier0RulesSyncCoordinator`]
    /// so overlapping mutations never race or apply stale snapshots out of order.
    pub(crate) fn spawn_nano_tier0_rules_sync(&self) {
        if self.nano_ocsf.is_none() {
            return;
        }
        let internal_token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let pool = self.pool.clone();
        let coordinator = Arc::clone(&self.tier0_rules_sync);
        // Bump requested revision synchronously on the caller thread BEFORE spawning so every
        // earlier spawned task observes this newer revision when it acquires `sync_lock`.
        let target_rev = coordinator.bump_requested_revision();
        tokio::spawn(async move {
            let res = coordinator
                .sync_to_revision(target_rev, || async move {
                    let repo =
                        nanosiem_core::db::repository::DetectionRuleRepository::new(pool.clone());
                    let rules = repo
                        .list_active()
                        .await
                        .map_err(|e| format!("failed to list active rules: {e}"))?;
                    let specs = nanosiem_search::nano_ocsf::signals::build_tier0_rule_specs(&rules);
                    let cp_payload = serde_json::json!({ "rules": &specs });
                    if let Err(err) = nanosiem_core::nanostore_control_plane::publish_control_state(
                        &pool,
                        nanosiem_core::nanostore_control_plane::DOMAIN_TIER0_RULES,
                        &cp_payload,
                    )
                    .await
                    {
                        tracing::warn!(error = %err, "Failed publishing tier0_rules to nanostore_control_state");
                    }
                    let endpoints =
                        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(
                            &pool,
                        )
                        .await;
                    if endpoints.is_empty() {
                        return Ok(());
                    }
                    let client = build_internal_tier0_http_client()
                        .map_err(|e| format!("failed to build Tier-0 HTTP client: {e}"))?;
                    let outcomes = fanout_tier0_rule_sync(
                        &client,
                        &endpoints,
                        &specs,
                        internal_token.as_deref(),
                    )
                    .await;
                    let failures: Vec<String> = outcomes
                        .into_iter()
                        .filter_map(|(endpoint, r)| {
                            r.err().map(|err| format!("{endpoint}: {err}"))
                        })
                        .collect();
                    if failures.is_empty() {
                        Ok(())
                    } else {
                        Err(failures.join("; "))
                    }
                })
                .await;
            if let Err(err) = res {
                tracing::debug!(
                    error = %err,
                    "Best-effort Tier-0 real-time rule hot-swap after mutation deferred to sync loop"
                );
            }
        });
    }

    /// Synchronously build the authoritative dynamic baseline definitions snapshot from
    /// PostgreSQL, publish it to `nanostore_control_state` under `DOMAIN_BASELINE_DEFINITIONS`,
    /// and fan out `PUT {endpoint}/internal/baseline/definitions` (with `X-Nano-Internal-Token`)
    /// to every active `nano-spool` ingest endpoint.
    ///
    /// Returns `Ok((pushed_endpoints, push_errors))` on completion (even when individual ingest
    /// endpoints are unreachable in dev/partial outages, surfacing warnings in `push_errors`).
    pub(crate) async fn sync_nano_baseline_definitions_now(
        &self,
    ) -> Result<(usize, Vec<String>), String> {
        if self.nano_ocsf.is_none() {
            return Ok((0, Vec::new()));
        }
        let target_rev = self.baseline_definitions_sync.bump_requested_revision();
        self.sync_nano_baseline_definitions_for_rev(target_rev).await
    }

    async fn sync_nano_baseline_definitions_for_rev(
        &self,
        target_rev: u64,
    ) -> Result<(usize, Vec<String>), String> {
        if self.nano_ocsf.is_none() {
            return Ok((0, Vec::new()));
        }
        let internal_token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let pool = self.pool.clone();
        let coordinator = Arc::clone(&self.baseline_definitions_sync);
        coordinator
            .sync_to_revision(target_rev, move |fallback_wire_rev| async move {
                let repo =
                    nanosiem_behavior::BaselineDefinitionRepository::new(pool.clone());
                let mut payload = repo
                    .build_spool_push_payload(0)
                    .await
                    .map_err(|e| format!("failed to build baseline definitions payload: {e}"))?;
                // P1-20: Enforce strict 12 MiB total push payload cap before publishing to PG or
                // fanning out to nano-spool so oversized snapshots fail loudly instead of 413ing.
                if let Err(err) =
                    nanosiem_behavior::definitions::validate_spool_push_payload_size(&payload)
                {
                    tracing::error!(
                        error = %err,
                        "Baseline definitions push payload exceeded maximum allowed size"
                    );
                    return Err(err);
                }
                // P1-19: Use the globally monotonic Postgres `version` from
                // `nanostore_control_state` as `payload.revision` so ALL API replicas emit
                // strictly ordered revisions instead of an in-process `AtomicU64`.
                match publish_baseline_definitions_control_state(&pool, &payload).await {
                    Ok(Some(pg_version)) => {
                        payload.revision = pg_version;
                    }
                    Ok(None) => {
                        // N-1 rolling upgrade before `nanostore_control_state` exists: fall back
                        // to local wire revision.
                        payload.revision = fallback_wire_rev;
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "Failed publishing baseline_definitions to nanostore_control_state"
                        );
                        return Err(format!(
                            "failed publishing baseline_definitions to nanostore_control_state: {err}"
                        ));
                    }
                }
                let endpoints =
                    crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&pool)
                        .await;
                if endpoints.is_empty() {
                    return Ok((0, Vec::new()));
                }
                let client = build_internal_tier0_http_client()
                    .map_err(|e| format!("failed to build baseline definitions HTTP client: {e}"))?;
                let outcomes = fanout_baseline_definitions_sync(
                    &client,
                    &endpoints,
                    &payload,
                    internal_token.as_deref(),
                )
                .await;
                let mut pushed = 0usize;
                let mut errors = Vec::new();
                for (endpoint, res) in outcomes {
                    match res {
                        Ok(()) => pushed += 1,
                        Err(err) => errors.push(format!("{endpoint}: {err}")),
                    }
                }
                Ok((pushed, errors))
            })
            .await
    }

    /// Best-effort, non-blocking fan-out push of dynamic baseline definitions to
    /// `nanostore_control_state` and all active `nano-spool` ingest replicas.
    pub(crate) fn spawn_nano_baseline_definitions_sync(&self) {
        if self.nano_ocsf.is_none() {
            return;
        }
        let state = self.clone();
        // Bump requested revision synchronously on the caller thread BEFORE spawning so any
        // concurrent sync observes this newer revision when it acquires the coordinator mutex.
        let target_rev = state.baseline_definitions_sync.bump_requested_revision();
        tokio::spawn(async move {
            match state
                .sync_nano_baseline_definitions_for_rev(target_rev)
                .await
            {
                Ok((pushed, errors)) if !errors.is_empty() => {
                    tracing::warn!(
                        pushed_endpoints = pushed,
                        error_count = errors.len(),
                        errors = %errors.join("; "),
                        "Best-effort baseline definitions sync completed with endpoint push warnings"
                    );
                }
                Ok((pushed, _)) => {
                    tracing::debug!(
                        pushed_endpoints = pushed,
                        "Pushed dynamic baseline definitions to nano-spool"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Best-effort baseline definitions sync failed"
                    );
                }
            }
        });
    }

    /// Leader-only worker for the durable nanostore GDPR erasure queue (round 3 #7): resolves
    /// active ingest replicas dynamically from PostgreSQL `nanostore_ingest_nodes` on each pass
    /// (falling back to static `NANO_OCSF_INGEST_URLS`), notifies ingest pods, and posts each
    /// due job to every active node until all of them report the subject verified gone.
    pub(super) fn start_nanostore_gdpr_erasure_worker(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let shutdown = self.shutdown_token();
        tokio::spawn(async move {
            let static_endpoints = crate::handlers::parsers_forge::resolve_forge_ingest_base_urls();
            let initial_endpoints =
                nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls_with_fallback(
                    &pool,
                    &static_endpoints,
                )
                .await;
            if initial_endpoints.is_empty()
                && !nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode()
            {
                tracing::info!("nanostore GDPR erasure worker parked (no nanostore endpoints configured)");
                shutdown.cancelled().await;
                return;
            }
            let token = crate::handlers::parsers_forge::resolve_internal_control_token();
            // Wave 6B (R3-a3-10): nanostore takes erasures only with the admin-scope token.
            let admin_token = std::env::var(NANO_INTERNAL_ADMIN_TOKEN_ENV)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            if admin_token.is_none() {
                tracing::warn!(
                    "{NANO_INTERNAL_ADMIN_TOKEN_ENV} is not set: nanostore refuses GDPR erasures without it (403 admin_scope_required); jobs stay queued and retry"
                );
            }
            let client = match crate::handlers::parsers_forge::nanostore_client_builder()
                .timeout(std::time::Duration::from_secs(NANOSTORE_GDPR_ERASE_TIMEOUT_SECS))
                .build()
            {
                Ok(c) => c,
                Err(err) => {
                    tracing::error!(error = %err, "nanostore GDPR erasure worker could not build its HTTP client");
                    return;
                }
            };
            let secs = std::env::var("NANO_GDPR_NANOSTORE_JOB_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(30);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {}
                }
                let live_endpoints =
                    nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls_with_fallback(
                        &pool,
                        &static_endpoints,
                    )
                    .await;
                if live_endpoints.is_empty() {
                    continue;
                }
                run_nanostore_gdpr_jobs_once(
                    &pool,
                    &client,
                    &live_endpoints,
                    token.as_deref(),
                    admin_token.as_deref(),
                )
                .await;
            }
        })
    }

    /// Leader-only background task (`P1-1` + `P1-8` + `NEW-P1-6`) that delegates directly to
    /// [`NanoSignalProcessor::sync_tier0_rules`] and [`NanoSignalProcessor::drain_and_process_once`]
    /// across ALL configured `NANO_OCSF_INGEST_URLS` with `X-Nano-Internal-Token`, preserving
    /// PostgreSQL `nanostore_tier0_watermarks` and `TransientPgError` watermark holdback.
    pub(super) fn start_nano_ocsf_realtime_signal_processor(
        &self,
        processor: Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor>,
    ) -> tokio::task::JoinHandle<()> {
        use nanosiem_core::db::repository::DetectionRuleRepository;
        use nanosiem_core::settings::DeveloperSettingsRepository;

        let pool = self.pool.clone();
        let node_id = self.node_id.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let tier0_sync = Arc::clone(&self.tier0_rules_sync);

        tokio::spawn(async move {
            if !processor.has_ingest_client()
                && !nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode()
            {
                tracing::info!(
                    node_id = %node_id,
                    "Nanostore Tier-0 real-time signal loop parked (not in NanoStore mode and no NANO_OCSF_INGEST_URLS configured)"
                );
                shutdown.cancelled().await;
                return;
            }

            let rule_repo = DetectionRuleRepository::new(pool.clone());
            let dev_settings = DeveloperSettingsRepository::new(pool.clone());
            let poll_ms = processor.config().poll_interval_ms.max(25);
            let rule_sync_secs = processor.config().rule_sync_interval_secs.max(1);

            let mut drain_interval =
                tokio::time::interval(std::time::Duration::from_millis(poll_ms));
            drain_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut sync_interval =
                tokio::time::interval(std::time::Duration::from_secs(rule_sync_secs));
            sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut cached_rules: Vec<nanosiem_core::models::DetectionRule> = Vec::new();
            let mut rules_loaded = false;
            let mut scheduler_enabled = true;

            tracing::info!(
                node_id = %node_id,
                endpoints = processor.endpoint_count(),
                poll_ms,
                rule_sync_secs,
                "Nanostore Tier-0 real-time signal processor & multi-VM rule-sync loop running (delegated to NanoSignalProcessor::drain_and_process_once, PG watermarks + LeaderFence)"
            );

            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = sync_interval.tick() => {
                        if !fence.still_leader(&pool).await {
                            continue;
                        }

                        let _sync_guard = tier0_sync.lock().await;
                        match dev_settings.is_detection_scheduler_enabled().await {
                            Ok(false) => {
                                scheduler_enabled = false;
                                if !cached_rules.is_empty() {
                                    cached_rules.clear();
                                }
                                if let Err(err) = processor.sync_tier0_rules(&[], false).await {
                                    tracing::debug!(
                                        error = %err,
                                        "Failed to clear Tier-0 rules while scheduler is disabled"
                                    );
                                }
                                continue;
                            }
                            Ok(true) => {
                                scheduler_enabled = true;
                            }
                            Err(err) => {
                                tracing::debug!(error = %err, "Could not read detection toggle for Tier-0 sync");
                            }
                        }

                        match rule_repo.list_active().await {
                            Ok(rules) => {
                                cached_rules = rules;
                                rules_loaded = true;
                                match processor.sync_tier0_rules(&cached_rules, false).await {
                                    Ok(Some(rep)) => {
                                        tracing::info!(
                                            endpoints = processor.endpoint_count(),
                                            loaded = rep.loaded,
                                            skipped_tier1 = rep.skipped_tier1,
                                            errors = rep.errors.len(),
                                            generation = rep.generation,
                                            swap_us = rep.swap_duration_us,
                                            "Hot-swapped Tier-0 real-time rules to nanostore"
                                        );
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        tracing::debug!(
                                            error = %err,
                                            "Tier-0 rule sync to nanostore failed (will retry)"
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "Failed to load active rules for Tier-0 sync");
                            }
                        }
                    }
                    _ = drain_interval.tick() => {
                        if !rules_loaded || !scheduler_enabled {
                            continue;
                        }
                        if !fence.still_leader(&pool).await {
                            continue;
                        }

                        match processor.drain_and_process_once(&cached_rules).await {
                            Ok(rep) => {
                                if rep.signals_drained > 0
                                    || rep.pg_transient_errors > 0
                                    || rep.ring_gap_events > 0
                                    || rep.boot_id_reset_events > 0
                                    || rep.throttled_events > 0
                                    || rep.findings_retry_buffered > 0
                                {
                                    tracing::info!(
                                        endpoints = processor.endpoint_count(),
                                        drained = rep.signals_drained,
                                        alerts = rep.alerts_created,
                                        live = rep.live_matches_recorded,
                                        window_deduped = rep.window_deduped,
                                        pg_deduped = rep.pg_deduped,
                                        pg_transient_errors = rep.pg_transient_errors,
                                        findings_2004 = rep.findings_emitted,
                                        findings_retry_buffered = rep.findings_retry_buffered,
                                        next_seq = rep.next_seq,
                                        ring_dropped = rep.ring_dropped_total,
                                        ring_gaps = rep.ring_gap_events,
                                        boot_id_resets = rep.boot_id_reset_events,
                                        throttled_events = rep.throttled_events,
                                        tier0_gap_detected = rep.tier0_gap_detected,
                                        "Processed nanostore Tier-0 real-time signals via drain_and_process_once"
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    error = %err,
                                    "Nanostore Tier-0 signal drain failed (will retry with PG watermark intact)"
                                );
                            }
                        }
                    }
                }
            }
        })
    }

    /// Distributed Tier-1 nanostore detection scheduler (`P1-8` + `P1-10` + Wave 2 #7/#8):
    /// Spawns TWO decoupled background tasks sharing the same `ShutdownToken` and `LeaderFence`:
    /// 1. **Tier-1 scheduled rule loop (`5s` poll, `FOR UPDATE SKIP LOCKED`)**: backfills missing
    ///    `next_run_at`, claims co-due rules, runs independent log (fast -> heavy), dataset
    ///    (`buffer_unordered(8)`), and retro-hunt tracks concurrently with zero HoL blocking, and
    ///    batch-releases PG claims (`get_schedule_crons` + `release_claims_batch`).
    /// 2. **Decoupled leader backcheck & 15m RealTime safety-net loop (`>= 15s` interval)**:
    ///    seeds `seen_segment_ids`, runs 72h late-arrival back-checks and RealTime fallback / gap
    ///    reconciliation completely off the Tier-1 critical path so heavy backchecks never freeze
    ///    5s scheduled rule claims on single-node or leader nodes.
    fn start_nano_ocsf_detection_scheduler(
        &self,
        nano_ocsf: Arc<nanosiem_search::NanoOcsfBackend>,
        signal_processor: Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        use futures::{stream, StreamExt};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::db::repository::DetectionRuleRepository;
        use nanosiem_rules::detection::scheduler::calculate_next_run_phased;
        use nanosiem_core::query::{contains_risk_command, parse_query, Dataset};
        use nanosiem_core::settings::DeveloperSettingsRepository;
        use nanosiem_search::nano_ocsf::detections::{
            classify_scheduled_rule_weight, LateArrivalBackcheckConfig, NanoOcsfRuleSpec,
            ScheduledRuleWeight,
        };
        use std::collections::HashMap;

        let dist_config = DistributedSchedulerConfig::from_env();
        let explicit_nano_batch = std::env::var("NANO_OCSF_DETECTION_BATCH_SIZE").ok();
        let explicit_nrt_batch = std::env::var("NRT_CLAIM_BATCH_SIZE").ok();
        let container_mem_mib = nano_spool::sizing::effective_container_memory_mib();
        let container_cpus = nano_spool::sizing::effective_container_cpus();
        let max_concurrent_rules = dist_config.max_concurrent_executions;
        let initial_batch_size = resolve_dynamic_nanostore_batch_size(
            explicit_nano_batch.as_deref(),
            explicit_nrt_batch.as_deref(),
            max_concurrent_rules,
            container_mem_mib,
            container_cpus,
            nano_ocsf.workload_monitor().pressure_state(),
            nano_ocsf.lane_controller().is_interactive_idle(),
        );
        let stale_claim_timeout_secs =
            i64::try_from(dist_config.effective_stale_claim_timeout_secs().max(60)).unwrap_or(600);
        let max_catchup_minutes = dist_config.max_catchup_minutes.max(1);
        let max_catchup_secs = (max_catchup_minutes as u64).saturating_mul(60);
        // R2 G1 defect 4: the periodic Tier-1 safety sweep is on by default (15 min); set 0 to
        // turn it off.
        let tier0_safety_reconcile_secs: u64 = std::env::var("NANO_TIER0_SAFETY_RECONCILE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(900);
        let poll_secs = poll_interval_secs(
            std::env::var("NANO_OCSF_DETECTION_POLL_INTERVAL_SECS")
                .ok()
                .as_deref(),
            DEFAULT_NANOSTORE_DETECTION_POLL_SECS,
        );
        let backcheck_interval = std::time::Duration::from_secs(
            poll_secs.max(DEFAULT_NANOSTORE_BACKCHECK_INTERVAL_SECS),
        );
        let default_lookback_minutes: i64 = std::env::var("NRT_DEFAULT_LOOKBACK_MINUTES")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&m| m > 0)
            .unwrap_or(15);

        let backcheck_config = LateArrivalBackcheckConfig::from_env();
        let post_pipeline_scan_cap = backcheck_config.post_pipeline_scan_cap.max(1);
        let rule_breaker = self.detection_service.rule_circuit_breaker().clone();
        let storm_threshold = backcheck_config.max_alerts_per_rule_per_tick.max(1);
        let pool = self.pool.clone();
        let node_id = self.node_id.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();

        // Task 2 (Wave 2 #7): Decoupled leader-only late-arrival backcheck & 15m RT safety-net loop.
        let backcheck_handle = spawn_nano_ocsf_backcheck_scheduler(
            pool.clone(),
            Arc::clone(&nano_ocsf),
            Arc::clone(&signal_processor),
            node_id.clone(),
            fence,
            shutdown.clone(),
            backcheck_config,
            backcheck_interval,
            default_lookback_minutes,
            max_catchup_secs,
            tier0_safety_reconcile_secs,
        );

        // Task 1: Tier-1 distributed SKIP LOCKED scheduled rule loop (never blocked by backchecks).
        let scheduled_handle = tokio::spawn(async move {
            let rule_repo = DetectionRuleRepository::new(pool.clone());
            let dev_settings = DeveloperSettingsRepository::new(pool.clone());
            let health_repo = nanosiem_core::system_health::SystemHealthRepository::new(pool.clone());
            let phase_cap_secs = resolve_nanostore_phase_cap_secs(
                std::env::var("NANO_OCSF_DETECTION_PHASE_MAX_SECS")
                    .ok()
                    .as_deref(),
            );

            // Backfill `next_run_at` for any scheduled rules created without one, honoring
            // each rule's `schedule_cron` on the deterministic phased grid.
            match rule_repo.list_missing_next_run_at().await {
                Ok(missing) if !missing.is_empty() => {
                    let now = chrono::Utc::now();
                    for rule in missing {
                        if let Some(ref cron) = rule.schedule_cron {
                            let next = calculate_next_run_phased(cron, now, rule.id, phase_cap_secs);
                            if let Err(err) = rule_repo.update_next_run_at(rule.id, Some(next)).await
                            {
                                tracing::debug!(
                                    rule_id = %rule.id,
                                    error = %err,
                                    "Failed to backfill next_run_at for nanostore rule"
                                );
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to list rules missing next_run_at");
                }
            }

            let mut interval = tokio::time::interval(std::time::Duration::from_secs(poll_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut lag_checked_at: Option<std::time::Instant> = None;

            // Wave 2 #8 + Fable R1 P1-3: Bounded off-loop semaphore + JoinSet + in-flight
            // rule-ID set for slow retro-hunt rules so 1-2 active retro-hunts never stall fast
            // 5s log ticks AND a long-running or queued hunt can never be re-claimed / double-run
            // by its own node (or prematurely released by the overflow branch).
            let retro_sem = Arc::new(tokio::sync::Semaphore::new(NANOSTORE_RETRO_HUNT_CONCURRENCY));
            let in_flight_retro_rule_ids: Arc<
                std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>,
            > = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
            let mut retro_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

            let initial_dataset_concurrency =
                resolve_nanostore_dataset_rule_concurrency(pool.options().get_max_connections());
            tracing::info!(
                node_id = %node_id,
                poll_secs,
                phase_cap_secs,
                initial_batch_size,
                container_mem_mib,
                container_cpus,
                dataset_concurrency = initial_dataset_concurrency,
                retro_hunt_concurrency = NANOSTORE_RETRO_HUNT_CONCURRENCY,
                max_drain_batches = MAX_NANOSTORE_DRAIN_BATCHES_PER_TICK,
                stale_claim_timeout_secs,
                default_lookback_minutes,
                "Nanostore Tier-1 scheduled detection loop running (SKIP LOCKED + independent tracks + decoupled backchecks)"
            );

            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }

                // Reap any completed off-loop retro-hunt tasks cleanly and surface panics/aborts.
                while let Some(res) = retro_tasks.try_join_next() {
                    if let Err(err) = res {
                        tracing::warn!(
                            error = %err,
                            "Background nanostore retro-hunt task failed or panicked"
                        );
                    }
                }

                match dev_settings.is_detection_scheduler_enabled().await {
                    Ok(false) => {
                        tracing::debug!("Detection scheduler disabled via developer settings; skipping nanostore tick");
                        continue;
                    }
                    Ok(true) => {}
                    Err(error) => {
                        tracing::debug!(%error, "Could not read detection scheduler toggle; proceeding");
                    }
                }

                if lag_checked_at.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(60))
                {
                    lag_checked_at = Some(std::time::Instant::now());
                    match nanosiem_rules::detection::schedule_lag::read_dedicated_schedule_lag(&pool, None)
                        .await
                    {
                        Ok(lag) => {
                            nanosiem_rules::detection::schedule_lag::record_schedule_lag(&lag)
                        }
                        Err(error) => {
                            tracing::warn!(%error, "Nanostore detection scheduling-lag check failed");
                        }
                    }
                }

                let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();

                // Distributed SKIP LOCKED execution of due scheduled rules across independent tracks:
                // - Log track: fast shared-scan rules first (released immediately), then heavy chunks
                // - Non-log dataset track: bounded `buffer_unordered(8)` concurrent evaluation
                // - Retro-hunt track: off-loop bounded permits (`NANOSTORE_RETRO_HUNT_CONCURRENCY`)
                //   so slow historical IOC hunts never head-of-line block fast log or dataset rules.
                let drain_started = std::time::Instant::now();
                let mut batches_run: usize = 0;
                loop {
                    if batches_run > 0 {
                        if shutdown.is_cancelled() {
                            break;
                        }
                        if matches!(dev_settings.is_detection_scheduler_enabled().await, Ok(false))
                        {
                            break;
                        }
                    }
                    batches_run += 1;

                    let live_pressure = nano_ocsf.workload_monitor().pressure_state();
                    let live_interactive_idle = nano_ocsf.lane_controller().is_interactive_idle();
                    let effective_batch_size = resolve_dynamic_nanostore_batch_size(
                        explicit_nano_batch.as_deref(),
                        explicit_nrt_batch.as_deref(),
                        max_concurrent_rules,
                        container_mem_mib,
                        container_cpus,
                        live_pressure,
                        live_interactive_idle,
                    );

                    let claimed = match rule_repo
                        .claim_due_rules(effective_batch_size, &node_id, stale_claim_timeout_secs)
                        .await
                    {
                        Ok(rules) => rules,
                        Err(error) => {
                            tracing::warn!(%error, "Failed to claim due nanostore detection rules");
                            Vec::new()
                        }
                    };
                    let claimed_count = claimed.len();

                    let batch_window_end = chrono::Utc::now();
                    let batch_window_end_ms = batch_window_end.timestamp_millis();

                    let mut breaker_skipped_rules: Vec<BreakerSkippedNanoRule> = Vec::new();
                    let mut invalid_rules: Vec<CompletedNanoRule> = Vec::new();
                    let mut fast_log_rules: Vec<(
                        nanosiem_core::models::DetectionRule,
                        NanoOcsfRuleSpec,
                        NanoRuleWindowPlan,
                    )> = Vec::new();
                    let mut heavy_log_rules: Vec<(
                        nanosiem_core::models::DetectionRule,
                        NanoOcsfRuleSpec,
                        NanoRuleWindowPlan,
                    )> = Vec::new();
                    let mut dataset_rules: Vec<(
                        nanosiem_core::models::DetectionRule,
                        String,
                        Option<String>,
                        NanoRuleWindowPlan,
                        String,
                    )> = Vec::new();
                    let mut retro_hunt_rules: Vec<(
                        nanosiem_core::models::DetectionRule,
                        chrono::DateTime<chrono::Utc>,
                    )> = Vec::new();

                    // Pure-CPU rule admission & track classification (ZERO serial I/O in loop).
                    for rule in claimed {
                        let window_end = batch_window_end;

                        match nano_rule_breaker_check_and_sync(&rule_breaker, &rule, window_end) {
                            nanosiem_rules::detection::service::circuit_breaker::BreakerAdmission::Admit => {}
                            nanosiem_rules::detection::service::circuit_breaker::BreakerAdmission::HalfOpenProbe {
                                previous_reason,
                            } => {
                                tracing::info!(
                                    rule_id = %rule.id,
                                    rule_name = %rule.name,
                                    previous_reason = previous_reason.as_str(),
                                    "Admitting half-open probe for previously soft-paused nanostore detection rule"
                                );
                            }
                            nanosiem_rules::detection::service::circuit_breaker::BreakerAdmission::Skipped {
                                until,
                                reason,
                                consecutive_failures,
                                consecutive_storms,
                            } => {
                                metrics::counter!(
                                    "nanosiem_detection_circuit_breaker_skips_total",
                                    "reason" => reason.as_str()
                                )
                                .increment(1);
                                tracing::warn!(
                                    rule_id = %rule.id,
                                    rule_name = %rule.name,
                                    reason = reason.as_str(),
                                    paused_until = %until,
                                    consecutive_failures,
                                    consecutive_storms,
                                    "Skipping soft-paused nanostore detection rule until circuit breaker cooldown expires"
                                );
                                breaker_skipped_rules.push(BreakerSkippedNanoRule {
                                    rule,
                                    until,
                                    reason,
                                    consecutive_failures,
                                    consecutive_storms,
                                });
                                continue;
                            }
                        }

                        // A4.1: Compute watermark-aware catch-up window from `rule.last_run_at`
                        // (clamped to `max_catchup_minutes`, populating `coverage_gap` on clamp).
                        let window_plan = plan_nano_rule_window(
                            &rule,
                            window_end,
                            default_lookback_minutes,
                            max_catchup_minutes,
                        );

                        if let Some(reason) =
                            nanosiem_core::search::tenant_findings::refuse_tenant_rule(
                                &rule.tags,
                                rule.dataset.as_deref(),
                                &rule.query,
                            )
                        {
                            tracing::warn!(rule_id = %rule.id, "Rule not run: {reason}");
                            invalid_rules.push((
                                rule,
                                window_end,
                                Err(reason.to_string()),
                                None,
                                None,
                                false,
                            ));
                        } else if rule.is_retro_hunt() {
                            retro_hunt_rules.push((rule, window_end));
                        } else if nanosiem_core::search::touches_signals_dataset(
                            rule.dataset.as_deref(),
                            &rule.query,
                        ) {
                            invalid_rules.push((
                                rule,
                                window_end,
                                Err(
                                    "Detection rules cannot read dataset=signals (signal-on-signal loop)"
                                        .to_string(),
                                ),
                                None,
                                None,
                                false,
                            ));
                        } else {
                            match nanosiem_core::search::query_processing::resolve_dataset_selector(
                                rule.query.trim(),
                                rule.dataset.as_deref(),
                            ) {
                                Err(err) => {
                                    invalid_rules.push((
                                        rule,
                                        window_end,
                                        Err(err.to_string()),
                                        None,
                                        None,
                                        false,
                                    ));
                                }
                                Ok((resolved_query, resolved_dataset)) => {
                                    let effective_dataset = match Dataset::parse_optional(
                                        resolved_dataset.as_deref(),
                                    ) {
                                        Ok(ds) => ds,
                                        Err(err) => {
                                            invalid_rules.push((
                                                rule,
                                                window_end,
                                                Err(err.to_string()),
                                                None,
                                                None,
                                                false,
                                            ));
                                            continue;
                                        }
                                    };
                                    if effective_dataset == Dataset::Risk
                                        && parse_query(&resolved_query)
                                            .is_ok_and(|parsed| contains_risk_command(&parsed))
                                    {
                                        invalid_rules.push((
                                            rule,
                                            window_end,
                                            Err(
                                                "`| risk` is not allowed in dataset=risk rules (feedback loop)"
                                                    .to_string(),
                                            ),
                                            None,
                                            None,
                                            false,
                                        ));
                                    } else if effective_dataset != Dataset::Logs {
                                        let rule_tenant = nanosiem_search::nano_ocsf::signals::rule_tenant_scope_with_fallback(
                                            &rule,
                                            &tenant_id,
                                        );
                                        dataset_rules.push((
                                            rule,
                                            resolved_query,
                                            resolved_dataset,
                                            window_plan,
                                            rule_tenant,
                                        ));
                                    } else {
                                        let mut spec = detection_rule_to_nano_spec_with_suppression(
                                            &rule,
                                            default_lookback_minutes,
                                            &tenant_id,
                                            signal_processor.config().default_suppression_window_secs,
                                        );
                                        // NAN-6063 / W10-P1-6: Exclude replay-tagged historical rows
                                        // (`unmapped._nano_replay == true`) from Tier-1 scheduled scans.
                                        spec.npl_query =
                                            append_exclude_nano_replay_filter(&resolved_query);
                                        match classify_scheduled_rule_weight(
                                            &spec,
                                            window_plan.window_start.timestamp_millis(),
                                            window_plan.window_end.timestamp_millis(),
                                            batch_window_end_ms,
                                            post_pipeline_scan_cap,
                                        ) {
                                            ScheduledRuleWeight::Fast => {
                                                fast_log_rules.push((rule, spec, window_plan));
                                            }
                                            ScheduledRuleWeight::Heavy => {
                                                heavy_log_rules.push((rule, spec, window_plan));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let had_any_work = !breaker_skipped_rules.is_empty()
                        || !invalid_rules.is_empty()
                        || !fast_log_rules.is_empty()
                        || !heavy_log_rules.is_empty()
                        || !dataset_rules.is_empty()
                        || !retro_hunt_rules.is_empty();

                    // Quiet-tick drain for any failed `2004` findings retry buffer / PG outbox rows.
                    if batches_run == 1 && !had_any_work {
                        let empty_rules: HashMap<String, &nanosiem_core::models::DetectionRule> =
                            HashMap::new();
                        let _ = signal_processor
                            .process_tier1_alerts(&empty_rules, &[])
                            .await;
                    }

                    // Reap completed background retro-hunt tasks before checking queue capacity.
                    while let Some(res) = retro_tasks.try_join_next() {
                        if let Err(err) = res {
                            tracing::warn!(
                                error = %err,
                                "Background nanostore retro-hunt task failed or panicked"
                            );
                        }
                    }

                    // Offload retro-hunt rules onto background tasks bounded by `retro_sem`
                    // (capped at `NANOSTORE_RETRO_HUNT_CONCURRENCY * 2` active + queued tasks so
                    // `tokio::join!` NEVER stalls behind slow retro-hunts and shutdown exits
                    // promptly via `tokio::select!`; any excess overflow for NOT-in-flight rules
                    // is released back to PG cleanly without error penalty, `Wave 2 P1 #6`).
                    //
                    // Fable R1 P1-3: track `in_flight_retro_rule_ids` with an RAII drop guard
                    // AND heartbeat `claimed_at = NOW()` while queued or running so a long-running
                    // retro-hunt is NEVER double-spawned, NEVER prematurely released by overflow,
                    // and NEVER stolen by a peer replica at `stale_claim_timeout_secs`.
                    let pool_max_conns = pool.options().get_max_connections();
                    let max_queued_retro = NANOSTORE_RETRO_HUNT_CONCURRENCY * 2;
                    let retro_heartbeat_secs =
                        resolve_retro_claim_heartbeat_secs(stale_claim_timeout_secs);
                    let mut deferred_retro_releases: Vec<
                        nanosiem_core::db::repository::detection_rules::BatchClaimReleaseItem,
                    > = Vec::new();
                    for (rule, window_end) in retro_hunt_rules {
                        match admit_retro_hunt_claim(
                            &in_flight_retro_rule_ids,
                            rule.id,
                            retro_tasks.len(),
                            max_queued_retro,
                        ) {
                            RetroHuntClaimDecision::AlreadyInFlight => {
                                tracing::debug!(
                                    rule_id = %rule.id,
                                    rule_name = %rule.name,
                                    "Skipping duplicate claim for already in-flight nanostore retro-hunt (keeping active claim intact)"
                                );
                            }
                            RetroHuntClaimDecision::Admitted(in_flight_guard) => {
                                let pool_rh = pool.clone();
                                let nano_rh = Arc::clone(&nano_ocsf);
                                let sp_rh = Arc::clone(&signal_processor);
                                let repo_rh = rule_repo.clone();
                                let breaker_rh = rule_breaker.clone();
                                let health_rh = health_repo.clone();
                                let node_rh = node_id.clone();
                                let sem_rh = Arc::clone(&retro_sem);
                                let shutdown_rh = shutdown.clone();
                                retro_tasks.spawn(async move {
                                    // RAII drop guard ensures `rule.id` is always removed from
                                    // `in_flight_retro_rule_ids` on completion, cancel, or panic.
                                    let _in_flight_guard = in_flight_guard;
                                    let rule_id = rule.id;
                                    let hb_repo = repo_rh.clone();
                                    let hb_node = node_rh.clone();
                                    let hb_shutdown = shutdown_rh.clone();
                                    let hb_interval =
                                        std::time::Duration::from_secs(retro_heartbeat_secs);

                                    let run_outcome: Option<Result<usize, String>> = tokio::select! {
                                        biased;
                                        _ = shutdown_rh.cancelled() => None,
                                        outcome = async {
                                            let _permit = match sem_rh.acquire_owned().await {
                                                Ok(p) => p,
                                                Err(_) => return None,
                                            };
                                            if shutdown_rh.is_cancelled() {
                                                return None;
                                            }
                                            let res = crate::handlers::execute_nano_retro_hunt_rule(
                                                &pool_rh, &nano_rh, &sp_rh, &rule,
                                            )
                                            .await
                                            .map(|()| 0)
                                            .map_err(|e| e.to_string());
                                            Some(res)
                                        } => outcome,
                                        _ = async {
                                            let mut hb_tick = tokio::time::interval(hb_interval);
                                            hb_tick.set_missed_tick_behavior(
                                                tokio::time::MissedTickBehavior::Delay,
                                            );
                                            // First tick fires immediately; skip since claim was just acquired.
                                            hb_tick.tick().await;
                                            loop {
                                                tokio::select! {
                                                    _ = hb_shutdown.cancelled() => break,
                                                    _ = hb_tick.tick() => {
                                                        match hb_repo.refresh_claim(rule_id, &hb_node).await {
                                                            Ok(true) => {
                                                                tracing::debug!(
                                                                    rule_id = %rule_id,
                                                                    node_id = %hb_node,
                                                                    "Refreshed claim heartbeat for in-flight nanostore retro-hunt"
                                                                );
                                                            }
                                                            Ok(false) => {
                                                                tracing::warn!(
                                                                    rule_id = %rule_id,
                                                                    node_id = %hb_node,
                                                                    "Retro-hunt claim heartbeat found claim no longer owned by this node"
                                                                );
                                                                break;
                                                            }
                                                            Err(err) => {
                                                                tracing::warn!(
                                                                    rule_id = %rule_id,
                                                                    node_id = %hb_node,
                                                                    error = %err,
                                                                    "Failed to refresh claim heartbeat for in-flight nanostore retro-hunt"
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            // Never win the outer `select!` and cancel `outcome`.
                                            std::future::pending::<()>().await;
                                        } => None,
                                    };

                                    if let Some(res) = run_outcome {
                                        release_nanostore_completed_rules(
                                            &repo_rh,
                                            &breaker_rh,
                                            &health_rh,
                                            &node_rh,
                                            phase_cap_secs,
                                            storm_threshold,
                                            pool_max_conns,
                                            vec![(rule, window_end, res, None, None, false)],
                                        )
                                        .await;
                                    }
                                });
                            }
                            RetroHuntClaimDecision::Overflow => {
                                // Release overflow retro-hunt claims immediately with a short 15s
                                // defer and zero failure penalty so another slot or node picks them up.
                                deferred_retro_releases.push(
                                    nanosiem_core::db::repository::detection_rules::BatchClaimReleaseItem {
                                        rule_id: rule.id,
                                        next_run_at: chrono::Utc::now()
                                            + chrono::Duration::seconds(15),
                                        advance_last_run_to: None,
                                        catchup_size_failures: 0,
                                        consecutive_failures: rule.consecutive_failures,
                                        failing_since: rule.failing_since,
                                        failure_class: None,
                                        error: None,
                                    },
                                );
                            }
                        }
                    }

                    // Run all independent tracks concurrently (retro-hunts are strictly off-loop):
                    // - Track 0: batched release of circuit-breaker-skipped, invalid, & overflow retro rules
                    // - Track A: fast shared-scan log rules (released immediately) -> heavy log chunks
                    // - Track B: non-log dataset rules via bounded `buffer_unordered(8)`
                    let admin_release_fut = async {
                        if !deferred_retro_releases.is_empty() {
                            if let Err(err) = rule_repo
                                .release_claims_batch(&node_id, &deferred_retro_releases)
                                .await
                            {
                                tracing::warn!(
                                    count = deferred_retro_releases.len(),
                                    error = %err,
                                    "Failed to release overflow nanostore retro-hunt claims"
                                );
                            }
                        }
                        if !breaker_skipped_rules.is_empty() {
                            release_nanostore_breaker_skipped_rules(
                                &rule_repo,
                                &node_id,
                                phase_cap_secs,
                                default_lookback_minutes,
                                max_catchup_minutes,
                                pool_max_conns,
                                breaker_skipped_rules,
                            )
                            .await;
                        }
                        if !invalid_rules.is_empty() {
                            release_nanostore_completed_rules(
                                &rule_repo,
                                &rule_breaker,
                                &health_repo,
                                &node_id,
                                phase_cap_secs,
                                storm_threshold,
                                pool_max_conns,
                                invalid_rules,
                            )
                            .await;
                        }
                    };

                    let log_track_fut = async {
                        // Pass 1 (Fast track): evaluate ALL lightweight shared-scan rules together
                        // in ONE pass and IMMEDIATELY release their PG claims.
                        if !fast_log_rules.is_empty() {
                            let fast_completed = evaluate_log_rule_group_and_collect(
                                &nano_ocsf,
                                &signal_processor,
                                fast_log_rules,
                                batch_window_end,
                                max_catchup_secs,
                            )
                            .await;
                            release_nanostore_completed_rules(
                                &rule_repo,
                                &rule_breaker,
                                &health_repo,
                                &node_id,
                                phase_cap_secs,
                                storm_threshold,
                                pool_max_conns,
                                fast_completed,
                            )
                            .await;
                        }

                        // Pass 2 (Heavy track): dynamic pressure-aware progressive chunks,
                        // releasing each chunk's claims immediately.
                        let mut heavy_pending = heavy_log_rules;
                        while !heavy_pending.is_empty() {
                            if shutdown.is_cancelled() {
                                break;
                            }
                            let chunk_limit = resolve_dynamic_heavy_chunk_size(
                                container_mem_mib,
                                container_cpus,
                                nano_ocsf.workload_monitor().pressure_state(),
                                nano_ocsf.lane_controller().is_interactive_idle(),
                            );
                            let take = chunk_limit.min(heavy_pending.len());
                            let chunk: Vec<_> = heavy_pending.drain(..take).collect();
                            let chunk_completed = evaluate_log_rule_group_and_collect(
                                &nano_ocsf,
                                &signal_processor,
                                chunk,
                                batch_window_end,
                                max_catchup_secs,
                            )
                            .await;
                            release_nanostore_completed_rules(
                                &rule_repo,
                                &rule_breaker,
                                &health_repo,
                                &node_id,
                                phase_cap_secs,
                                storm_threshold,
                                pool_max_conns,
                                chunk_completed,
                            )
                            .await;
                        }
                    };

                    let dataset_track_fut = async {
                        if dataset_rules.is_empty() {
                            return;
                        }
                        let dataset_concurrency =
                            resolve_nanostore_dataset_rule_concurrency(pool_max_conns);
                        let completed_datasets: Vec<CompletedNanoRule> = stream::iter(dataset_rules)
                            .map(
                                |(rule, resolved_query, resolved_dataset, window_plan, rule_tenant)| {
                                    let nano_ref = &nano_ocsf;
                                    let sp_ref = &signal_processor;
                                    let health_ref = &health_repo;
                                    async move {
                                        let res = match crate::handlers::evaluate_nano_dataset_rule_with_default_lookback(
                                            nano_ref,
                                            &rule,
                                            &resolved_query,
                                            resolved_dataset.as_deref(),
                                            window_plan.window_start,
                                            window_plan.window_end,
                                            &nanosiem_core::search::tenant_findings::rule_run_scope(&rule.tags),
                                            &rule_tenant,
                                            default_lookback_minutes,
                                        )
                                        .await
                                        {
                                            Ok(alerts) => {
                                                let count = alerts.len();
                                                crate::handlers::report_unknown_alert_sources(
                                                    health_ref, &rule, &alerts,
                                                )
                                                .await;
                                                let mut rules_by_id = HashMap::with_capacity(1);
                                                rules_by_id.insert(rule.id.to_string(), &rule);
                                                let tier1_rep = sp_ref
                                                    .process_tier1_alerts(&rules_by_id, &alerts)
                                                    .await;
                                                if tier1_rep.failed_alerts > 0 {
                                                    Err(format!(
                                                        "failed to persist {} alert(s) to PostgreSQL (transient_errors={}); holding last_run_at for retry",
                                                        tier1_rep.failed_alerts,
                                                        tier1_rep.transient_errors
                                                    ))
                                                } else {
                                                    Ok(count)
                                                }
                                            }
                                            Err(err) => Err(err.to_string()),
                                        };
                                        (
                                            rule,
                                            window_plan.window_end,
                                            res,
                                            window_plan.coverage_gap,
                                            None,
                                            window_plan.behind,
                                        )
                                    }
                                },
                            )
                            .buffer_unordered(dataset_concurrency)
                            .collect()
                            .await;
                        release_nanostore_completed_rules(
                            &rule_repo,
                            &rule_breaker,
                            &health_repo,
                            &node_id,
                            phase_cap_secs,
                            storm_threshold,
                            pool_max_conns,
                            completed_datasets,
                        )
                        .await;
                    };

                    tokio::join!(admin_release_fut, log_track_fut, dataset_track_fut);

                    if !should_continue_nanostore_drain(
                        claimed_count,
                        effective_batch_size,
                        batches_run,
                        MAX_NANOSTORE_DRAIN_BATCHES_PER_TICK,
                        drain_started.elapsed(),
                        std::time::Duration::from_secs(MAX_NANOSTORE_DRAIN_SECS),
                    ) {
                        break;
                    }
                } // end bounded drain-while-due loop
            }

            // Abort any still-running background retro-hunt tasks before releasing all PG claims.
            retro_tasks.abort_all();
            while retro_tasks.join_next().await.is_some() {}

            if let Err(err) = rule_repo.release_all_claims(&node_id).await {
                tracing::warn!(error = %err, "Failed to release nanostore detection claims on shutdown");
            }
        });

        vec![scheduled_handle, backcheck_handle]
    }

    fn start_distributed_ingest_scheduler(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let scheduler_service =
            nanosiem_core::SchedulerService::with_node_id(self.pool.clone(), self.node_id.clone());
        let poll_interval: u64 = std::env::var("SCHEDULER_POLL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);
        tracing::info!(
            "Distributed scheduled jobs loop started ({}s poll)",
            poll_interval
        );
        vec![scheduler_service.start_scheduler_with_shutdown(poll_interval, self.shutdown_token())]
    }

    fn start_rule_runtime_sync_reconciler(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        let shutdown = self.shutdown_token();
        tokio::spawn(async move {
            if state.nano_ocsf.is_some() {
                // Wave 2 #9 (`nano/spool` only): batch-claim up to 500 pending runtime-sync rows,
                // execute ONE atomic Tier-0 ruleset snapshot broadcast, and bulk-complete/fail.
                loop {
                    if shutdown.is_cancelled() {
                        break;
                    }
                    let owner = format!("{}:{}", state.node_id, uuid::Uuid::now_v7());
                    match reconcile_nanostore_runtime_sync_batch_with(
                        &state.pool,
                        &owner,
                        NANOSTORE_RUNTIME_SYNC_BATCH_LIMIT,
                        || state.sync_nano_tier0_rules_now(),
                    )
                    .await
                    {
                        Ok(NanoRuntimeSyncBatchOutcome::Idle) => {
                            tokio::select! {
                                _ = shutdown.cancelled() => break,
                                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                            }
                        }
                        Ok(NanoRuntimeSyncBatchOutcome::Synced {
                            claimed,
                            completed,
                            released_for_recheck,
                        }) => {
                            tracing::info!(
                                claimed,
                                completed,
                                released_for_recheck,
                                "Reconciled batched nanostore Tier-0 rule runtime sync"
                            );
                            if completed == 0 && released_for_recheck > 0 {
                                // Bounded backoff when every row changed mid-sync so rapid rule
                                // edits never spin a tight zero-delay busy loop (`Wave 2 P1 #4`).
                                tokio::select! {
                                    _ = shutdown.cancelled() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                                }
                            }
                        }
                        Ok(NanoRuntimeSyncBatchOutcome::Failed { claimed, error }) => {
                            tracing::warn!(
                                claimed,
                                %error,
                                "Batched nanostore Tier-0 rule runtime reconciliation failed; will retry"
                            );
                            tokio::select! {
                                _ = shutdown.cancelled() => break,
                                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "Failed to claim batched nanostore runtime reconciliation jobs"
                            );
                            tokio::select! {
                                _ = shutdown.cancelled() => break,
                                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                            }
                        }
                    }
                }
                return;
            }

            // ClickHouse mode: 100% untouched per-rule MV DDL reconciliation loop.
            let manager = RuleVersionManager::new(state.pool.clone());
            loop {
                if shutdown.is_cancelled() {
                    break;
                }
                let owner = format!("{}:{}", state.node_id, uuid::Uuid::now_v7());
                match manager.claim_pending_runtime_sync(&owner).await {
                    Ok(Some(pending)) => {
                        match state.reconcile_rule_runtime_sync(&pending, &owner).await {
                            Ok(()) => tracing::info!(
                                rule_id = %pending.rule_id,
                                version_id = pending.desired_version_id,
                                "Reconciled rule runtime after PostgreSQL change"
                            ),
                            Err(error) => tracing::warn!(
                                rule_id = %pending.rule_id,
                                %error,
                                "Rule runtime reconciliation will retry"
                            ),
                        }
                    }
                    Ok(None) => {
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Failed to claim runtime reconciliation job");
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                        }
                    }
                }
            }
        })
    }

    /// Render and acknowledge a runtime sync only for the exact PostgreSQL
    /// revision loaded under the shared per-rule writer lock. If the rule is
    /// revised during DDL, the CAS fails and the loop renders the newer state.
    pub(crate) async fn reconcile_rule_runtime_sync(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
    ) -> Result<(), String> {
        const MAX_REVISION_RETRIES: usize = 3;
        const DDL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

        let _runtime_lock = self
            .detection_service
            .acquire_rule_runtime_lock(pending.rule_id)
            .await
            .map_err(|error| error.to_string())?;
        let manager = RuleVersionManager::new(self.pool.clone());
        for _ in 0..MAX_REVISION_RETRIES {
            let renewed = manager
                .renew_runtime_sync_lease(pending, owner)
                .await
                .map_err(|error| error.to_string())?;
            if !renewed {
                if matches!(
                    self.detection_service.get_rule(pending.rule_id).await,
                    Err(nanosiem_core::detection::DetectionError::RuleNotFound(_))
                ) {
                    return self
                        .cleanup_deleted_rule_runtime(pending, owner, &manager)
                        .await;
                }
                return Err("runtime reconciliation lease is no longer owned".to_string());
            }

            let rule = match self.detection_service.get_rule(pending.rule_id).await {
                Ok(rule) => rule,
                Err(nanosiem_core::detection::DetectionError::RuleNotFound(_)) => {
                    return self
                        .cleanup_deleted_rule_runtime(pending, owner, &manager)
                        .await;
                }
                Err(error) => {
                    let message = error.to_string();
                    let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                    return Err(message);
                }
            };
            let mut rendered_revision = rule.updated_at;
            if self.nano_ocsf.is_some() {
                // NAN-6063 / W10-P1-3c + Wave 2 P1 #10: In nanostore mode real-time rules run on
                // Tier-0 ingest nodes (never ClickHouse materialized views). Await the serialized
                // Tier-0 hot-swap across ALL configured ingest nodes and only report `synced` when
                // every endpoint actually succeeded; on failure mark runtime sync failed for retry!
                if let Err(message) = self.sync_nano_tier0_rules_now().await {
                    let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                    return Err(message);
                }
            } else if rule.detection_mode == DetectionMode::RealTime && !rule.archived {
                // NAN-3816: DELETE archives the rule and keeps the row, so an
                // archived real-time rule must have its view dropped, never
                // recreated.
                match tokio::time::timeout(
                    DDL_TIMEOUT,
                    self.materialized_view_generator.recreate_view(&rule),
                )
                .await
                {
                    Ok(Ok(view_name)) => {
                        if rule.materialized_view_name.as_deref() != Some(&view_name) {
                            let revision: Option<chrono::DateTime<chrono::Utc>> =
                                sqlx::query_scalar(
                                    "UPDATE detection_rules
                                     SET materialized_view_name = $1, updated_at = NOW()
                                     WHERE id = $2 AND updated_at = $3
                                     RETURNING updated_at",
                                )
                                .bind(&view_name)
                                .bind(rule.id)
                                .bind(rule.updated_at)
                                .fetch_optional(&self.pool)
                                .await
                                .map_err(|error| error.to_string())?;
                            let Some(revision) = revision else {
                                continue;
                            };
                            rendered_revision = revision;
                        }
                    }
                    Ok(Err(error)) => {
                        let message = error.to_string();
                        let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                        return Err(message);
                    }
                    Err(_) => {
                        let message = "materialized-view reconciliation timed out".to_string();
                        let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                        return Err(message);
                    }
                }
            } else {
                if let Err(message) = self.drop_rule_runtime_view(rule.id).await {
                    let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                    return Err(message);
                }
            }

            match manager
                .complete_runtime_sync(pending, owner, rendered_revision)
                .await
            {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    if matches!(
                        self.detection_service.get_rule(pending.rule_id).await,
                        Err(nanosiem_core::detection::DetectionError::RuleNotFound(_))
                    ) {
                        return self
                            .cleanup_deleted_rule_runtime(pending, owner, &manager)
                            .await;
                    }
                    continue;
                }
                Err(error) => {
                    let message = error.to_string();
                    let _ = manager.fail_runtime_sync(pending, owner, &message).await;
                    return Err(message);
                }
            }
        }

        let message = "rule changed repeatedly during runtime reconciliation".to_string();
        let _ = manager.fail_runtime_sync(pending, owner, &message).await;
        Err(message)
    }

    async fn drop_rule_runtime_view(&self, rule_id: uuid::Uuid) -> Result<(), String> {
        if self.nano_ocsf.is_some() {
            // NAN-6063 / W10-P1-3c + Wave 2 P1 #10: nanostore has no ClickHouse materialized
            // views; await serialized Tier-0 rule sync so the archived/deleted rule is confirmed
            // removed across ALL configured ingest nodes before marking runtime sync complete.
            return self.sync_nano_tier0_rules_now().await;
        }
        let view_name =
            nanosiem_rules::detection::MaterializedViewGenerator::view_name_for_rule_id(rule_id);
        match tokio::time::timeout(
            std::time::Duration::from_secs(120),
            self.materialized_view_generator.drop_view(&view_name),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("materialized-view cleanup timed out".to_string()),
        }
    }

    async fn cleanup_deleted_rule_runtime(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
        manager: &RuleVersionManager,
    ) -> Result<(), String> {
        if let Err(message) = self.drop_rule_runtime_view(pending.rule_id).await {
            let _ = manager.fail_runtime_sync(pending, owner, &message).await;
            return Err(message);
        }
        match manager.complete_deleted_runtime_sync(pending, owner).await {
            Ok(true) => Ok(()),
            Ok(false) => {
                Err("deleted-rule runtime cleanup lost its reconciliation lease".to_string())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    /// Start the custom enrichment scheduler (code data enrichments on cron
    /// schedules) — enterprise only after Phase 3.3 of NAN-744.
    ///
    /// In `nanostore` (`nano/spool`) mode, scheduled enrichments persist records
    /// atomically to `NANO_OCSF_ENRICHMENT_FEEDS_DIR/custom_<id>.json` (and rebuild
    /// merged `ioc.json` for IOC feeds) then trigger `nano/spool` hot-reload with
    /// zero ClickHouse inserts or `SYSTEM RELOAD DICTIONARY` calls (`NAN-6080`).
    #[cfg(feature = "enterprise")]
    pub fn start_custom_enrichment_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let nano_mode = self.nano_ocsf.is_some()
            || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode();
        record_active_scheduler_status(
            "custom_enrichment",
            if nano_mode { "nanostore" } else { "clickhouse" },
        );
        let encryption = Some(Arc::new(EncryptionService::from_env()));
        let mut scheduler = CustomEnrichmentScheduler::new(
            self.pool.clone(),
            self.dual_pool.clickhouse().clone(),
            encryption,
        );
        if let Some(ref nano) = self.nano_ocsf {
            scheduler = scheduler.with_nano_ocsf_data_dir(nano.store().data_dir().to_path_buf());
        } else if nano_mode {
            scheduler = scheduler.with_nano_ocsf_mode(true);
        } else {
            // NAN-5104: reload the ClickHouse ingest dictionaries after each run.
            nanosiem_enterprise::custom_enrichment::dict_reload::install_from_dual_pool(
                &self.dual_pool,
            );
        }
        if nano_mode {
            if let Some(store) =
                nanosiem_core::enrichment::nano_feeds::registered_feed_object_store()
                    .or_else(crate::handlers::enrichment::build_enrichment_object_store_from_env)
            {
                scheduler = scheduler.with_nano_ocsf_feed_store(store);
            }
        }
        let scheduler = Arc::new(scheduler);
        let poll_interval: u64 = std::env::var("CUSTOM_ENRICHMENT_POLL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&v| v > 0)
            .unwrap_or(60); // Check every 60 seconds
        if nano_mode {
            tracing::info!(
                poll_interval_secs = poll_interval,
                "Custom enrichment scheduler started in native nanostore mode (zero ClickHouse)"
            );
        }
        scheduler.start_scheduler(poll_interval)
    }

    /// NAN-5097: record each custom enrichment's wasm-sandbox readiness
    /// (`custom_enrichment_wasm_status`) at boot and every minute.
    /// PostgreSQL-local plus a local compile, so it is not egress-gated.
    #[cfg(feature = "enterprise")]
    pub fn start_enrichment_wasm_reconciler(&self) -> tokio::task::JoinHandle<()> {
        nanosiem_enterprise::custom_enrichment::wasm_status::start_reconciler(self.pool.clone())
    }

    /// Start the collector scheduler (NAN-2189) — pulls events from SaaS APIs
    /// on their cron schedules. Enterprise only, and egress-gated by the caller
    /// since collectors are unsupported in air-gapped deployments.
    ///
    /// Leadership keeps replicas from stampeding, but the real single-flight
    /// guard is the per-instance database lease: iterator APIs lose events when
    /// the same cursor is consumed twice, and a leader handover mid-run would
    /// otherwise do exactly that.
    #[cfg(feature = "enterprise")]
    pub fn start_collector_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let scheduler = Arc::new(CollectorScheduler::new(
            self.pool.clone(),
            Arc::new(EncryptionService::from_env()),
        ));
        let poll_interval: u64 = std::env::var("COLLECTOR_POLL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        scheduler.start(poll_interval)
    }

    /// Start the hunt scheduler (NAN-2238).
    ///
    /// Reads `hunt_specs.schedule_cron` — which nothing did before this: the
    /// columns were written by import and the toggle, and only the manual
    /// trigger ever produced a sweep.
    ///
    /// Leader-only, and unlike most of the loops around it that is a
    /// CORRECTNESS requirement rather than a de-duplication nicety. Issuing a
    /// slot advances a durable watermark (`next_due_slot`) and, on catch-up,
    /// a second one (`coalesced_through_slot`); two replicas racing that pair
    /// is how a "one sweep per outage" guarantee turns into one per replica.
    /// The issuance write is additionally guarded on the watermark it planned
    /// against, so a race loses its transaction rather than double-advancing —
    /// leadership is the design, the guard is the proof.
    ///
    /// NOT egress-gated: every read and write is PostgreSQL-local, so hunts
    /// keep sweeping in an air-gapped install. `HUNT_SCHEDULER_ENABLED=false`
    /// leaves hunts manual-only without disabling each one, and the loop parks
    /// until shutdown in an open deployment where enterprise migration 9000054
    /// never created the tables (returning would trip the leader-scheduler
    /// supervisor and exit the jobs process, NAN-3376).
    #[cfg(feature = "enterprise")]
    pub fn start_hunt_scheduler(&self) -> tokio::task::JoinHandle<()> {
        nanosiem_hunts::HuntScheduler::from_env(self.pool.clone())
            .with_fence(self.leader_fence.clone())
            .start(self.shutdown_token())
    }

    /// Start the hunt retention job (NAN-5542).
    ///
    /// Lapses suppressions that have gone `HUNT_RETENTION_SUPPRESSION_IDLE_DAYS`
    /// without a match and hard-deletes aged hunt history in bounded, fenced
    /// batches (see `nanosiem_core::hunts::retention` for every rule and its
    /// `HUNT_RETENTION_*` window). Leader-only so two replicas never race the
    /// same batch; every batch is additionally guarded on the lease epoch.
    /// PostgreSQL-only, so not egress-gated. Parks when disabled or when the
    /// enterprise hunt tables are absent.
    #[cfg(feature = "enterprise")]
    pub fn start_hunt_retention(&self) -> tokio::task::JoinHandle<()> {
        nanosiem_hunts::HuntRetention::from_env(self.pool.clone())
            .with_fence(self.leader_fence.clone())
            .with_audit(self.audit_emitter.clone())
            .start(self.shutdown_token())
    }

    /// Start the weekly hunt evals (NAN-5561).
    ///
    /// Leader-only and fenced: creates a `scheduled` eval for each hunt with
    /// resolved findings and no eval in the last `HUNT_EVALS_INTERVAL_DAYS`
    /// (default 7; `HUNT_EVALS_ENABLED=false` parks it). It only freezes the
    /// items in PostgreSQL; the jobs process's eval executor replays them.
    /// Parks when the enterprise eval tables are absent.
    #[cfg(feature = "enterprise")]
    pub fn start_hunt_eval_scheduler(&self) -> tokio::task::JoinHandle<()> {
        nanosiem_hunts::HuntEvalScheduler::from_env(self.pool.clone())
            .with_fence(self.leader_fence.clone())
            .with_audit(self.audit_emitter.clone())
            .start(self.shutdown_token())
    }

    /// Start scheduled hunt recon (NAN-5757).
    ///
    /// Without it a web-only install never got a profile or source capability
    /// bindings, and every hunt with capability requirements was held. Runs
    /// once ingest has data (`HUNT_RECON_FIRST_RUN_DELAY_SECS` after this node
    /// became leader), then every `HUNT_RECON_INTERVAL_HOURS` with
    /// `HUNT_RECON_JITTER_MINUTES` of jitter, and early when a new source type
    /// shows up. Leader-only and fenced; the claim row in
    /// `hunt_recon_schedule` keeps it from overlapping the Profile page's
    /// button or Desktop. PostgreSQL plus local ClickHouse, so NOT
    /// egress-gated: it runs air-gapped. `HUNT_RECON_SCHEDULE_ENABLED=false`
    /// parks it. See `nanosiem_core::hunts::recon_schedule`.
    ///
    /// In `nanostore` mode (`A8.4`), ClickHouse direct-client census SQL is replaced
    /// by on-demand nanostore search profiling/census, so this loop parks with an
    /// explicit structured reason and `nanosiem_scheduler_parked` status gauge.
    /// Recon there is MANUAL (Coverage page / Desktop), and it is that manual
    /// run that infers source capability bindings. The hunt readiness copy is
    /// told so (`set_scheduled_recon_active`), so a "waiting for recon" hunt
    /// asks for a manual run instead of promising one that never comes.
    /// Scheduled recon is not enabled on nano/spool: an unattended run would
    /// read every tenant's spool into the one shared profile (Mythos f027
    /// pins a manual run to the caller's tenant).
    #[cfg(feature = "enterprise")]
    pub fn start_hunt_recon_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let config = nanosiem_hunts::ReconScheduleConfig::from_env();
        nanosiem_hunts::telemetry_messages::set_scheduled_recon_active(
            self.nano_ocsf.is_none() && config.enabled,
        );
        if self.nano_ocsf.is_some() {
            return park_nanostore_scheduler(
                PARKED_HUNT_RECON_SPEC,
                &self.node_id,
                self.shutdown_token(),
            );
        }
        record_active_clickhouse_scheduler_status(PARKED_HUNT_RECON_SPEC);
        let factory = Arc::new(crate::handlers::hunts::recon::AppReconServiceFactory::new(self.clone()));
        nanosiem_hunts::ReconScheduler::new(
            self.pool.clone(),
            self.dual_pool().clickhouse_search().clone(),
            self.dual_pool().table_names(),
            factory,
            config,
        )
        .with_fence(self.leader_fence.clone())
        .with_audit(self.audit_emitter.clone())
        .start(self.shutdown_token())
    }

    /// Start the identity sync scheduler.
    ///
    /// In `nanostore` mode (`A8.4`), Vector's `VECTOR_ENRICH_URL` enrichment lane and
    /// ClickHouse's `user_registry` dictionary are absent; identity enrichment is
    /// served via PostgreSQL/nanostore lookup tables, so this scheduler parks cleanly
    /// with an explicit structured reason and `nanosiem_scheduler_parked` status gauge.
    pub fn start_identity_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        if self.nano_ocsf.is_some() {
            return park_nanostore_scheduler(
                PARKED_IDENTITY_SYNC_SPEC,
                &self.node_id,
                self.shutdown_token(),
            );
        }
        record_active_clickhouse_scheduler_status(PARKED_IDENTITY_SYNC_SPEC);
        let scheduler = IdentitySyncScheduler::with_defaults(self.identity_service.clone());
        tokio::spawn(async move {
            scheduler.run().await;
        })
    }

    /// Start the marketplace repo auto-sync scheduler
    ///
    /// Initial delay: 60 seconds (MARKETPLACE_SYNC_INITIAL_DELAY_SECS), then
    /// polls every 12 hours (MARKETPLACE_SYNC_INTERVAL_SECS).
    /// Syncs any repos that have auto_sync_enabled and are past their sync_interval_hours.
    ///
    /// NAN-4946: the delay was 30 minutes, so a fresh install's Marketplace
    /// showed an empty catalog for half an hour. Parsers and rules now sync at
    /// boot (NAN-4940); the marketplace follows a minute later so the first
    /// GitHub pulls don't overlap.
    pub fn start_marketplace_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        // NAN-3405: same zero-panic clamp as the repo syncs (this branch's
        // marketplace loop did not clamp, unlike main's).
        let poll_secs = poll_interval_secs(
            std::env::var("MARKETPLACE_SYNC_INTERVAL_SECS")
                .ok()
                .as_deref(),
            43200,
        );
        let initial_delay_secs = marketplace_initial_delay_secs(
            std::env::var("MARKETPLACE_SYNC_INITIAL_DELAY_SECS")
                .ok()
                .as_deref(),
        );

        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(initial_delay_secs)).await;

            // Create sync service once so the syncing_repos guard persists across ticks
            let sync_service = MarketplaceSyncService::new(pool.clone());

            let interval = tokio::time::interval(std::time::Duration::from_secs(poll_secs));
            tokio::pin!(interval);

            loop {
                match sync_service.repository().list_repos_for_auto_sync().await {
                    Ok(repos) if repos.is_empty() => {}
                    Ok(repos) => {
                        tracing::info!(count = repos.len(), "Auto-syncing marketplace repos");
                        for r in &repos {
                            if let Err(e) = sync_service.sync_repository(r.id).await {
                                tracing::warn!(repo = %r.name, error = %e, "Failed to auto-sync marketplace repo");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to list marketplace repos for auto-sync");
                    }
                }
                interval.tick().await;
            }
        })
    }

    /// Start the parser repo auto-sync scheduler
    ///
    /// Reconciles the first-party catalogs (NAN-4940), syncs at once, then polls
    /// every 15 minutes (PARSER_REPO_SYNC_INTERVAL_SECS).
    /// Syncs any repos that have auto_sync_enabled and are past their sync_interval_hours.
    /// Runs first among repo schedulers so parsers are available for rule evaluation.
    pub fn start_parser_repo_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use nanosiem_parsers::parser_repository::ParserRepositoryRepository;

        let state = self.clone();
        let poll_secs = repo_sync_interval_secs(
            std::env::var("PARSER_REPO_SYNC_INTERVAL_SECS")
                .ok()
                .as_deref(),
        );

        tokio::spawn(async move {
            // NAN-4940: register/reconcile the first-party catalogs, then sync
            // at once so a fresh install has the full catalog at first login
            // and an upgraded one starts following without a click.
            let mut reconciled = reconcile_first_party_catalogs(&state).await;

            let pool = state.pool.clone();
            let repo_repository = ParserRepositoryRepository::new(pool.clone());
            let service = ParserRepositoryService::new(pool.clone());

            let mut interval = tokio::time::interval(std::time::Duration::from_secs(poll_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;
                if !reconciled {
                    reconciled = reconcile_first_party_catalogs(&state).await;
                }
                match repo_repository.list_for_auto_sync().await {
                    Ok(repos) if repos.is_empty() => {}
                    Ok(repos) => {
                        tracing::info!(count = repos.len(), "Auto-syncing parser repos");
                        for r in &repos {
                            let result = service.sync_repository(r.id).await;
                            match &result {
                                Ok(s) if s.parsers_added > 0 || s.parsers_updated > 0 || s.parsers_removed > 0 => {
                                    crate::handlers::content_channels::notify_repo_auto_updated(
                                        &state.pool,
                                        "parsers",
                                        &r.name,
                                        s.parsers_added,
                                        s.parsers_updated,
                                        s.parsers_removed,
                                        "/ingestion/log-sources/repositories",
                                    )
                                    .await;
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    tracing::warn!(repo = %r.name, error = %e, "Failed to auto-sync parser repo");
                                }
                            }
                            state.emit_audit(scheduled_sync_audit(
                                AuditSource::ParserRepo,
                                PARSER_REPO_SYNCED,
                                "parser_repository",
                                r.id,
                                &r.name,
                                &r.branch,
                                result.as_ref().map(|s| {
                                    serde_json::json!({
                                        "commit": s.commit, "added": s.parsers_added, "updated": s.parsers_updated,
                                        "removed": s.parsers_removed, "total": s.parsers_total,
                                    })
                                }).map_err(|e| e.to_string()),
                            ));
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to list parser repos for auto-sync");
                    }
                }
            }
        })
    }

    /// Start the rule repo auto-sync scheduler
    ///
    /// Reconciles the first-party catalogs (NAN-4940), first pass after 30 s,
    /// then RULE_REPO_SYNC_INTERVAL_SECS (default 15 minutes).
    /// Syncs any repos that have auto_sync_enabled and are past their sync_interval_hours.
    pub fn start_rule_repo_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use nanosiem_rules::rule_repository::RuleRepositoryRepository;

        let state = self.clone();
        let poll_secs = repo_sync_interval_secs(
            std::env::var("RULE_REPO_SYNC_INTERVAL_SECS")
                .ok()
                .as_deref(),
        );

        tokio::spawn(async move {
            // NAN-4940: idempotent with the parser scheduler's reconcile; a
            // short stagger keeps the two first GitHub pulls apart.
            let mut reconciled = reconcile_first_party_catalogs(&state).await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;

            let repo_repository = RuleRepositoryRepository::new(state.pool.clone());
            let service = RuleRepositoryService::with_dual_pool(&state.dual_pool)
                .with_detection_service(Arc::new(state.detection_service.clone()))
                .with_skip_materialized_views(state.nano_ocsf.is_some());

            let mut interval = tokio::time::interval(std::time::Duration::from_secs(poll_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;
                if !reconciled {
                    reconciled = reconcile_first_party_catalogs(&state).await;
                }
                match repo_repository.list_for_auto_sync().await {
                    Ok(repos) if repos.is_empty() => {}
                    Ok(repos) => {
                        tracing::info!(count = repos.len(), "Auto-syncing rule repos");
                        let mut changed = false;
                        for r in &repos {
                            let result = service.sync_repository(r.id).await;
                            match &result {
                                Ok(s) if s.rules_added > 0 || s.rules_updated > 0 || s.rules_removed > 0 => {
                                    changed = true;
                                    crate::handlers::content_channels::notify_repo_auto_updated(
                                        &state.pool,
                                        "rules",
                                        &r.name,
                                        s.rules_added,
                                        s.rules_updated,
                                        s.rules_removed,
                                        "/rules/repositories",
                                    )
                                    .await;
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    tracing::warn!(repo = %r.name, error = %e, "Failed to auto-sync rule repo");
                                }
                            }
                            state.emit_audit(scheduled_sync_audit(
                                AuditSource::RuleRepo,
                                RULE_REPO_SYNCED,
                                "rule_repository",
                                r.id,
                                &r.name,
                                &r.branch,
                                result.as_ref().map(|s| {
                                    serde_json::json!({
                                        "commit": s.commit, "added": s.rules_added, "updated": s.rules_updated,
                                        "removed": s.rules_removed, "total": s.rules_total,
                                    })
                                }).map_err(|e| e.to_string()),
                            ));
                        }
                        if changed && state.nano_ocsf.is_some() {
                            state.spawn_nano_tier0_rules_sync();
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to list rule repos for auto-sync");
                    }
                }
            }
        })
    }

    /// Start the model catalog auto-sync scheduler
    ///
    /// Runs daily (configurable via MODEL_CATALOG_SYNC_INTERVAL_SECS).
    /// Syncs model catalog from GitHub and notifies admins about deprecated agent models.
    #[cfg(feature = "enterprise")]
    pub fn start_model_catalog_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let interval_secs: u64 = std::env::var("MODEL_CATALOG_SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(86400) // 24 hours
            // NAN-3405: tokio::time::interval(0) panics inside a supervised
            // leader loop (exit 70).
            .max(1);

        ModelCatalogScheduler::new(pool, interval_secs).start()
    }

    /// Start the pinned MITRE ATT&CK catalog synchronizer.
    ///
    /// The first tick runs immediately. Until the catalog is first populated the
    /// loop ticks on a short boot cadence (MITRE_SYNC_BOOT_INTERVAL_SECS, default
    /// 60s) so a transient first-boot failure re-exposes an empty catalog
    /// (NAN-1103) for at most that long rather than for a full long-interval
    /// period — the persisted 300s·2ⁿ retry backoff otherwise sits well under
    /// the 6h interval and never gets a chance to fire (NAN-1766 / D4). Once the
    /// catalog is current the loop falls back to the long interval
    /// (MITRE_SYNC_INTERVAL_SECS, default 6h). `sync_if_due` dedupes every tick
    /// via the durable release/digest check and the persisted retry window, so
    /// fast ticking never triggers redundant fetches. PostgreSQL advisory
    /// locking fences manual sync and leader-failover overlap across nodes.
    pub fn start_mitre_sync_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let interval_secs: u64 = std::env::var("MITRE_SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(21_600); // 6 hours
        let boot_interval_secs: u64 = std::env::var("MITRE_SYNC_BOOT_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(60);

        tokio::spawn(async move {
            let sync = MitreSync::new(MitreRepository::new(pool));
            let long_interval = std::time::Duration::from_secs(interval_secs.max(60));
            // Never let the boot cadence exceed the steady-state interval, and
            // keep a small floor so a misconfiguration can't hot-loop.
            let boot_interval =
                std::time::Duration::from_secs(boot_interval_secs.clamp(15, interval_secs.max(60)));
            let mut catalog_ready = false;
            let mut interval = tokio::time::interval(boot_interval);
            loop {
                interval.tick().await;
                let mut newly_ready = false;
                match sync.sync_if_due().await {
                    Ok(MitreSyncOutcome::Synced(result)) => {
                        tracing::info!(
                            release = %result.release,
                            tactics = result.tactic_count,
                            techniques = result.technique_count,
                            "Scheduled MITRE catalog sync completed"
                        );
                        newly_ready = true;
                    }
                    Ok(MitreSyncOutcome::AlreadyCurrent) => {
                        tracing::debug!("MITRE catalog is already current");
                        newly_ready = true;
                    }
                    Ok(MitreSyncOutcome::RetryBackoff) => {
                        tracing::debug!("MITRE catalog sync remains in retry backoff")
                    }
                    Ok(MitreSyncOutcome::AlreadyRunning) => {
                        tracing::debug!("MITRE catalog sync is already running on another node")
                    }
                    Err(error) => tracing::warn!(%error, "Scheduled MITRE catalog sync failed"),
                }

                // Once the catalog is confirmed current, drop to the long steady
                // -state cadence. `interval_at` schedules the next tick a full
                // long interval out instead of firing immediately.
                if newly_ready && !catalog_ready {
                    catalog_ready = true;
                    interval = tokio::time::interval_at(
                        tokio::time::Instant::now() + long_interval,
                        long_interval,
                    );
                }
            }
        })
    }

    // NAN-1810: the RiskDecayScheduler (NAN-1675) is retired along with the
    // `entity_risk_scores` rollup it maintained — every risk read computes the
    // decayed score live from the ClickHouse findings stream (NAN-1806), so
    // there is no persisted snapshot left to sweep.

    // NAN-1805: the RiskNotableScheduler (NAN-1792) is retired. Risk notables
    // are now an ordinary detection rule over `dataset=risk` (the seeded
    // `accumulated_risk_threshold_exceeded` rule, enterprise migrations
    // 9000033 + 9000091) — grouping/cases/webhooks/cooldown ride the standard detection
    // engine, with the per-(rule, entity) alert_cooldown_minutes throttle
    // carrying the scheduler's durable hysteresis. Historical
    // kind="risk_notable" alerts remain valid (migration 237's CHECK is
    // append-only).

    /// Start the tuning scheduler
    ///
    /// This spawns background tasks for:
    /// - Metrics collection (every 5 minutes)
    /// - Baseline updates (every 1 hour)
    /// - Threshold detection (every 15 minutes)
    /// - Notification batching (every 5 minutes)
    ///
    /// Returns a vector of JoinHandles for all spawned tasks
    #[cfg(feature = "enterprise")]
    pub fn start_tuning_scheduler(&self) -> Vec<tokio::task::JoinHandle<()>> {
        if let Some(ref nano) = self.nano_ocsf {
            return self.start_nano_tuning_scheduler(Arc::clone(nano));
        }
        use nanosiem_rules::tuning::{
            BaselineMonitor, MetricsCollector, NotificationService, ThresholdDetector,
            TuningScheduler,
        };
        // Repository stays in core (data access only). The orchestrator
        // moved to nanosiem-enterprise in Phase 3.5; only enterprise builds
        // import it. Keep both imports gated so the open build doesn't trip
        // the unused-import lint.
        #[cfg(feature = "enterprise")]
        use nanosiem_rules::tuning::{TestEngine, TuningRepository};
        #[cfg(feature = "enterprise")]
        use nanosiem_enterprise::tuning::orchestrator::TuningOrchestrator;

        // The pool is only used by the enterprise AI orchestrator path; in
        // open mode we just bind it for symmetry and drop it.
        #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
        let dual_pool = self.dual_pool.clone();

        // Create tuning services. Metrics collector reads findings from
        // ClickHouse (`logs WHERE source_type='findings'`) — not the legacy
        // PG `alerts` table — so it sees scheduled-mode detection output
        // (NAN-866).
        let metrics_collector = MetricsCollector::new(
            self.pool.clone(),
            self.dual_pool.clickhouse().clone(),
            self.dual_pool.table_names(),
        );
        let baseline_monitor = BaselineMonitor::new(self.pool.clone());
        let threshold_detector =
            ThresholdDetector::new(self.pool.clone(), Arc::new(baseline_monitor.clone()));
        let notification_service = NotificationService::new(self.pool.clone());

        // Share the application's tuning cache for performance optimization and memory management
        let tuning_cache = self.tuning_cache.clone();

        // Create the scheduler. `mut` is only required by the enterprise AI
        // proposal-generation path that reassigns `scheduler` after wiring the
        // orchestrator; open builds don't reassign.
        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
        let mut scheduler = TuningScheduler::new(
            metrics_collector,
            baseline_monitor,
            threshold_detector,
            notification_service,
            tuning_cache,
        )
        // NAN-3219: each task reads the developer scheduler switch AND the
        // deployment-wide AI tuning mode (`system_settings`) before it runs.
        // Without the pool neither was ever consulted. Open builds have no
        // `ai_tuning_mode` column and read the default `on`.
        .with_pg_pool(self.pool.clone());

        // Enterprise always wires the orchestrator: durable PR recovery must
        // run after leader failover even when AI is unavailable and there are
        // no fresh breaches. The optional AI client gates only new generation.
        #[cfg(feature = "enterprise")]
        {
            let ai_client: Option<Arc<dyn nanosiem_core::extensions::AiClient>> = match self
                .melod_service
                .try_read()
            {
                Ok(melod_guard) if melod_guard.is_some() => {
                    drop(melod_guard);
                    tracing::info!("AI is configured - enabling auto-tuning proposal generation");
                    Some(Arc::new(
                        nanosiem_enterprise::melod::MelodAiClientBridge::live(
                            self.melod_service.clone(),
                            self.agent_config_registry.clone(),
                        ),
                    ))
                }
                Ok(_) => {
                    tracing::warn!(
                            "AI is not configured - new tuning proposals are disabled; durable PR recovery remains enabled"
                        );
                    None
                }
                Err(_) => {
                    tracing::warn!(
                            "Could not read meloD service state - new tuning proposals are disabled; durable PR recovery remains enabled"
                        );
                    None
                }
            };

            let tuning_repository = TuningRepository::new(self.pool.clone());
            let threshold_detector_arc = Arc::new(ThresholdDetector::new(
                self.pool.clone(),
                Arc::new(BaselineMonitor::new(self.pool.clone())),
            ));
            let notification_service_arc = Arc::new(NotificationService::new(self.pool.clone()));
            let test_engine = Arc::new(TestEngine::new(
                Arc::new(self.detection_service.clone()),
                self.pool.clone(),
            ));

            let orchestrator = TuningOrchestrator::new(
                threshold_detector_arc,
                Arc::new(tuning_repository),
                notification_service_arc,
                test_engine,
                Arc::new(dual_pool),
                ai_client,
                self.config.schema_profile(),
            );

            scheduler = scheduler.with_orchestrator(Arc::new(orchestrator));
        }

        tracing::info!("Starting tuning scheduler tasks");
        scheduler.start()
    }

    /// Start the synthetic-check runner (NAN-1538).
    ///
    /// Leader-only + egress-gated: probes hit arbitrary remote URLs (outbound),
    /// so this must not start in air-gap mode, and only one node should probe.
    /// The runner is panic-safe — a single failing check never aborts the loop
    /// (NAN-1102). Reads check definitions from PG, writes probe results to the
    /// ClickHouse `synthetic_check_results` table (migration 142).
    pub fn start_synthetics_runner(&self) -> tokio::task::JoinHandle<()> {
        if let Some(ref nano) = self.nano_ocsf {
            return self.start_nano_synthetics_runner(Arc::clone(nano));
        }
        let runner = nanosiem_core::observability::SyntheticRunner::new(
            self.pool.clone(),
            self.dual_pool.clickhouse().clone(),
            // NAN-1721 O1: route the `due_for` read to the `_distributed` wrapper
            // on a cluster so it sees every shard's results (INSERT stays local).
            self.dual_pool.table_names().is_clustered(),
        )
        // NAN-1546: forward synthetic-failure alerts to observability-subscribed
        // webhooks (same wiring pattern as the detection service).
        .with_webhook_service(nanosiem_core::webhooks::WebhookService::new(
            nanosiem_core::webhooks::WebhookRepository::new(self.pool.clone()),
        ))
        .with_fence(self.leader_fence.clone());
        runner.start()
    }

    /// Zero-ClickHouse nanostore ingest watchdog (`NAN-6081`).
    ///
    /// Replaces ClickHouse `IngestWatchdog::from_env()` in `nano_ocsf` mode so
    /// jobs never emit 30s `missing required environment variable CLICKHOUSE_URL`
    /// warnings. Probes configured nanostore `/health` and `/metrics` endpoints
    /// plus local `NanoOcsfBackend::storage_stats()`, logging only on state
    /// transitions.
    pub(crate) fn start_nano_ingest_watchdog(&self) -> tokio::task::JoinHandle<()> {
        let Some(nano) = self.nano_ocsf.clone() else {
            let shutdown = self.shutdown_token();
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        };
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let mut static_endpoints = crate::handlers::parsers_forge::resolve_forge_ingest_base_urls();
        if static_endpoints.is_empty() {
            static_endpoints.push("http://127.0.0.1:18080".to_string());
        }
        let tz_token = crate::handlers::parsers_forge::resolve_internal_control_token();

        tokio::spawn(async move {
            let client = crate::handlers::parsers_forge::nanostore_client_builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_healthy: Option<bool> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    continue;
                }

                let endpoints =
                    nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls_with_fallback(
                        &pool,
                        &static_endpoints,
                    )
                    .await;
                let mut all_ok = true;
                let mut degraded_reasons: Vec<String> = Vec::new();
                // Surface any HPA pod whose SIGTERM drain timed out with unflushed segments
                // stranded on a retained PVC (`state = 'stopped_dirty'`, regardless of age until
                // the pod re-registers cleanly) OR a pod killed mid-drain (`state = 'draining'`
                // with a heartbeat stale for > 5 minutes).
                if let Ok(stranded_rows) = sqlx::query_as::<_, (String, String, i64)>(
                    "SELECT node_id, state, dirty_pending_retries
                       FROM nanostore_ingest_nodes
                      WHERE (state = 'stopped_dirty' AND dirty_pending_retries > 0)
                         OR (state = 'draining' AND last_heartbeat_at < NOW() - INTERVAL '5 minutes')
                      ORDER BY node_id ASC",
                )
                .fetch_all(&pool)
                .await
                {
                    for (stranded_node, stranded_state, pending) in stranded_rows {
                        all_ok = false;
                        if stranded_state == "stopped_dirty" {
                            degraded_reasons.push(format!(
                                "ingest node {stranded_node} stopped_dirty with {pending} unflushed retry segment(s) stranded on retained PVC"
                            ));
                        } else {
                            degraded_reasons.push(format!(
                                "ingest node {stranded_node} stuck in draining state (>5m stale heartbeat; likely killed mid-drain with WAL stranded on retained PVC)"
                            ));
                        }
                    }
                }
                let metrics_token = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                let probe_failures = probe_nanostore_ingest_endpoints(
                    &client,
                    &endpoints,
                    metrics_token.as_deref(),
                )
                .await;
                if !probe_failures.is_empty() {
                    all_ok = false;
                    degraded_reasons.extend(probe_failures);
                }

                // Round 3 #13: keep every node's per-source timezones in line with log_sources.
                if let Err(err) = push_source_timezones_to_nanostore(
                    &pool,
                    &client,
                    &endpoints,
                    tz_token.as_deref(),
                )
                .await
                {
                    tracing::warn!(error = %err, "nanostore source timezone sync failed");
                }

                let nano_clone = Arc::clone(&nano);
                let stats = tokio::task::spawn_blocking(move || nano_clone.storage_stats()).await.ok();
                if let Some(ref st) = stats {
                    metrics::gauge!("nano_ocsf_watchdog_segments").set(st.segment_count as f64);
                    metrics::gauge!("nano_ocsf_watchdog_wal_bytes").set(st.wal_bytes as f64);
                }

                metrics::gauge!("nano_ocsf_watchdog_healthy").set(if all_ok { 1.0 } else { 0.0 });
                if last_healthy != Some(all_ok) {
                    if all_ok {
                        tracing::info!(
                            endpoints = endpoints.len(),
                            "Nanostore ingest watchdog: healthy (/health and /metrics OK)"
                        );
                    } else {
                        tracing::warn!(
                            reasons = %degraded_reasons.join("; "),
                            "Nanostore ingest watchdog: degraded endpoint probe"
                        );
                    }
                    last_healthy = Some(all_ok);
                }
            }
        })
    }

    /// Zero-ClickHouse health monitoring scheduler (`NAN-6081`): runs AI
    /// provider checks, nanostore feed staleness checks, and nanostore + PG
    /// disk-usage monitoring without contacting ClickHouse (`127.0.0.1:1`).
    pub(crate) fn start_nano_health_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use nanosiem_core::health::{
            ai_monitor::{AiMonitor, AiProviderConnectivityChecker},
            disk_monitor::{
                self, apply_forecasts, load_samples, postgres_volume, DiskHealthReport, DiskLevel,
                EvictorBand, PostgresCapacity, DISK_CRITICAL_FRACTION, DISK_IMMINENT_FRACTION,
            },
            repository::{HealthNotification, HealthRepository},
            types::{HealthIssueType, HealthSchedulerConfig},
        };
        use nanosiem_core::models::notification::NotificationType;
        use nanosiem_core::system_health::{
            HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
        };

        let Some(nano) = self.nano_ocsf.clone() else {
            let shutdown = self.shutdown_token();
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        };

        let config = HealthSchedulerConfig::default();
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let log_source_service = self.log_source_service.clone();
        let airgap = self.config.airgap;
        let shutdown = self.shutdown_token();

        #[cfg(feature = "enterprise")]
        let ai_checker: Option<Arc<dyn AiProviderConnectivityChecker>> =
            Some(Arc::new(crate::handlers::settings::ApiAiProviderChecker));
        #[cfg(not(feature = "enterprise"))]
        let ai_checker: Option<Arc<dyn AiProviderConnectivityChecker>> = None;

        tokio::spawn(async move {
            let health_repo = HealthRepository::new(pool.clone());
            let system_health_repo = SystemHealthRepository::new(pool.clone());
            let ai_monitor = AiMonitor::new(pool.clone(), ai_checker, airgap);

            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(config.check_interval_secs.max(30)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate boot tick.
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    continue;
                }

                // 1. AI provider health check (PG + provider endpoint only)
                if health_repo.is_ai_monitoring_enabled().await.unwrap_or(false) {
                    let statuses = ai_monitor.check_all_providers().await;
                    let issue_type = HealthIssueType::AiProvider.to_string();
                    for status in statuses {
                        if !status.is_healthy {
                            let notification = HealthNotification {
                                notification_type: NotificationType::AiProviderDown,
                                title: format!("AI provider {} unreachable", status.provider_name),
                                message: status.error_message.clone(),
                                link: Some("/settings/ai".to_string()),
                                metadata: serde_json::json!({
                                    "provider": status.provider_type,
                                    "provider_name": status.provider_name,
                                }),
                            };
                            let _ = health_repo
                                .notify_issue_once(&issue_type, &status.provider_type, &notification)
                                .await;
                        } else {
                            let _ = health_repo
                                .resolve_issue(&issue_type, &status.provider_type)
                                .await;
                        }
                    }
                }

                // 2. Feed staleness check via nanostore metadata (O(segments), zero ClickHouse)
                if health_repo.is_feed_monitoring_enabled().await.unwrap_or(true) {
                    if let Ok(sources) = log_source_service.list(None).await {
                        // NAN-6187 P2-10: avoid double-firing on sources already covered by
                        // `log_source_health_alerts.silent_enabled = true`.
                        let managed_by_health_alerts =
                            nanosiem_core::log_sources::health_alerts::LogSourceHealthAlertRepository::new(
                                pool.clone(),
                            )
                            .list_silent_enabled_source_ids()
                            .await;
                        let now = chrono::Utc::now();
                        let issue_type = HealthIssueType::DataFeed.to_string();
                        // NAN-6187 P2-3: resolve any already-open legacy stale alert on
                        // handover to `log_source_health_alerts.silent_enabled = true`
                        // so open legacy alerts are never stranded.
                        for &source_id in &managed_by_health_alerts {
                            let _ = health_repo
                                .resolve_issue(&issue_type, &source_id.to_string())
                                .await;
                            let _ = system_health_repo
                                .resolve_by_dedup_key(&format!("feed:stale:{source_id}"))
                                .await;
                        }
                        for src in sources
                            .into_iter()
                            .filter(|s| {
                                s.enabled
                                    && s.deployed
                                    && s.stale_alert_enabled
                                    && !managed_by_health_alerts.contains(&s.id)
                            })
                        {
                            let nano_clone = Arc::clone(&nano);
                            let src_clone = src.clone();
                            let health = match tokio::task::spawn_blocking(move || {
                                nano_clone.log_source_health(
                                    &src_clone,
                                    &nanosiem_core::auth::ScopeSet::unrestricted(),
                                    now,
                                )
                            })
                            .await
                            {
                                Ok(h) => h,
                                Err(_) => continue,
                            };

                            let issue_key = src.id.to_string();
                            let dedup_key = format!("feed:stale:{}", src.id);
                            let is_stale = matches!(
                                health.health_status,
                                nanosiem_parsers::log_sources::HealthStatus::Stale
                            );
                            if is_stale {
                                let notification = HealthNotification {
                                    notification_type: NotificationType::DataFeedStale,
                                    title: format!("Data Feed Stale: {}", src.name),
                                    message: Some(format!(
                                        "No events received for '{}' within the {} minute staleness threshold.",
                                        src.name, src.stale_threshold_minutes
                                    )),
                                    link: Some(format!(
                                        "/ingestion/log-sources/{}",
                                        nanosiem_core::typeid::encode(
                                            nanosiem_core::typeid::log_source::PREFIX,
                                            &src.id
                                        )
                                    )),
                                    metadata: serde_json::json!({
                                        "log_source_id": src.id,
                                        "source_type": src.source_type,
                                        "last_event_at": health.last_event_at,
                                    }),
                                };
                                let _ = health_repo
                                    .notify_issue_once(&issue_type, &issue_key, &notification)
                                    .await;
                                let mut event = PublishHealthEvent::new(
                                    dedup_key,
                                    HealthCategory::LogSource,
                                    HealthSeverity::High,
                                    format!("Log source '{}' is stale", src.name),
                                    format!(
                                        "Source '{}' has not received events for over {} minutes.",
                                        src.name, src.stale_threshold_minutes
                                    ),
                                    "nanostore",
                                    "health_scheduler.feed_monitor",
                                );
                                event.resource_id = Some(src.id.to_string());
                                event.resource_name = Some(src.name.clone());
                                let _ = system_health_repo.publish(&event).await;
                            } else if let Some(last_event_at) = health.last_event_at {
                                let _ = health_repo.resolve_issue(&issue_type, &issue_key).await;
                                let _ = system_health_repo
                                    .resolve_recovered(&dedup_key, last_event_at)
                                    .await;
                            }
                        }
                    }
                }

                // 3. Disk usage check via nanostore storage_stats + PostgreSQL sizes
                let band = EvictorBand::from_env();
                let nano_clone = Arc::clone(&nano);
                let stats_opt = tokio::task::spawn_blocking(move || nano_clone.storage_stats())
                    .await
                    .ok();
                let mut volumes = Vec::new();
                let mut notes = Vec::new();
                let nvme_vol = stats_opt.as_ref().map(|st| {
                    let v = crate::handlers::health::build_nanostore_disk_volume(st, &band);
                    volumes.push(v.clone());
                    v
                });
                if let Ok(Ok(db_size)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    sqlx::query_scalar::<_, i64>("SELECT pg_database_size(current_database())")
                        .fetch_one(&pool),
                )
                .await
                {
                    let wal = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        sqlx::query_scalar::<_, i64>(
                            "SELECT COALESCE(sum(size), 0)::bigint FROM pg_ls_waldir()",
                        )
                        .fetch_one(&pool),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .map(|n| n.max(0) as u64);
                    let capacity = PostgresCapacity::from_env(|k| std::env::var(k).ok());
                    volumes.push(postgres_volume(
                        db_size.max(0) as u64,
                        wal,
                        &capacity,
                        nvme_vol.as_ref(),
                    ));
                } else {
                    notes.push("Could not read PostgreSQL database size".to_string());
                }

                let mut report = DiskHealthReport::new(volumes, notes);
                let samples = load_samples(&pool).await;
                apply_forecasts(&mut report, &samples, &band);
                let _ = disk_monitor::record_samples(&pool, &report).await;

                let disk_issue_type = HealthIssueType::DiskUsage.to_string();
                for volume in report.volumes.iter().filter(|v| v.shared_with.is_none()) {
                    let dedup_key = format!("storage:disk:{}", volume.key());
                    let warn_thresh = disk_monitor::warn_fraction_for(volume.component, &band);
                    if volume.level >= DiskLevel::Warning {
                        let sev = if volume.level >= DiskLevel::Imminent {
                            HealthSeverity::Critical
                        } else if volume.level >= DiskLevel::Critical {
                            HealthSeverity::High
                        } else {
                            HealthSeverity::Medium
                        };
                        let pct = volume
                            .usage_fraction
                            .map(|f| format!("{:.1}%", f * 100.0))
                            .unwrap_or_else(|| "unknown".into());
                        let issue_key = format!("{}:{}", volume.key(), volume.level.as_str());
                        let notification = HealthNotification {
                            notification_type: NotificationType::DiskPressureWarning,
                            title: format!("{} {}: {pct}", volume.display_name(), volume.level.as_str()),
                            message: Some(volume.detail.clone()),
                            link: Some("/settings/storage".to_string()),
                            metadata: serde_json::json!({
                                "component": volume.component.as_str(),
                                "usage_fraction": volume.usage_fraction,
                                "warn_threshold": warn_thresh,
                                "critical_threshold": DISK_CRITICAL_FRACTION,
                                "imminent_threshold": DISK_IMMINENT_FRACTION,
                            }),
                        };
                        let _ = health_repo
                            .notify_issue_once(&disk_issue_type, &issue_key, &notification)
                            .await;
                        let event = PublishHealthEvent::new(
                            dedup_key,
                            HealthCategory::Storage,
                            sev,
                            format!("{} is {}", volume.display_name(), volume.level.as_str()),
                            volume.detail.clone(),
                            volume.component.as_str(),
                            "health_scheduler.disk_monitor",
                        );
                        let _ = system_health_repo.publish(&event).await;
                    } else if volume.level == DiskLevel::Ok {
                        for lvl in [DiskLevel::Warning, DiskLevel::Critical, DiskLevel::Imminent] {
                            let issue_key = format!("{}:{}", volume.key(), lvl.as_str());
                            let _ = health_repo.resolve_issue(&disk_issue_type, &issue_key).await;
                        }
                        let _ = system_health_repo.resolve_by_dedup_key(&dedup_key).await;
                    }
                    // Resolve any pre-upgrade legacy volume keys (e.g. `clickhouse:-:nanostore`,
                    // `nanostore:-:nanostore`) whenever the disk state is known (alarming or
                    // healthy) so upgraded deployments neither orphan a cleared alert nor keep a
                    // duplicate active alongside the new key.
                    if volume.level != DiskLevel::Unknown {
                        for old_key in volume.legacy_keys() {
                            for lvl in [DiskLevel::Warning, DiskLevel::Critical, DiskLevel::Imminent] {
                                let old_issue = format!("{old_key}:{}", lvl.as_str());
                                let _ = health_repo.resolve_issue(&disk_issue_type, &old_issue).await;
                            }
                            let _ = system_health_repo
                                .resolve_by_dedup_key(&format!("storage:disk:{old_key}"))
                                .await;
                        }
                    }
                }
            }
        })
    }

    /// Zero-ClickHouse nanostore disk-pressure retention scheduler (`NAN-6081`).
    ///
    /// Monitors `NanoOcsfBackend::storage_stats()` filesystem usage against
    /// `DiskPressureConfig` watermarks, runs coordinated FIFO segment eviction
    /// (`nano_spool::storage::evict_fifo_for_disk_pressure`) above the high
    /// watermark, and publishes/resolves `SystemHealthRepository` storage
    /// pressure events without contacting ClickHouse.
    pub(crate) fn start_nano_disk_pressure_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use nanosiem_core::settings::disk_pressure::DiskPressureConfig;
        use nanosiem_core::system_health::{
            HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
        };

        let Some(nano) = self.nano_ocsf.clone() else {
            let shutdown = self.shutdown_token();
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        };

        // D30-17 (F-12): In Multi-VM object-store mode (`NANO_CATALOG_URL` or remote
        // object store URI configured), segments live in GCS/S3/RustFS and `jobs` only
        // holds an ephemeral read cache — running local `manifest.lock` FIFO eviction
        // against `jobs`'s cache PVC is a no-op / misleading health signal.
        if is_multivm_object_store_mode_from(|k| std::env::var(k).ok()) {
            let shutdown = self.shutdown_token();
            tracing::info!(
                "Skipping local nanostore disk-pressure FIFO scheduler in Multi-VM object-store mode (retention managed by compactor + object store)"
            );
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        }

        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let cfg = DiskPressureConfig::default();

        tokio::spawn(async move {
            let system_health_repo = SystemHealthRepository::new(pool.clone());
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(cfg.check_interval_secs.max(30)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    continue;
                }

                let nano_clone = Arc::clone(&nano);
                let stats = match tokio::task::spawn_blocking(move || nano_clone.storage_stats())
                    .await
                {
                    Ok(st) => st,
                    Err(e) => {
                        tracing::warn!(error = %e, "Nanostore disk pressure stats worker failed");
                        continue;
                    }
                };

                let Some(fs) = stats.fs_stats else {
                    continue;
                };
                let usage = fs.usage_fraction;
                metrics::gauge!("nano_ocsf_disk_usage_fraction").set(usage);

                let dedup_key = "storage:nanostore:disk_pressure";
                if usage >= cfg.high_watermark {
                    let data_dir = stats.data_dir.clone();
                    let nano_dp_cfg = nano_spool::storage::DiskPressureConfig {
                        max_data_bytes: std::env::var("NANO_OCSF_MAX_DATA_BYTES")
                            .ok()
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0),
                        high_water_pct: (cfg.high_watermark * 100.0).clamp(50.0, 99.0) as u8,
                        low_water_pct: (cfg.low_watermark * 100.0).clamp(40.0, 95.0) as u8,
                        emergency_pause_pct: (cfg.pause_threshold * 100.0).clamp(60.0, 99.0) as u8,
                        ..Default::default()
                    };
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    match tokio::task::spawn_blocking(move || {
                        let data_path = std::path::Path::new(&data_dir);
                        let Ok(Some(_manifest_lock)) =
                            nanosiem_search::nano_ocsf::cold_tier::try_acquire_manifest_writer_lock(
                                data_path,
                            )
                        else {
                            tracing::debug!(
                                data_dir = %data_dir,
                                "Skipping direct disk-pressure FIFO eviction because live nano-spool holds manifest.lock"
                            );
                            return Ok(nano_spool::storage::FifoEvictionReport::default());
                        };
                        nano_spool::storage::evict_fifo_for_disk_pressure(
                            &data_dir,
                            &nano_dp_cfg,
                            None,
                            30,
                            now_ms,
                        )
                    })
                    .await
                    {
                        Ok(Ok(report)) if !report.evicted_segment_ids.is_empty() => {
                            tracing::info!(
                                usage_pct = format!("{:.1}", usage * 100.0),
                                evicted_segments = report.evicted_segment_ids.len(),
                                bytes_freed = report.bytes_freed,
                                "Nanostore disk pressure evicted oldest segments"
                            );
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "Nanostore disk pressure FIFO eviction failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Nanostore disk pressure worker join failed");
                        }
                    }
                }

                if usage >= cfg.critical_threshold {
                    let severity = if usage >= cfg.emergency_threshold {
                        HealthSeverity::Critical
                    } else {
                        HealthSeverity::High
                    };
                    let event = PublishHealthEvent::new(
                        dedup_key.to_string(),
                        HealthCategory::Storage,
                        severity,
                        format!("Nanostore disk usage at {:.1}%", usage * 100.0),
                        format!(
                            "Nanostore volume {} is at {:.1}% ({} active segments, {} WAL).",
                            stats.data_dir,
                            usage * 100.0,
                            stats.segment_count,
                            nanosiem_core::health::disk_monitor::human_bytes(stats.wal_bytes)
                        ),
                        "nanostore",
                        "disk_pressure.nanostore",
                    );
                    let _ = system_health_repo.publish(&event).await;
                } else {
                    let _ = system_health_repo.resolve_by_dedup_key(dedup_key).await;
                }
            }
        })
    }

    /// D30-16 (F-08): Leader-only hourly PostgreSQL operational hygiene scheduler.
    ///
    /// Runs bounded (`LIMIT 5000`, capped batches per pass) cleanups across sessions,
    /// expired API keys, recent activity, shared searches, AI failures, detection
    /// match/emission/metrics/gap/skipped logs, webhook delivery logs, delivered/dead
    /// health outbox rows, custom enrichment runs, finished playbook runs, and leader
    /// lease history. Each table executes independently so an optional/absent table
    /// never blocks other tables. Runs in BOTH ClickHouse and NanoStore modes.
    pub(crate) fn start_pg_hygiene_scheduler(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let cfg = PgHygieneConfig::from_env();

        tokio::spawn(async move {
            tracing::info!(
                interval_secs = cfg.interval_secs,
                retention_days = cfg.retention_days,
                batch_limit = cfg.batch_limit,
                max_batches_per_table = cfg.max_batches_per_table,
                tables = active_pg_hygiene_rules().count(),
                "PostgreSQL operational hygiene scheduler started (leader-only)"
            );

            // Brief initial delay so startup migrations/warmups aren't contended.
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(cfg.initial_delay_secs)) => {}
            }

            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(cfg.interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    continue;
                }
                let report = run_pg_hygiene_pass(&pool, &fence, &shutdown, &cfg).await;
                crate::handlers::resolve_quiet_hidden_alert_notices(
                    &nanosiem_core::system_health::SystemHealthRepository::new(pool.clone()),
                )
                .await;
                if report.total_deleted > 0 || report.table_errors > 0 {
                    tracing::info!(
                        total_deleted = report.total_deleted,
                        tables_touched = report.tables_touched,
                        tables_skipped_missing = report.tables_skipped_missing,
                        table_errors = report.table_errors,
                        "PostgreSQL operational hygiene pass completed"
                    );
                } else {
                    tracing::debug!(
                        tables_skipped_missing = report.tables_skipped_missing,
                        "PostgreSQL operational hygiene pass completed (0 rows expired)"
                    );
                }
            }
        })
    }

    /// Build a batched Postgres `INSERT` statement for one chunk (`<= 250` rows) of
    /// `detection_rule_metrics`, joining `detection_rules` so concurrently deleted rules
    /// are skipped cleanly instead of failing the whole batch on an FK violation.
    #[cfg(feature = "enterprise")]
    fn build_detection_rule_metrics_batch_insert(
        chunk: &[nanosiem_rules::tuning::RuleRollupMetrics],
        now: chrono::DateTime<chrono::Utc>,
    ) -> sqlx::QueryBuilder<sqlx::Postgres> {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO detection_rule_metrics ( \
                rule_id, timestamp, alert_count_1h, alert_count_24h, alert_count_7d, \
                unique_users, unique_hosts, unique_ips, avg_severity, execution_time_ms, \
                patterns, source_types, source_types_complete \
             ) \
             SELECT \
                v.rule_id, v.ts, v.c1h, v.c24h, v.c7d, \
                v.u_users, v.u_hosts, v.u_ips, v.avg_sev, 0, \
                '{}'::jsonb, v.src_types, v.src_complete \
             FROM (",
        );
        qb.push_values(chunk, |mut b, m| {
            b.push_bind(m.rule_id)
                .push_unseparated("::uuid")
                .push_bind(now)
                .push_unseparated("::timestamptz")
                .push_bind(m.alert_count_1h)
                .push_unseparated("::bigint")
                .push_bind(m.alert_count_24h)
                .push_unseparated("::bigint")
                .push_bind(m.alert_count_7d)
                .push_unseparated("::bigint")
                .push_bind(m.unique_users)
                .push_unseparated("::bigint")
                .push_bind(m.unique_hosts)
                .push_unseparated("::bigint")
                .push_bind(m.unique_ips)
                .push_unseparated("::bigint")
                .push_bind(m.avg_severity)
                .push_unseparated("::double precision")
                .push_bind(m.provenance.source_types())
                .push_unseparated("::text[]")
                .push_bind(m.provenance.is_complete())
                .push_unseparated("::boolean");
        });
        qb.push(
            ") AS v(rule_id, ts, c1h, c24h, c7d, u_users, u_hosts, u_ips, avg_sev, src_types, src_complete) \
             INNER JOIN detection_rules dr ON dr.id = v.rule_id",
        );
        qb
    }

    /// Execute one incremental pushed-down `nano/spool` tuning metrics tick (`v2.5.0-rc.8`).
    ///
    /// Queries ONLY the incremental delta window since the last watermark (or a single
    /// daily-sliced 7-day pushed-down bootstrap on cold start / stale checkpoint / periodic
    /// reconcile), stages the tick without mutating `state`, resolves any non-empty
    /// straddling boundary slices to millisecond precision, refreshes distinct entity counts
    /// via spillable DuckDB `dc(...)` only for dirty rules past cooldown, and commits `state`
    /// atomically only after every fallible query succeeds.
    #[cfg(feature = "enterprise")]
    async fn collect_nano_tuning_metrics_tick(
        nano: &Arc<nanosiem_search::NanoOcsfBackend>,
        state: &mut nanosiem_rules::tuning::TuningRollupState,
        emit_rule_ids: &[uuid::Uuid],
        retained_rule_ids: &[uuid::Uuid],
        now_ms: i64,
    ) -> Result<
        (
            Vec<nanosiem_rules::tuning::RuleRollupMetrics>,
            nanosiem_rules::tuning::TickPlan,
        ),
        nanosiem_search::SearchError,
    > {
        use nanosiem_rules::tuning::{EntityRefreshPlan, StraddleOverrides};
        use std::collections::HashSet;

        let mut tick_plan = state.plan_tick(now_ms);
        let bucket_ms = state.config().bucket_ms;
        let buckets = match nano
            .aggregate_tuning_signal_buckets(tick_plan.start_ms(), tick_plan.end_ms(), bucket_ms)
            .await
        {
            Ok(rows) => rows,
            Err(err) if tick_plan.is_full_bootstrap() => {
                // Keep cold start (watermark == None) / stale >=7d / clock-skew fail-closed,
                // but when a periodic 6-hour full reconciliation hits an older corrupt/unavailable
                // segment, fall back to the normal incremental delta window and retry reconcile in 1h.
                let Some(fallback_plan) = state.plan_incremental_fallback(now_ms) else {
                    return Err(err);
                };
                tracing::warn!(
                    error = %err,
                    scan_start_ms = fallback_plan.start_ms(),
                    scan_end_ms = fallback_plan.end_ms(),
                    "nano/spool tuning metrics: periodic 6h full reconcile failed; deferring reconcile retry by 1h and falling back to incremental delta"
                );
                let fallback_buckets = nano
                    .aggregate_tuning_signal_buckets(
                        fallback_plan.start_ms(),
                        fallback_plan.end_ms(),
                        bucket_ms,
                    )
                    .await?;
                state.defer_periodic_reconcile(now_ms);
                tick_plan = fallback_plan;
                fallback_buckets
            }
            Err(err) => return Err(err),
        };

        // Retain 7-day rollup history for ALL non-archived rules (including temporarily paused
        // or staging rules) so unpausing a rule never wipes up to 6d 22.5h of historical buckets,
        // while still evicting archived/deleted rules and dropping unknown UUIDs.
        let mut known_rule_ids: HashSet<uuid::Uuid> =
            HashSet::with_capacity(retained_rule_ids.len() + emit_rule_ids.len());
        known_rule_ids.extend(retained_rule_ids.iter().copied());
        known_rule_ids.extend(emit_rule_ids.iter().copied());
        let staged = state.stage_tick(tick_plan, buckets, Some(known_rule_ids));

        let mut straddles = StraddleOverrides::new();
        for sq in staged.straddle_queries() {
            match nano
                .aggregate_tuning_signal_window_totals(sq.start_ms, sq.end_ms)
                .await
            {
                Ok(rows) => {
                    straddles.insert_bucket(sq.bucket_start_ms, rows);
                }
                Err(err) => {
                    // Omit the override rather than inserting an empty map so
                    // `compute_rule_metrics` falls back cleanly to the whole 5-minute
                    // bucket (bounding skew to <= 5m) instead of stalling the tick.
                    tracing::warn!(
                        bucket_start_ms = sq.bucket_start_ms,
                        start_ms = sq.start_ms,
                        end_ms = sq.end_ms,
                        error = %err,
                        "nano/spool tuning metrics: straddle boundary query failed; falling back to whole 5-minute bucket"
                    );
                }
            }
        }

        let ent_result = match staged.entity_refresh() {
            EntityRefreshPlan::None => Ok(Vec::new()),
            EntityRefreshPlan::All { start_ms, end_ms } => {
                nano.aggregate_tuning_signal_distinct_entities(*start_ms, *end_ms, None)
                    .await
            }
            EntityRefreshPlan::Rules {
                start_ms,
                end_ms,
                rule_ids: dirty_rules,
            } => {
                nano.aggregate_tuning_signal_distinct_entities(
                    *start_ms,
                    *end_ms,
                    Some(dirty_rules.clone()),
                )
                .await
            }
        };

        let committed_plan = staged.plan();
        match ent_result {
            Ok(ent_rows) => {
                state.commit_staged_tick(staged, ent_rows);
            }
            Err(err) => {
                // Keep fresh 1h/24h/7d alert counts publishing when a transient/historical
                // 7d distinct-entity query fails; preserve previously cached unique counts
                // and leave `entities_dirty = true` so subsequent ticks retry automatically.
                tracing::warn!(
                    error = %err,
                    "nano/spool tuning metrics: 7d distinct-entity query failed; preserving cached unique entity counts and committing alert-count rollup"
                );
                state.commit_staged_tick_without_entities(staged);
            }
        }

        let metrics = emit_rule_ids
            .iter()
            .map(|&rid| state.compute_rule_metrics(rid, now_ms, &straddles))
            .collect();
        Ok((metrics, committed_plan))
    }

    /// Zero-ClickHouse tuning scheduler (`NAN-6081`, hardened in `v2.5.0-rc.8`):
    /// collects per-rule finding metrics from `nano/spool` (`class_uid=2004`) via
    /// incremental 5-minute pushed-down columnar rollups into PG `detection_rule_metrics`
    /// and runs PG-backed `BaselineMonitor`, `ThresholdDetector`,
    /// `NotificationService`, and `TuningCache` cleanup without touching ClickHouse.
    #[cfg(feature = "enterprise")]
    fn start_nano_tuning_scheduler(
        &self,
        nano: Arc<nanosiem_search::NanoOcsfBackend>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        use nanosiem_core::settings::DeveloperSettingsRepository;
        use nanosiem_core::tuning::TuningTask;
        use nanosiem_rules::tuning::{
            BaselineMonitor, NotificationService, RollupCheckpointError, ThresholdDetector,
            TuningRollupConfig, TuningRollupState, TuningSchedulerConfig,
        };

        let cfg = TuningSchedulerConfig::default();
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let settings_repo = Arc::new(DeveloperSettingsRepository::new(pool.clone()));

        let allowed = |settings: Arc<DeveloperSettingsRepository>, task: TuningTask| async move {
            if !settings.is_tuning_scheduler_enabled().await.unwrap_or(true) {
                return false;
            }
            settings
                .ai_tuning_mode()
                .await
                .map(|mode| task.allowed(mode))
                .unwrap_or(false)
        };

        let mut handles = Vec::with_capacity(5);

        // 1. Incremental pushed-down nano/spool rule metrics rollup (every 5 minutes)
        {
            let pool = pool.clone();
            let fence = fence.clone();
            let shutdown = shutdown.clone();
            let settings = Arc::clone(&settings_repo);
            let nano = Arc::clone(&nano);
            let interval_secs = cfg.metrics_collection_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let rollup_cfg = TuningRollupConfig::default();
                let checkpoint_path = nano.tuning_rollup_checkpoint_path();
                let mut rollup_state: Option<TuningRollupState> = None;
                let mut checkpoint_write_warned = false;

                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await
                        || !allowed(Arc::clone(&settings), TuningTask::Metrics).await
                    {
                        continue;
                    }
                    let rule_rows: Vec<(uuid::Uuid, String)> = match sqlx::query_as(
                        "SELECT id, mode FROM detection_rules WHERE archived = false",
                    )
                    .fetch_all(&pool)
                    .await
                    {
                        Ok(rows) => rows,
                        Err(e) => {
                            tracing::warn!(error = %e, "nano/spool tuning metrics: failed to list rules");
                            continue;
                        }
                    };
                    if rule_rows.is_empty() {
                        continue;
                    }
                    let non_archived_rule_ids: Vec<uuid::Uuid> =
                        rule_rows.iter().map(|(id, _)| *id).collect();
                    let active_rule_ids: Vec<uuid::Uuid> = rule_rows
                        .iter()
                        .filter(|(_, mode)| {
                            let mode_lc = mode.trim().to_ascii_lowercase();
                            !matches!(mode_lc.as_str(), "paused" | "staging")
                        })
                        .map(|(id, _)| *id)
                        .collect();

                    let now = chrono::Utc::now();
                    let now_ms = now.timestamp_millis();

                    if rollup_state.is_none() {
                        let load_path = checkpoint_path.clone();
                        let load_cfg = rollup_cfg.clone();
                        let restored = match tokio::task::spawn_blocking(move || {
                            TuningRollupState::load_checkpoint(&load_path, load_cfg, now_ms)
                        })
                        .await
                        {
                            Ok(Ok(restored)) => {
                                tracing::info!(
                                    watermark_ms = ?restored.watermark_ms(),
                                    tracked_rules = restored.tracked_rule_count(),
                                    buckets = restored.total_bucket_count(),
                                    "nano/spool tuning metrics: restored rollup state from checkpoint"
                                );
                                restored
                            }
                            Ok(Err(RollupCheckpointError::Io(ref io_err)))
                                if io_err.kind() == std::io::ErrorKind::NotFound =>
                            {
                                TuningRollupState::new(rollup_cfg.clone())
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(
                                    error = %e,
                                    path = %checkpoint_path.display(),
                                    "nano/spool tuning metrics: checkpoint unavailable/invalid; bootstrapping via pushed-down 7d rollup"
                                );
                                TuningRollupState::new(rollup_cfg.clone())
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    path = %checkpoint_path.display(),
                                    "nano/spool tuning metrics: checkpoint loader worker failed; bootstrapping via pushed-down 7d rollup"
                                );
                                TuningRollupState::new(rollup_cfg.clone())
                            }
                        };
                        rollup_state = Some(restored);
                    }
                    let state = rollup_state
                        .as_mut()
                        .expect("rollup_state initialized before tick");

                    let (metrics_rows, tick_plan) =
                        match Self::collect_nano_tuning_metrics_tick(
                            &nano,
                            state,
                            &active_rule_ids,
                            &non_archived_rule_ids,
                            now_ms,
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    "nano/spool tuning metrics: pushed-down rollup query failed"
                                );
                                continue;
                            }
                        };

                    const METRICS_INSERT_BATCH_SIZE: usize = 250;
                    let mut had_pg_error = false;
                    if !metrics_rows.is_empty() {
                        match pool.begin().await {
                            Ok(mut tx) => {
                                for chunk in metrics_rows.chunks(METRICS_INSERT_BATCH_SIZE) {
                                    let mut qb =
                                        Self::build_detection_rule_metrics_batch_insert(chunk, now);
                                    if let Err(e) = qb.build().execute(&mut *tx).await {
                                        had_pg_error = true;
                                        tracing::warn!(
                                            batch_len = chunk.len(),
                                            error = %e,
                                            "nano/spool tuning metrics: failed to batch-insert detection_rule_metrics rows"
                                        );
                                        break;
                                    }
                                }
                                if !had_pg_error {
                                    if let Err(e) = tx.commit().await {
                                        had_pg_error = true;
                                        tracing::warn!(
                                            rows = metrics_rows.len(),
                                            error = %e,
                                            "nano/spool tuning metrics: failed to commit detection_rule_metrics batch transaction"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                had_pg_error = true;
                                tracing::warn!(
                                    rows = metrics_rows.len(),
                                    error = %e,
                                    "nano/spool tuning metrics: failed to begin detection_rule_metrics transaction"
                                );
                            }
                        }
                    }

                    if !had_pg_error {
                        if let Some(ckpt) = state.to_checkpoint() {
                            let save_path = checkpoint_path.clone();
                            let save_res =
                                tokio::task::spawn_blocking(move || ckpt.save_atomic(&save_path))
                                    .await;
                            match save_res {
                                Ok(Ok(())) => {
                                    checkpoint_write_warned = false;
                                }
                                Ok(Err(e)) => {
                                    if !checkpoint_write_warned {
                                        checkpoint_write_warned = true;
                                        tracing::warn!(
                                            error = %e,
                                            path = %checkpoint_path.display(),
                                            "nano/spool tuning metrics: unable to persist checkpoint (continuing in memory)"
                                        );
                                    }
                                }
                                Err(e) => {
                                    if !checkpoint_write_warned {
                                        checkpoint_write_warned = true;
                                        tracing::warn!(
                                            error = %e,
                                            path = %checkpoint_path.display(),
                                            "nano/spool tuning metrics: checkpoint saver worker failed (continuing in memory)"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    tracing::debug!(
                        mode = if tick_plan.is_full_bootstrap() { "bootstrap" } else { "incremental" },
                        scan_start_ms = tick_plan.start_ms(),
                        scan_end_ms = tick_plan.end_ms(),
                        active_rules = active_rule_ids.len(),
                        retained_rules = non_archived_rule_ids.len(),
                        tracked_rules = state.tracked_rule_count(),
                        tracked_buckets = state.total_bucket_count(),
                        "nano/spool tuning metrics tick completed"
                    );
                }
            }));
        }

        // 2. Baseline updates (every 1h, 100% PG)
        {
            let baseline_monitor = BaselineMonitor::new(pool.clone());
            let pool = pool.clone();
            let fence = fence.clone();
            let shutdown = shutdown.clone();
            let settings = Arc::clone(&settings_repo);
            let interval_secs = cfg.baseline_update_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await
                        || !allowed(Arc::clone(&settings), TuningTask::Baselines).await
                    {
                        continue;
                    }
                    match baseline_monitor.update_all_baselines().await {
                        Ok(updated) => tracing::debug!(
                            updated,
                            "nano/spool tuning scheduler updated rule baselines"
                        ),
                        Err(e) => tracing::warn!(
                            error = %e,
                            "nano/spool tuning scheduler failed updating rule baselines"
                        ),
                    }
                    match baseline_monitor.try_establish_new_baselines().await {
                        Ok(created) if created > 0 => tracing::info!(
                            created,
                            "nano/spool tuning scheduler established new rule baselines"
                        ),
                        Ok(_) => {}
                        Err(e) => tracing::warn!(
                            error = %e,
                            "nano/spool tuning scheduler failed establishing new rule baselines"
                        ),
                    }
                }
            }));
        }

        // Helper closure building a `TuningOrchestrator` wired to `nano/spool` (`SearchService`
        // carrying `NanoOcsfCoreSearchExecutor`) and dynamically probing live AI configuration
        // each tick so durable GitHub PR recovery ALWAYS runs (even with AI unconfigured, without
        // charging AI credits) and AI provider configuration/rotation takes effect without restart!
        let build_nano_orchestrator = {
            let pool = pool.clone();
            let dual_pool = self.dual_pool.clone();
            let detection_service = self.detection_service.clone();
            let search_service = self.search_service.clone();
            let melod_service = self.melod_service.clone();
            let agent_config_registry = self.agent_config_registry.clone();
            let schema_profile = self.config.schema_profile();
            Arc::new(move || {
                let pool = pool.clone();
                let dual_pool = dual_pool.clone();
                let detection_service = detection_service.clone();
                let search_service = search_service.clone();
                let melod_service = melod_service.clone();
                let agent_config_registry = agent_config_registry.clone();
                let schema_profile = Arc::clone(&schema_profile);
                async move {
                    use nanosiem_rules::tuning::{TestEngine, TuningRepository};
                    use nanosiem_enterprise::tuning::orchestrator::TuningOrchestrator;

                    let ai_configured = melod_service.read().await.is_some();
                    let ai_client: Option<Arc<dyn nanosiem_core::extensions::AiClient>> =
                        if ai_configured {
                            Some(Arc::new(
                                nanosiem_enterprise::melod::MelodAiClientBridge::live(
                                    melod_service,
                                    agent_config_registry,
                                ),
                            ))
                        } else {
                            None
                        };
                    let tuning_repository = TuningRepository::new(pool.clone());
                    let threshold_detector = Arc::new(ThresholdDetector::new(
                        pool.clone(),
                        Arc::new(BaselineMonitor::new(pool.clone())),
                    ));
                    let notification_service = Arc::new(NotificationService::new(pool.clone()));
                    let test_engine = Arc::new(TestEngine::new(
                        Arc::new(detection_service),
                        pool.clone(),
                    ));
                    let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
                    TuningOrchestrator::new(
                        threshold_detector,
                        Arc::new(tuning_repository),
                        notification_service,
                        test_engine,
                        Arc::new(dual_pool),
                        ai_client,
                        schema_profile,
                    )
                    .with_search_service(search_service)
                    .with_tenant_id(tenant_id)
                }
            })
        };

        // 3. Threshold detection, durable PR recovery & autonomous AI tuning proposals (every 15m)
        {
            let pool = pool.clone();
            let fence = fence.clone();
            let shutdown = shutdown.clone();
            let settings = Arc::clone(&settings_repo);
            let make_orchestrator = Arc::clone(&build_nano_orchestrator);
            let interval_secs = cfg.threshold_check_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await
                        || !allowed(Arc::clone(&settings), TuningTask::Breaches).await
                    {
                        continue;
                    }
                    let orchestrator = make_orchestrator().await;
                    match orchestrator.process_breaches().await {
                        Ok(proposals) if proposals > 0 => {
                            tracing::info!(
                                proposals,
                                "nano/spool tuning orchestrator processed breaches / recovered PRs"
                            );
                        }
                        Ok(_) => {
                            tracing::debug!(
                                "nano/spool tuning orchestrator found no breaches requiring tuning"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "nano/spool tuning orchestrator breach / PR recovery pass failed"
                            );
                        }
                    }
                }
            }));
        }

        // 3b. Silent-rule diagnostic proposals (daily, mirroring ClickHouse TuningScheduler)
        {
            let pool = pool.clone();
            let fence = fence.clone();
            let shutdown = shutdown.clone();
            let settings = Arc::clone(&settings_repo);
            let make_orchestrator = Arc::clone(&build_nano_orchestrator);
            let interval_secs = cfg.silent_rule_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await
                        || !allowed(Arc::clone(&settings), TuningTask::SilentRules).await
                    {
                        continue;
                    }
                    let orchestrator = make_orchestrator().await;
                    match orchestrator.process_silent_rules().await {
                        Ok(count) if count > 0 => {
                            tracing::info!(
                                proposals = count,
                                "nano/spool tuning orchestrator generated silent-rule diagnostic proposals"
                            );
                        }
                        Ok(_) => {
                            tracing::debug!(
                                "nano/spool tuning orchestrator found no silent rules requiring proposals"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "nano/spool silent-rule diagnostic pass failed"
                            );
                        }
                    }
                }
            }));
        }

        // 4. Notification batching (every 5m, 100% PG)
        {
            let notification_service = NotificationService::new(pool.clone());
            let pool = pool.clone();
            let fence = fence.clone();
            let shutdown = shutdown.clone();
            let settings = Arc::clone(&settings_repo);
            let interval_secs = cfg.notification_batch_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await
                        || !allowed(Arc::clone(&settings), TuningTask::Notifications).await
                    {
                        continue;
                    }
                    match notification_service.process_pending_notifications().await {
                        Ok(sent) if sent > 0 => tracing::debug!(
                            sent,
                            "nano/spool tuning scheduler flushed pending notifications"
                        ),
                        Ok(_) => {}
                        Err(e) => tracing::warn!(
                            error = %e,
                            "nano/spool tuning scheduler failed processing pending notifications"
                        ),
                    }
                }
            }));
        }

        // 5. Shared application tuning cache cleanup (every 1h, in-memory)
        {
            let cache = self.tuning_cache.clone();
            let shutdown = shutdown.clone();
            let interval_secs = cfg.cache_cleanup_interval_secs.max(60);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    cache.cleanup_expired().await;
                }
            }));
        }

        tracing::info!("Started nano/spool-backed tuning scheduler tasks (zero ClickHouse)");
        handles
    }

    /// Zero-ClickHouse synthetic-check runner (`NAN-6081`): probes enabled PG
    /// synthetic checks on schedule with SSRF + DNS-pinning + no-redirect
    /// validation (matching `SyntheticRunner::ssrf_checked_client`), bounded
    /// concurrency + panic isolation, raises PG failure alerts (with durable
    /// re-arm and post-probe existence re-check), and pushes OCSF 1.10.0
    /// `source_type="synthetics"` probe events to `nanostore` ingest.
    fn start_nano_synthetics_runner(
        &self,
        _nano: Arc<nanosiem_search::NanoOcsfBackend>,
    ) -> tokio::task::JoinHandle<()> {
        use nanosiem_core::db::repository::AlertRepository;
        use nanosiem_core::inputlookup::{pin_resolved_addrs, ProxyPolicy, SsrfValidator};
        use nanosiem_core::observability::synthetic_runner::{
            maybe_raise_synthetic_failure_alert, maybe_raise_synthetic_recovery_alert,
        };
        use nanosiem_core::observability::{SyntheticCheckRepository, SyntheticCheckRepositoryError};
        use nanosiem_core::webhooks::{WebhookRepository, WebhookService};
        use std::collections::{HashMap, HashSet};
        use tokio::sync::Semaphore;
        use tokio::task::JoinSet;

        const MAX_CONCURRENT_PROBES: usize = 16;

        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();

        tokio::spawn(async move {
            let repo = SyntheticCheckRepository::new(pool.clone());
            let alert_repo = AlertRepository::new(pool.clone());
            let webhook_service = WebhookService::new(WebhookRepository::new(pool.clone()));
            let last_probed: Arc<std::sync::Mutex<HashMap<uuid::Uuid, chrono::DateTime<chrono::Utc>>>> =
                Arc::new(std::sync::Mutex::new(HashMap::new()));
            let in_flight: Arc<std::sync::Mutex<HashSet<uuid::Uuid>>> =
                Arc::new(std::sync::Mutex::new(HashSet::new()));
            let ingest_base = Arc::new(
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls()
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "http://127.0.0.1:18080".to_string()),
            );
            let ingest_token = Arc::new(nanosiem_core::audit::AuditEmitter::resolve_nano_ingest_token());
            // R2 bug 4: NanoStore trusts a body as direct OCSF only with the internal token.
            let internal_token = Arc::new(crate::handlers::parsers_forge::resolve_internal_control_token());
            if internal_token.is_none() {
                tracing::warn!(
                    "NANO_INTERNAL_CONTROL_TOKEN is not set: synthetic check events sent to NanoStore \
                     cannot be trusted as OCSF and will be stored as class_uid 0"
                );
            }
            let ingest_http = crate::handlers::parsers_forge::nanostore_client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate boot tick so startup stays quiet.
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }

            tracing::info!("Nanostore synthetic-check runner started (leader-only, 15s tick)");
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    continue;
                }
                let checks = match repo.list_enabled().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "Nanostore synthetic runner: failed to list checks");
                        continue;
                    }
                };
                if checks.is_empty() {
                    continue;
                }

                let now = chrono::Utc::now();
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
                let mut probes: JoinSet<()> = JoinSet::new();

                for check in checks {
                    let is_due = {
                        let guard = last_probed.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.get(&check.id) {
                            Some(prev) => {
                                (now - *prev).num_seconds()
                                    >= i64::from(check.interval_secs.max(30))
                            }
                            None => true,
                        }
                    };
                    if !is_due {
                        continue;
                    }
                    {
                        let mut guard = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                        if !guard.insert(check.id) {
                            continue;
                        }
                    }

                    let sem = Arc::clone(&sem);
                    let pool = pool.clone();
                    let fence = fence.clone();
                    let repo = repo.clone();
                    let alert_repo = alert_repo.clone();
                    let webhook_service = webhook_service.clone();
                    let ingest_http = ingest_http.clone();
                    let ingest_base = Arc::clone(&ingest_base);
                    let ingest_token = Arc::clone(&ingest_token);
                    let internal_token = Arc::clone(&internal_token);
                    let last_probed = Arc::clone(&last_probed);
                    let in_flight = Arc::clone(&in_flight);

                    probes.spawn(async move {
                        struct SlotGuard {
                            set: Arc<std::sync::Mutex<HashSet<uuid::Uuid>>>,
                            id: uuid::Uuid,
                        }
                        impl Drop for SlotGuard {
                            fn drop(&mut self) {
                                let mut g = self.set.lock().unwrap_or_else(|e| e.into_inner());
                                g.remove(&self.id);
                            }
                        }
                        let _slot = SlotGuard {
                            set: in_flight,
                            id: check.id,
                        };
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        if !fence.still_leader(&pool).await {
                            return;
                        }

                        let timeout = std::time::Duration::from_secs(
                            (check.timeout_secs.max(1) as u64).min(120),
                        );
                        // Validate + DNS-resolve + pin IP + disable redirects
                        // (matches SyntheticRunner::ssrf_checked_client).
                        let probe_client = match SsrfValidator::http_allowed_validator()
                            .validate_and_resolve(&check.target_url)
                            .await
                        {
                            Err(nanosiem_core::inputlookup::SsrfError::DnsResolutionFailed(
                                host,
                                reason,
                            )) => Err(format!("DNS resolution failed for {host}: {reason}")),
                            Err(e) => Err(format!("blocked by SSRF guard: {e}")),
                            Ok((url, addrs)) => {
                                let builder = reqwest::Client::builder()
                                    .redirect(reqwest::redirect::Policy::none())
                                    .user_agent("nano-synthetic-monitor");
                                match pin_resolved_addrs(
                                    builder,
                                    &url,
                                    &addrs,
                                    ProxyPolicy::Direct,
                                ) {
                                    Err(e) => Err(format!("blocked by egress policy: {e}")),
                                    Ok(b) => b
                                        .build()
                                        .map_err(|e| format!("HTTP client build failed: {e}")),
                                }
                            }
                        };

                        let (status_code, err_msg, latency_ms) = match probe_client {
                            Err(reason) => (0u16, reason.chars().take(500).collect(), 0.0),
                            Ok(client) => {
                                let started = std::time::Instant::now();
                                match client.get(&check.target_url).timeout(timeout).send().await {
                                    Ok(resp) => (
                                        resp.status().as_u16(),
                                        String::new(),
                                        started.elapsed().as_secs_f64() * 1000.0,
                                    ),
                                    Err(e) => (
                                        0u16,
                                        e.to_string().chars().take(500).collect(),
                                        started.elapsed().as_secs_f64() * 1000.0,
                                    ),
                                }
                            }
                        };

                        {
                            let mut guard = last_probed.lock().unwrap_or_else(|e| e.into_inner());
                            guard.insert(check.id, chrono::Utc::now());
                        }

                        // O49: discard results for checks deleted mid-probe.
                        if matches!(
                            repo.get(check.id).await,
                            Err(SyntheticCheckRepositoryError::NotFound(_))
                        ) {
                            return;
                        }

                        let success = i32::from(status_code) == check.expected_status;
                        let ts_ms = chrono::Utc::now().timestamp_millis();

                        // RC16 parity with ClickHouse `SyntheticRunner`: guard alert/recovery
                        // publication + webhook dispatch + probe ingest with strict HA fencing
                        // (`fence.run_guarded`) so superseded leaders never double-alert, emit
                        // recovery alerts + webhooks on failing->healthy edges, and log non-2xx
                        // ingest rejections loudly at `warn!`.
                        let published = fence
                            .run_guarded(&pool, || async {
                                if !success {
                                    maybe_raise_synthetic_failure_alert(
                                        &alert_repo,
                                        Some(&webhook_service),
                                        &check,
                                        status_code,
                                        &err_msg,
                                    )
                                    .await;
                                } else {
                                    maybe_raise_synthetic_recovery_alert(
                                        &alert_repo,
                                        Some(&webhook_service),
                                        &check,
                                    )
                                    .await;
                                }

                                let _ = emit_nano_synthetic_probe_event(
                                    &ingest_http,
                                    &ingest_base,
                                    ingest_token.as_deref(),
                                    internal_token.as_deref(),
                                    &check,
                                    status_code,
                                    success,
                                    latency_ms,
                                    &err_msg,
                                    ts_ms,
                                )
                                .await;
                            })
                            .await;
                        if let Err(fence_error) = published {
                            tracing::debug!(
                                check = %check.id,
                                error = %fence_error,
                                "Nanostore synthetic result discarded: no longer the jobs leader"
                            );
                        }
                    });
                }

                while let Some(res) = probes.join_next().await {
                    if let Err(e) = res {
                        tracing::error!(error = %e, "Nanostore synthetic runner: probe task panicked (isolated)");
                    }
                }
            }
        })
    }

    /// Start the SIEM health check scheduler (leader-only, every 12 hours)
    /// NAN-5170: meter daily customer ingest into `daily_usage` (leader-only,
    /// every 15 minutes). Local only: it feeds the in-app capacity warning and
    /// the licensed usage report / offline export. Never touches ingest.
    pub fn start_usage_meter(&self) -> tokio::task::JoinHandle<()> {
        use nanosiem_core::settings::usage_meter::{meter_once, meter_window, METER_INTERVAL_SECS};
        let telemetry = self.log_telemetry_service.clone();
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let tier = nanosiem_core::TierSettings::new(self.pool.clone());
        let nano_ocsf = self.nano_ocsf.clone();
        let shutdown = self.shutdown_token();
        tokio::spawn(async move {
            // Let boot settle before the first rollup read.
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            }
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(METER_INTERVAL_SECS));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = ticker.tick() => {}
                }
                let today = chrono::Utc::now().date_naive();
                if let Some(ref nano) = nano_ocsf {
                    if !fence.still_leader(&pool).await {
                        tracing::warn!("Nanostore daily usage metering skipped: leader fence lost");
                        continue;
                    }
                    let (from, to) = meter_window(today);
                    let nano_clone = Arc::clone(nano);
                    let days = match tokio::task::spawn_blocking(move || {
                        aggregate_nano_daily_usage_result(&nano_clone, from, to)
                    })
                    .await
                    {
                        Ok(Ok(days)) => days,
                        Ok(Err(error)) => {
                            tracing::warn!(
                                %error,
                                "Nanostore daily usage metadata snapshot failed; will retry"
                            );
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "Nanostore daily usage blocking worker failed; will retry"
                            );
                            continue;
                        }
                    };
                    let mut written = 0usize;
                    let mut had_err = false;
                    for day in &days {
                        match tier
                            .upsert_metered_usage(day.day, day.bytes, day.events)
                            .await
                        {
                            Ok(()) => written += 1,
                            Err(error) => {
                                had_err = true;
                                tracing::warn!(
                                    %error,
                                    day = %day.day,
                                    "Nanostore daily usage upsert failed; will retry"
                                );
                            }
                        }
                    }
                    if !had_err {
                        tracing::debug!(days = written, "Daily usage metered natively from nanostore");
                    }
                } else {
                    match meter_once(&telemetry, &tier, today).await {
                        Ok(days) => tracing::debug!(days, "Daily usage metered"),
                        Err(error) => {
                            tracing::warn!(%error, "Daily usage metering failed; will retry")
                        }
                    }
                }
            }
        })
    }

    pub fn start_siem_health_check_scheduler(&self) -> tokio::task::JoinHandle<()> {
        #[cfg(not(feature = "enterprise"))]
        use nanosiem_core::extensions::NoopSiemHealthAiAnalyzer;
        use nanosiem_core::extensions::SiemHealthAiAnalyzer;
        use std::sync::Arc;

        // Enterprise builds wrap the live reloadable meloD AI client in
        // `AiPoweredSiemHealthAnalyzer` so configuring or rotating AI providers
        // via Settings > AI takes effect on the next tick without restart;
        // open-core builds use the noop analyzer, which returns `Unavailable`
        // and lets the scheduler fall through to the rules-based `fallback_report`.
        #[cfg(feature = "enterprise")]
        let ai_analyzer: Arc<dyn SiemHealthAiAnalyzer> = {
            use nanosiem_core::extensions::AiClient;
            let ai_client: Arc<dyn AiClient> = Arc::new(
                nanosiem_enterprise::melod::MelodAiClientBridge::live(
                    self.melod_service.clone(),
                    self.agent_config_registry.clone(),
                ),
            );
            let analyzer: Arc<dyn SiemHealthAiAnalyzer> = Arc::new(
                nanosiem_enterprise::siem_health::AiPoweredSiemHealthAnalyzer::new(ai_client),
            );
            Arc::new(crate::license_admission::LicensedSiemHealthAiAnalyzer::new(
                analyzer,
                self.license_status.clone(),
            ))
        };
        #[cfg(not(feature = "enterprise"))]
        let ai_analyzer: Arc<dyn SiemHealthAiAnalyzer> = Arc::new(NoopSiemHealthAiAnalyzer);

        if let Some(ref nano) = self.nano_ocsf {
            let pool = self.pool.clone();
            let nano = Arc::clone(nano);
            let rule_breaker = self.detection_service.rule_circuit_breaker().clone();
            let fence = self.leader_fence.clone();
            let shutdown = self.shutdown_token();
            let interval_secs: u64 = std::env::var("SIEM_HEALTH_CHECK_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&v| v > 0)
                .unwrap_or(12 * 60 * 60);
            tracing::info!(
                interval_secs,
                "Starting native nanostore SIEM health check scheduler (zero ClickHouse)"
            );
            return tokio::spawn(async move {
                // Allow initial ingest/boot to settle before the first scheduled pass.
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = ticker.tick() => {}
                    }
                    if !fence.still_leader(&pool).await {
                        tracing::warn!("Nanostore SIEM health check skipped: leader fence lost");
                        continue;
                    }
                    match crate::handlers::siem_health::run_nano_siem_health_check(
                        &pool,
                        &nano,
                        ai_analyzer.as_ref(),
                        &nanosiem_core::auth::ScopeSet::unrestricted(),
                        None,
                        Some(&rule_breaker),
                    )
                    .await
                    {
                        Ok((saved, snap)) => tracing::info!(
                            report_id = %saved.id,
                            overall_score = saved.overall_score,
                            segments = snap.storage.segment_count,
                            rows = snap.storage.row_count,
                            "Scheduled nanostore SIEM health check completed"
                        ),
                        Err(error) => tracing::warn!(
                            %error,
                            "Scheduled nanostore SIEM health check failed; will retry"
                        ),
                    }
                }
            });
        }

        let ch_client = self.dual_pool.clickhouse().clone();
        let system_probe_client = self.dual_pool.clickhouse_admin().clone();
        let is_clustered = self.dual_pool.table_names().is_clustered();

        nanosiem_core::siem_health::scheduler::start(
            self.pool.clone(),
            ch_client,
            system_probe_client,
            is_clustered,
            ai_analyzer,
        )
    }

    /// Start the metric-monitor evaluator (NAN-1540).
    ///
    /// Ticks every 30s (the minimum `eval_interval_secs`). On each tick it
    /// loads the enabled monitors and, for each whose `eval_interval_secs` has
    /// elapsed since its last evaluation, runs the monitor's metrics-v2
    /// aggregate over the trailing `window_secs` window (one scalar per series),
    /// compares each series value to `threshold` via the comparator, and raises
    /// an alert on breach via [`super::AppState`]'s shared alert store.
    ///
    /// Panic-safe (NAN-1102): each monitor's evaluation is isolated with
    /// `catch_unwind`, so a panic in one monitor cannot abort the evaluator task
    /// (and therefore cannot take down the other background schedulers sharing
    /// the jobs process). Last-evaluation times are tracked in-memory and reset
    /// on process restart — a restart simply re-evaluates everything on the next
    /// tick, which is harmless for a threshold check.
    pub fn start_metric_monitor_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use futures::FutureExt;
        use std::collections::HashMap;
        use std::time::Instant;
        use uuid::Uuid;

        let pool = self.pool.clone();
        let search_service = self.search_service.clone();
        let nano_ocsf = self.nano_ocsf.clone();
        let obs_eval_sem = Arc::clone(&self.nanostore_obs_eval_sem);
        // NAN-1741 A1: forward metric-monitor breach alerts to
        // observability-subscribed webhooks (kind "metric_monitor" → obs_alert
        // stream, migration 217). Same wiring pattern as the synthetics runner.
        let webhook_service = nanosiem_core::webhooks::WebhookService::new(
            nanosiem_core::webhooks::WebhookRepository::new(self.pool.clone()),
        );

        let fence = self.leader_fence.clone();
        let fence_pool = self.pool.clone();
        tokio::spawn(async move {
            let repo = nanosiem_core::observability::MetricMonitorRepository::new(pool.clone());
            // Last-evaluation instant per monitor id (in-memory due-time gate).
            let mut last_eval: HashMap<Uuid, Instant> = HashMap::new();

            let interval = tokio::time::interval(std::time::Duration::from_secs(30));
            tokio::pin!(interval);

            tracing::info!(
                nanostore = nano_ocsf.is_some(),
                "Metric-monitor evaluator started (30s tick)"
            );

            loop {
                interval.tick().await;
                // NAN-4933: a superseded jobs leader never raises an alert.
                if !fence.still_leader(&fence_pool).await {
                    continue;
                }

                let monitors = match repo.list_enabled().await {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::warn!(error = %e, "Metric-monitor: failed to list enabled monitors");
                        continue;
                    }
                };

                // Drop due-gate entries for monitors that no longer exist so the
                // map doesn't grow unbounded across deletes (O46; mirrors the SLO
                // loop's retain at start_slo_scheduler).
                let live: std::collections::HashSet<Uuid> = monitors.iter().map(|m| m.id).collect();
                last_eval.retain(|id, _| live.contains(id));

                let now = Instant::now();
                if nano_ocsf.is_some() {
                    // Wave 4 + Fable R1 P1-5 (`nano/spool` only): evaluate due metric monitors
                    // concurrently through the shared `obs_eval_sem` (`(pool_max / 5).clamp(1, 4)`
                    // combined across monitors + SLOs) while keeping ClickHouse strictly sequential.
                    use futures::{stream, StreamExt};
                    let due_monitors: Vec<_> = monitors
                        .into_iter()
                        .filter(|monitor| {
                            let interval_secs = monitor.eval_interval_secs.max(1) as u64;
                            last_eval
                                .get(&monitor.id)
                                .is_none_or(|last| now.duration_since(*last).as_secs() >= interval_secs)
                        })
                        .collect();
                    let obs_concurrency =
                        resolve_nanostore_obs_concurrency(pool.options().get_max_connections());
                    let succeeded_ids: Vec<Option<Uuid>> = stream::iter(due_monitors)
                        .map(|monitor| {
                            let search_ref = &search_service;
                            let nano_ref = nano_ocsf.as_ref();
                            let pool_ref = &pool;
                            let webhook_ref = &webhook_service;
                            let obs_sem = Arc::clone(&obs_eval_sem);
                            async move {
                                let _permit = obs_sem.acquire_owned().await.ok();
                                let fut = super::AppState::evaluate_one_metric_monitor(
                                    search_ref,
                                    nano_ref,
                                    pool_ref,
                                    &monitor,
                                    webhook_ref,
                                );
                                match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
                                    Ok(Ok(())) => Some(monitor.id),
                                    Ok(Err(e)) => {
                                        tracing::warn!(
                                            monitor = %monitor.name,
                                            error = %e,
                                            "Metric-monitor evaluation failed"
                                        );
                                        None
                                    }
                                    Err(_) => {
                                        tracing::error!(
                                            monitor = %monitor.name,
                                            "Metric-monitor evaluation PANICKED (isolated)"
                                        );
                                        None
                                    }
                                }
                            }
                        })
                        .buffer_unordered(obs_concurrency)
                        .collect()
                        .await;
                    for id in succeeded_ids.into_iter().flatten() {
                        last_eval.insert(id, now);
                    }
                } else {
                    for monitor in monitors {
                        // Per-monitor due gate: skip until eval_interval_secs elapsed.
                        let interval_secs = monitor.eval_interval_secs.max(1) as u64;
                        if let Some(last) = last_eval.get(&monitor.id) {
                            if now.duration_since(*last).as_secs() < interval_secs {
                                continue;
                            }
                        }

                        // Isolate each monitor's evaluation so a panic cannot abort
                        // the evaluator (NAN-1102).
                        let fut = super::AppState::evaluate_one_metric_monitor(
                            &search_service,
                            nano_ocsf.as_ref(),
                            &pool,
                            &monitor,
                            &webhook_service,
                        );
                        match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
                            // O4: advance the due gate ONLY on success. On error or
                            // panic we deliberately do NOT advance `last_eval`, so the
                            // failed window is re-evaluated on the next tick instead of
                            // being marked evaluated and silently skipped (mirrors the
                            // SLO scheduler's skip-tick-on-failure behavior).
                            Ok(Ok(())) => {
                                last_eval.insert(monitor.id, now);
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(
                                    monitor = %monitor.name,
                                    error = %e,
                                    "Metric-monitor evaluation failed"
                                );
                            }
                            Err(_) => {
                                tracing::error!(
                                    monitor = %monitor.name,
                                    "Metric-monitor evaluation PANICKED (isolated)"
                                );
                            }
                        }
                    }
                }
            }
        })
    }

    /// Evaluate a single metric monitor: run the aggregate over the trailing
    /// `window_secs`, compare each series to the threshold, and insert a
    /// high-severity alert per breaching series. Errors are returned (logged by
    /// the caller); a per-series alert-insert failure is logged but does not
    /// abort the remaining series.
    ///
    /// No-data (O13 / Contract #1): each series value arrives as `Option<f64>`
    /// (`None` when the window had no data — never a fabricated 0.0). A `None`
    /// series is skipped: no comparison, no alert.
    ///
    /// Incident lifecycle (NAN-3975): a persistent breach updates ONE open
    /// incident per `(monitor, series)` (latest value, original start); a known
    /// healthy sample closes it; missing data preserves it. Only openings
    /// notify webhooks. Replaces the old 1h time-based re-arm, which opened a
    /// duplicate incident every hour of a continuous breach and never recovered.
    async fn evaluate_one_metric_monitor(
        search_service: &nanosiem_core::SearchService,
        nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
        pool: &sqlx::PgPool,
        monitor: &nanosiem_core::observability::MetricMonitor,
        webhook_service: &nanosiem_core::webhooks::WebhookService,
    ) -> anyhow::Result<()> {
        use nanosiem_core::query::{MetricAgg, MetricQuery, MetricTagFilter, TimeRange};

        // The backing store query runs with NO PostgreSQL transaction or lock
        // held (a slow query must not park pool connections or block analyst
        // acknowledge/close on row locks). Ordering is enforced afterwards by
        // the durable per-series cursor (`advance_cursor`).
        let now = chrono::Utc::now();

        // One (series_key, value) per series over the window. `value` is
        // `Option<f64>` (Contract #1): `None` = no data in the window
        // (row_count == 0 or a JSON-null aggregate) — never coerced to 0.0. An
        // empty vec (no rows at all) is likewise no breach.
        let results: Vec<(String, Option<f64>)> = if let Some(nano) = nano_ocsf {
            // P1-7 + NAN-6063 / W10-P0-2: Evaluate natively against `nanostore` OtelStore
            // strictly scoped to the deployment's authoritative `tenant_id` (zero ClickHouse calls).
            let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
            evaluate_metric_monitor_nano_for_tenant(nano, monitor, now, &tenant_id).await?
        } else {
            // Re-parse the stored (already-validated) aggregate.
            let agg = MetricAgg::from_str(&monitor.agg)
                .ok_or_else(|| anyhow::anyhow!("monitor has unknown agg '{}'", monitor.agg))?;

            // Bridge the owned monitor filters into the query-layer borrow form.
            let filters: Vec<MetricTagFilter> = monitor
                .filters
                .iter()
                .map(|f| MetricTagFilter {
                    key: f.key.clone(),
                    value: f.value.clone(),
                })
                .collect();

            let begin = now - chrono::Duration::seconds(monitor.window_secs.max(1) as i64);
            let time_range = TimeRange::new(begin, now);

            let query = MetricQuery {
                metric_name: &monitor.metric_name,
                // O31 (NAN-1721): scope the aggregate to the monitor's stored service
                // (the promoted `service_name` column). None = fleet-wide. Applied by
                // `metric_scalar_sql` to both the group_by and no-group_by paths.
                service_name: monitor.service_name.as_deref(),
                agg,
                group_by: monitor.group_by.as_deref(),
                filters: &filters,
                step_secs: monitor.window_secs.max(1) as u64,
            };

            search_service
                .evaluate_metric_monitor(&query, &time_range)
                .await
                .map_err(|e| anyhow::anyhow!("metric query failed: {e}"))?
        };

        // Short apply transaction (lock, reconcile, per-series cursor + incident
        // lifecycle) — see `metric_alert_lifecycle::apply_evaluation`.
        let notifications = nanosiem_core::observability::metric_alert_lifecycle::apply_evaluation(
            pool, monitor, results, now,
        )
        .await?;
        // NAN-1741 A1: forward openings to obs_alert-subscribed webhooks (kind
        // "metric_monitor", migration 217) only after the rows are durable.
        for nanosiem_core::observability::metric_alert_lifecycle::IncidentOpened {
            id,
            entity,
            payload,
        } in notifications
        {
            webhook_service
                .fire_alert(
                    id,
                    "metric_monitor",
                    None,
                    &monitor.name,
                    "high",
                    entity,
                    &payload,
                    now,
                )
                .await;
        }

        Ok(())
    }

    /// Start the SLO burn-rate evaluator (NAN-1563).
    ///
    /// Mirrors the metric-monitor evaluator: a coarse 60s tick that, per enabled
    /// SLO whose per-SLO re-arm interval has elapsed, recomputes the SLI/burn
    /// over the SLO's rolling `window_days` window via
    /// [`nanosiem_core::SearchService::observability_slo_compute`], applies the
    /// same budget/burn/status math as the read path
    /// (`handlers::observability_slos::enrich`), and raises a `kind:"slo"` alert
    /// through the unified alert spine when the SLO is *breaching* (current SLI
    /// below target).
    ///
    /// **Single burn-rate (v1).** The compute fn returns one SLI fraction over a
    /// single window; multi-window (fast+slow) burn-rate alerting would require
    /// two compute calls over distinct windows. v1 alerts on a single
    /// budget-exhaustion / breach signal; multi-window is a follow-up.
    ///
    /// **Durable, time-based re-arm dedup (NAN-1563).** Re-alerting every tick
    /// while a long rolling window stays breaching would be noise. The re-arm
    /// authority is the *durable alerts table*, not a process-local edge-trigger:
    /// before raising for a breaching SLO we look up the most recent
    /// `kind:"slo"` alert for that SLO's id
    /// ([`AlertRepository::latest_alert_at_for_source`]); if its `created_at` is
    /// within the re-arm window (default 1h, `SLO_EVAL_INTERVAL_SECS`) we skip.
    ///
    /// This is deliberately **time-based, not edge-triggered**: a momentary
    /// recovery between ticks does *not* reset anything — the persisted alert row
    /// holds the window open — so an SLI oscillating across `target` each tick
    /// cannot wipe the guard and produce an alert storm. And because the
    /// authority is the persisted table, the gate **survives a jobs-process
    /// restart / leader failover**: the new leader reads the prior leader's last
    /// alert and respects the window instead of re-firing one alert per
    /// currently-breaching SLO. The in-memory map is kept only as a cheap
    /// pre-filter to skip the DB round-trip when we *know* we're still inside the
    /// window; the DB check is the authority on every would-alert path.
    /// `event_hash: None` (no per-event dedup) matches the metric-monitor spine
    /// usage; this durable cadence gate is the dedup boundary.
    ///
    /// Panic-safe (NAN-1102): each SLO's evaluation is isolated with
    /// `catch_unwind`, so a panic in one cannot abort the evaluator task.
    pub fn start_slo_scheduler(&self) -> tokio::task::JoinHandle<()> {
        use futures::FutureExt;
        use std::collections::HashMap;
        use std::time::Instant;
        use uuid::Uuid;

        let pool = self.pool.clone();
        let search_service = self.search_service.clone();
        let nano_ocsf = self.nano_ocsf.clone();
        let obs_eval_sem = Arc::clone(&self.nanostore_obs_eval_sem);
        // NAN-1741 A1: forward SLO breach alerts to observability-subscribed
        // webhooks (kind "slo" → obs_alert stream, migration 217). Same wiring
        // pattern as the synthetics runner / metric-monitor scheduler.
        let webhook_service = nanosiem_core::webhooks::WebhookService::new(
            nanosiem_core::webhooks::WebhookRepository::new(self.pool.clone()),
        );

        // Per-SLO re-arm interval: a persistent breach raises at most one alert
        // per this window. Defaults to 1h.
        let rearm_secs: u64 = std::env::var("SLO_EVAL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3600);

        let fence = self.leader_fence.clone();
        let fence_pool = self.pool.clone();
        tokio::spawn(async move {
            let repo = nanosiem_core::observability::SloRepository::new(pool.clone());
            // Cheap in-memory pre-filter: last instant we raised a breach alert
            // per SLO id *in this process*. NOT the authority — the durable
            // alerts table is (see start_slo_scheduler doc). Entries are never
            // cleared on recovery (no edge-trigger); they only short-circuit the
            // DB round-trip while we're provably still inside the re-arm window.
            let mut last_alerted: HashMap<Uuid, Instant> = HashMap::new();

            let interval = tokio::time::interval(std::time::Duration::from_secs(60));
            tokio::pin!(interval);

            tracing::info!(
                nanostore = nano_ocsf.is_some(),
                "SLO burn-rate evaluator started (60s tick)"
            );

            loop {
                interval.tick().await;
                // NAN-4933: a superseded jobs leader never raises an alert.
                if !fence.still_leader(&fence_pool).await {
                    continue;
                }

                let slos = match repo.list().await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "SLO evaluator: failed to list SLOs");
                        continue;
                    }
                };

                // Drop guard entries for SLOs that no longer exist so the map
                // doesn't grow unbounded across deletes.
                let live: std::collections::HashSet<Uuid> = slos.iter().map(|s| s.id).collect();
                last_alerted.retain(|id, _| live.contains(id));

                let now = Instant::now();
                if nano_ocsf.is_some() {
                    // Wave 4 + Fable R1 P1-5 (`nano/spool` only): evaluate SLOs concurrently
                    // through the shared `obs_eval_sem` (`(pool_max / 5).clamp(1, 4)` combined
                    // across monitors + SLOs) while keeping ClickHouse strictly sequential.
                    use futures::{stream, StreamExt};
                    let recently_alerted: std::collections::HashSet<Uuid> = last_alerted
                        .iter()
                        .filter(|(_, last)| now.duration_since(**last).as_secs() < rearm_secs)
                        .map(|(id, _)| *id)
                        .collect();
                    let obs_concurrency =
                        resolve_nanostore_obs_concurrency(pool.options().get_max_connections());
                    let alerted_ids: Vec<Option<Uuid>> = stream::iter(slos)
                        .map(|slo| {
                            let search_ref = &search_service;
                            let nano_ref = nano_ocsf.as_ref();
                            let pool_ref = &pool;
                            let webhook_ref = &webhook_service;
                            let obs_sem = Arc::clone(&obs_eval_sem);
                            let within_rearm = recently_alerted.contains(&slo.id);
                            async move {
                                let _permit = obs_sem.acquire_owned().await.ok();
                                let fut = super::AppState::evaluate_one_slo(
                                    search_ref,
                                    nano_ref,
                                    pool_ref,
                                    &slo,
                                );
                                let breaching =
                                    match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
                                        Ok(Ok(b)) => b,
                                        Ok(Err(e)) => {
                                            tracing::warn!(slo = %slo.name, error = %e, "SLO evaluation failed");
                                            return None;
                                        }
                                        Err(_) => {
                                            tracing::error!(slo = %slo.name, "SLO evaluation PANICKED (isolated)");
                                            return None;
                                        }
                                    };

                                let (payload, evaluated_at) = breaching?;
                                if within_rearm {
                                    return None;
                                }

                                match nanosiem_core::observability::evaluation_state::admit_slo_alert(
                                    pool_ref,
                                    &slo,
                                    evaluated_at,
                                    rearm_secs,
                                    &payload,
                                )
                                .await
                                {
                                    Ok(Some(alert)) => {
                                        tracing::info!(slo = %slo.name, "SLO breach — alert raised");
                                        let severity_str =
                                            format!("{:?}", nanosiem_core::Severity::High)
                                                .to_lowercase();
                                        webhook_ref
                                            .fire_alert(
                                                alert.id,
                                                "slo",
                                                None,
                                                &slo.name,
                                                &severity_str,
                                                Some(slo.service.clone()),
                                                &payload,
                                                alert.created_at,
                                            )
                                            .await;
                                        Some(slo.id)
                                    }
                                    Ok(None) => None,
                                    Err(e) => {
                                        tracing::warn!(slo = %slo.name, error = %e, "SLO: failed to raise alert");
                                        None
                                    }
                                }
                            }
                        })
                        .buffer_unordered(obs_concurrency)
                        .collect()
                        .await;
                    for id in alerted_ids.into_iter().flatten() {
                        last_alerted.insert(id, now);
                    }
                } else {
                    for slo in slos {
                        // Isolate each SLO's evaluation (NAN-1102).
                        let fut = super::AppState::evaluate_one_slo(
                            &search_service,
                            nano_ocsf.as_ref(),
                            &pool,
                            &slo,
                        );
                        let breaching = match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(Ok(b)) => b,
                            Ok(Err(e)) => {
                                tracing::warn!(slo = %slo.name, error = %e, "SLO evaluation failed");
                                continue;
                            }
                            Err(_) => {
                                tracing::error!(slo = %slo.name, "SLO evaluation PANICKED (isolated)");
                                continue;
                            }
                        };

                        let (payload, evaluated_at) = match breaching {
                            Some(found) => found,
                            // Not breaching: do nothing. Deliberately do NOT clear
                            // the in-memory guard — re-arm is time-based off the
                            // durable alerts table, so a momentary recovery must not
                            // reset the window (NAN-1563: fixes the flap storm).
                            None => continue,
                        };

                        // Currently breaching. Cheap pre-filter: if this process
                        // already raised within the window, skip the DB round-trip.
                        if let Some(last) = last_alerted.get(&slo.id) {
                            if now.duration_since(*last).as_secs() < rearm_secs {
                                continue;
                            }
                        }

                        // Durable, atomic admission (NAN-3894 review): one
                        // transaction re-checks that THIS evaluation is still the
                        // current persisted `breaching` result, applies the
                        // durable re-arm check (survives restart / leader
                        // failover, holds the window across momentary
                        // recoveries) and inserts the alert. A result superseded
                        // by a newer evaluation raises nothing.
                        match nanosiem_core::observability::evaluation_state::admit_slo_alert(
                            &pool,
                            &slo,
                            evaluated_at,
                            rearm_secs,
                            &payload,
                        )
                        .await
                        {
                            Ok(Some(alert)) => {
                                last_alerted.insert(slo.id, now);
                                tracing::info!(slo = %slo.name, "SLO breach — alert raised");

                                // NAN-1741 A1: forward to obs_alert-subscribed
                                // webhooks. kind "slo" maps to the obs_alert stream
                                // (migration 217); the SLO's tracked service is the
                                // entity. Fire only after the row is durably created.
                                let severity_str =
                                    format!("{:?}", nanosiem_core::Severity::High).to_lowercase();
                                webhook_service
                                    .fire_alert(
                                        alert.id,
                                        "slo",
                                        None,
                                        &slo.name,
                                        &severity_str,
                                        Some(slo.service.clone()),
                                        &payload,
                                        alert.created_at,
                                    )
                                    .await;
                            }
                            // Superseded result or within the re-arm window.
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(slo = %slo.name, error = %e, "SLO: failed to raise alert");
                                // Leave the in-memory guard unset so we retry next tick;
                                // the durable check will also see no new row.
                            }
                        }
                    }
                }
            }
        })
    }

    /// Evaluate one SLO: recompute the SLI over its rolling window with a
    /// full-window coverage probe (NAN-3894), apply the shared
    /// budget/burn/status math ([`nanosiem_core::observability::eval::slo_evaluation`],
    /// also used by the read path), persist the result, and — if *breaching*
    /// and this result was the newest recorded — return the burn payload
    /// (single-element JSON array) for the alert's `matched_events`.
    ///
    /// Returns `Ok(None)` when the SLO is not breaching, when the window has
    /// no data (O17: zero traffic is neither a breach nor a recovery), when
    /// the window is `partial` (the target service's telemetry does not cover it: no
    /// fabricated attainment, no burn alert), or when the definition changed
    /// or a newer result already landed while the query ran.
    async fn evaluate_one_slo(
        search_service: &nanosiem_core::SearchService,
        nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
        pool: &sqlx::PgPool,
        slo: &nanosiem_core::observability::SloDefinition,
    ) -> anyhow::Result<Option<(serde_json::Value, chrono::DateTime<chrono::Utc>)>> {
        use nanosiem_core::observability::{eval, evaluation_state};
        use nanosiem_core::query::TimeRange;

        let now = chrono::Utc::now();

        let (current, total_spans, no_data, complete) = if let Some(nano) = nano_ocsf {
            // P1-7 / RC16: Evaluate natively against `nanostore` OtelStore spans (zero ClickHouse
            // calls), delegating to `nanosiem-search` in Multi-VM deployments where `jobs` sets
            // `NANO_OTEL_REMOTE_SYNC=false`.
            let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
            let scope = nanosiem_core::auth::ScopeSet::unrestricted();
            let comp = if let Some((base_url, token)) =
                crate::handlers::observability_search_proxy::resolve_otel_search_proxy(nano)
            {
                crate::handlers::observability_search_proxy::proxy_evaluate_slo(
                    &base_url,
                    &token,
                    Some(&tenant_id),
                    &slo.service,
                    slo.sli_kind,
                    slo.latency_threshold_ms,
                    slo.window_days,
                    &scope,
                    now,
                )
                .await
                .map_err(|e| anyhow::anyhow!("proxied nanostore SLO compute failed: {e}"))?
            } else {
                nano.evaluate_slo_nano_for_tenant(
                    Some(&tenant_id),
                    &slo.service,
                    slo.sli_kind,
                    slo.latency_threshold_ms,
                    slo.window_days,
                    &scope,
                    now,
                )
                .await
                .map_err(|e| anyhow::anyhow!("nanostore SLO compute failed: {e}"))?
            };
            (
                comp.current,
                i64::try_from(comp.total).unwrap_or(i64::MAX),
                comp.no_data,
                comp.complete,
            )
        } else {
            let begin = now - chrono::Duration::days(slo.window_days.max(1) as i64);
            let time_range = TimeRange::new(begin, now);

            search_service
                .observability_slo_compute_with_coverage(
                    &slo.service,
                    slo.sli_kind.to_query_kind(),
                    slo.latency_threshold_ms,
                    &time_range,
                )
                .await
                .map_err(|e| anyhow::anyhow!("SLO compute failed: {e}"))?
        };

        let evaluation = eval::slo_evaluation(slo.target, current, no_data, !complete);
        let fresh = evaluation_state::record_slo_evaluation(
            pool,
            slo,
            current,
            total_spans,
            no_data,
            &evaluation,
            now,
        )
        .await
        .map_err(|e| anyhow::anyhow!("SLO evaluation state write failed: {e}"))?;
        if !fresh || evaluation.status != "breaching" {
            return Ok(None);
        }
        Ok(Some((
            eval::slo_payload(slo, current, total_spans.max(0) as u64, now),
            now,
        )))
    }
}

/// NAN-1563: pure re-arm decision for SLO alerting. Returns `true` when the most
/// recent durable SLO alert (`last_created`) falls within the re-arm window
/// ending at `now` — i.e. the SLO is still "armed" and we must *skip* raising.
///
/// Time-based (not edge-triggered): the decision depends only on the persisted
/// alert's age, so a momentary recovery between ticks cannot reset it. A
/// `last_created` in the future (clock skew) is treated as within-window
/// (skip), erring toward dedup rather than a storm.
///
/// The scheduler applies this inside `evaluation_state::admit_slo_alert`
/// (atomically with the alert insert); this wrapper keeps the re-arm
/// boundary tests below pinned to the shared core decision.
#[cfg(test)]
fn slo_alert_within_rearm(
    last_created: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    rearm_secs: u64,
) -> bool {
    nanosiem_core::observability::eval::within_rearm(last_created, now, rearm_secs)
}

#[cfg(all(test, feature = "enterprise"))]
mod nano_tuning_rollup_tests {
    use super::AppState;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{OcsfRecord, OcsfVersion};
    use nanosiem_rules::tuning::{
        TickPlan, TuningRollupConfig, TuningRollupState, DEFAULT_BUCKET_MS, WINDOW_1H_MS,
        WINDOW_24H_MS,
    };
    use nanosiem_search::NanoOcsfBackend;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    fn make_2004_record(
        ts_ms: i64,
        seq: u128,
        rule_id: Uuid,
        severity: &str,
        user: &str,
        host: &str,
        ip: &str,
        origins: &[&str],
    ) -> OcsfRecord {
        let payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": ts_ms,
            "severity": severity,
            "source_type": "signals",
            "actor": { "user": { "name": user } },
            "device": { "hostname": host },
            "src_endpoint": { "ip": ip },
            "finding_info": {
                "uid": Uuid::now_v7().to_string(),
                "analytic": { "uid": rule_id.to_string(), "name": "Test Rule" },
                "data_sources": origins,
            }
        });
        OcsfRecord {
            id: seq.to_be_bytes(),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    fn commit_seg(dir: &std::path::Path, seg_id: &str, recs: Vec<OcsfRecord>) {
        let coord = ManifestCoordinator::open(dir).unwrap();
        let rel = format!("{seg_id}.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join(&rel),
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, rel, "l0"), None)
            .unwrap();
    }

    #[tokio::test]
    async fn incremental_ticks_and_checkpoint_restart_recovery_preserve_exact_metrics() {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_rollup_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_active = Uuid::now_v7();
        let rule_quiet = Uuid::now_v7();
        let rule_untracked_phantom = Uuid::now_v7();

        commit_seg(
            &dir,
            "seg_tick1",
            vec![
                make_2004_record(
                    t0 - 10 * 60_000,
                    1,
                    rule_active,
                    "critical",
                    "alice",
                    "host-a",
                    "10.0.0.1",
                    &["okta"],
                ),
                make_2004_record(
                    t0 - 2 * WINDOW_1H_MS,
                    2,
                    rule_active,
                    "high",
                    "bob",
                    "host-a",
                    "10.0.0.2",
                    &["okta"],
                ),
                make_2004_record(
                    t0 - 2 * WINDOW_24H_MS,
                    3,
                    rule_active,
                    "low",
                    "alice",
                    "host-b",
                    "10.0.0.1",
                    &["aws_cloudtrail"],
                ),
                // Non-PG phantom rule UUID in 2004 segment must NEVER enter rollup state.
                make_2004_record(
                    t0 - 5 * 60_000,
                    99,
                    rule_untracked_phantom,
                    "critical",
                    "phantom_u",
                    "phantom_h",
                    "10.9.9.9",
                    &["okta"],
                ),
            ],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let ckpt_path = dir.join("tuning_rollup_checkpoint.zbin");
        let mut state = TuningRollupState::new(TuningRollupConfig::default());

        // Tick 1: cold bootstrap over 7d
        let (rows1, plan1) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_active, rule_quiet],
            &[rule_active, rule_quiet],
            t0,
        )
        .await
        .unwrap();
        assert!(plan1.is_full_bootstrap());
        assert_eq!(rows1.len(), 2);
        assert_eq!(
            state.tracked_rule_count(),
            1,
            "phantom rule not in active PG rule_ids must be dropped"
        );

        let m_active1 = rows1.iter().find(|m| m.rule_id == rule_active).unwrap();
        assert_eq!(m_active1.alert_count_1h, 1);
        assert_eq!(m_active1.alert_count_24h, 2);
        assert_eq!(m_active1.alert_count_7d, 3);
        assert_eq!(m_active1.unique_users, 2);
        assert_eq!(m_active1.unique_hosts, 2);
        assert_eq!(m_active1.unique_ips, 2);
        assert!((m_active1.avg_severity - ((5.0 + 4.0 + 2.0) / 3.0)).abs() < 1e-9);
        assert!(m_active1.provenance.is_complete());
        assert_eq!(
            m_active1.provenance.source_types(),
            &["aws_cloudtrail", "okta"]
        );

        let m_quiet1 = rows1.iter().find(|m| m.rule_id == rule_quiet).unwrap();
        assert_eq!(m_quiet1.alert_count_7d, 0);
        assert!(
            !m_quiet1.provenance.is_complete(),
            "zero-alert rule must stay incomplete to satisfy PG provenance CHECK"
        );

        // Persist compact binary+gzip checkpoint via spawn_blocking, then ingest new findings before Tick 2 (+5m).
        let ckpt1 = state.to_checkpoint().expect("checkpoint after bootstrap");
        let save_p1 = ckpt_path.clone();
        tokio::task::spawn_blocking(move || ckpt1.save_atomic(&save_p1))
            .await
            .unwrap()
            .unwrap();

        let t1 = t0 + DEFAULT_BUCKET_MS;
        commit_seg(
            &dir,
            "seg_tick2",
            vec![make_2004_record(
                t0 + 120_000,
                4,
                rule_active,
                "medium",
                "carol",
                "host-c",
                "10.0.0.3",
                &["sysmon"],
            )],
        );
        nano.store().refresh_if_changed().unwrap();

        // Tick 2 (+5m): incremental delta updates counts/provenance immediately while respecting
        // the 15-minute normal-rule distinct-entity refresh cooldown (Fable #5).
        let (rows2, plan2) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_active, rule_quiet],
            &[rule_active, rule_quiet],
            t1,
        )
        .await
        .unwrap();
        assert!(
            matches!(plan2, TickPlan::IncrementalDelta { .. }),
            "steady-state tick must use IncrementalDelta, got {plan2:?}"
        );
        let m_active2 = rows2.iter().find(|m| m.rule_id == rule_active).unwrap();
        assert_eq!(m_active2.alert_count_1h, 2);
        assert_eq!(m_active2.alert_count_24h, 3);
        assert_eq!(m_active2.alert_count_7d, 4);
        assert_eq!(
            m_active2.unique_users, 2,
            "entity refresh deferred within 15m cooldown (cached count retained)"
        );
        assert_eq!(m_active2.unique_hosts, 2);
        assert_eq!(m_active2.unique_ips, 2);
        assert_eq!(
            m_active2.provenance.source_types(),
            &["aws_cloudtrail", "okta", "sysmon"]
        );

        let ckpt2 = state.to_checkpoint().expect("checkpoint after tick 2");
        let save_p2 = ckpt_path.clone();
        tokio::task::spawn_blocking(move || ckpt2.save_atomic(&save_p2))
            .await
            .unwrap()
            .unwrap();

        // Simulate process restart at t2 = t0 + 15m (entity cooldown now elapsed!) with:
        // - a fresh finding at t1 + 60s (`dave`), AND
        // - a 35-minute late-arriving finding stamped at t0 - 20m (`eve`) captured by the 90m overlap (Fable #1).
        drop(state);
        let t2 = t0 + 3 * DEFAULT_BUCKET_MS;
        commit_seg(
            &dir,
            "seg_post_restart",
            vec![
                make_2004_record(
                    t1 + 60_000,
                    5,
                    rule_active,
                    "high",
                    "dave",
                    "host-a",
                    "10.0.0.4",
                    &["sysmon"],
                ),
                make_2004_record(
                    t0 - 20 * 60_000,
                    6,
                    rule_active,
                    "medium",
                    "eve",
                    "host-d",
                    "10.0.0.5",
                    &["okta"],
                ),
            ],
        );
        nano.store().refresh_if_changed().unwrap();

        let load_p = ckpt_path.clone();
        let mut restored = tokio::task::spawn_blocking(move || {
            TuningRollupState::load_checkpoint(&load_p, TuningRollupConfig::default(), t2)
        })
        .await
        .unwrap()
        .expect("restart must load saved compact binary+gzip checkpoint");
        assert_eq!(restored.watermark_ms(), Some(t1));

        let (rows3, plan3) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut restored,
            &[rule_active, rule_quiet],
            &[rule_active, rule_quiet],
            t2,
        )
        .await
        .unwrap();
        assert!(
            matches!(plan3, TickPlan::IncrementalDelta { .. }),
            "restarted process with valid checkpoint must catch up incrementally, got {plan3:?}"
        );
        let m_active3 = rows3.iter().find(|m| m.rule_id == rule_active).unwrap();
        assert_eq!(
            m_active3.alert_count_1h, 4,
            "1h must include -10m, +2m, +6m, AND 35m-late -20m finding"
        );
        assert_eq!(m_active3.alert_count_24h, 5);
        assert_eq!(m_active3.alert_count_7d, 6);
        assert_eq!(m_active3.unique_users, 5, "alice, bob, carol, dave, eve");
        assert_eq!(m_active3.unique_hosts, 4, "host-a, host-b, host-c, host-d");
        assert_eq!(m_active3.unique_ips, 5);

        // Simulate corrupt checkpoint on crash -> fallback to full bootstrap recovers exact state!
        std::fs::write(&ckpt_path, b"corrupt{{{bytes").unwrap();
        assert!(
            TuningRollupState::load_checkpoint(&ckpt_path, TuningRollupConfig::default(), t2)
                .is_err()
        );
        let mut recovered = TuningRollupState::new(TuningRollupConfig::default());
        let (rows4, plan4) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut recovered,
            &[rule_active, rule_quiet],
            &[rule_active, rule_quiet],
            t2,
        )
        .await
        .unwrap();
        assert!(plan4.is_full_bootstrap());
        let m_active4 = rows4.iter().find(|m| m.rule_id == rule_active).unwrap();
        assert_eq!(m_active4.alert_count_1h, 4);
        assert_eq!(m_active4.alert_count_24h, 5);
        assert_eq!(m_active4.alert_count_7d, 6);
        assert_eq!(m_active4.unique_users, 5);
        assert_eq!(m_active4.unique_hosts, 4);
        assert_eq!(m_active4.unique_ips, 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_mid_tick_query_leaves_rollup_state_and_watermark_unmutated() {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_atomic_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        commit_seg(
            &dir,
            "seg_healthy",
            vec![make_2004_record(
                t0 - 5 * 60_000,
                1,
                rule_id,
                "high",
                "alice",
                "host-a",
                "10.0.0.1",
                &["okta"],
            )],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let (rows1, _) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_id],
            &[rule_id],
            t0,
        )
        .await
        .unwrap();
        assert_eq!(rows1[0].alert_count_7d, 1);
        assert_eq!(state.watermark_ms(), Some(t0));

        // Commit a second segment at t1 and corrupt it on disk so Tick 2 fails closed.
        let t1 = t0 + DEFAULT_BUCKET_MS;
        commit_seg(
            &dir,
            "seg_corrupt_tick2",
            vec![make_2004_record(
                t0 + 60_000,
                2,
                rule_id,
                "critical",
                "bob",
                "host-b",
                "10.0.0.2",
                &["okta"],
            )],
        );
        std::fs::write(dir.join("seg_corrupt_tick2.seg"), b"corrupt-bytes").unwrap();

        let err = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_id],
            &[rule_id],
            t1,
        )
        .await
        .expect_err("corrupt segment in delta window must fail the tick");
        assert!(
            err.to_string().contains("unreadable/corrupt"),
            "unexpected error: {err}"
        );
        assert_eq!(
            state.watermark_ms(),
            Some(t0),
            "failed tick must NOT advance watermark_ms"
        );
        let preserved = state.compute_rule_metrics(
            rule_id,
            t0,
            &nanosiem_rules::tuning::StraddleOverrides::new(),
        );
        assert_eq!(preserved.alert_count_7d, 1);
        assert_eq!(preserved.unique_users, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batched_pg_metrics_insert_builder_generates_typed_join_sql() {
        use nanosiem_core::auth::SourceProvenance;
        use nanosiem_rules::tuning::RuleRollupMetrics;

        let now = chrono::Utc::now();
        let rows = vec![
            RuleRollupMetrics {
                rule_id: Uuid::now_v7(),
                alert_count_1h: 2,
                alert_count_24h: 5,
                alert_count_7d: 10,
                unique_users: 3,
                unique_hosts: 2,
                unique_ips: 4,
                avg_severity: 3.5,
                provenance: SourceProvenance::from_parts(["okta"], true),
            },
            RuleRollupMetrics {
                rule_id: Uuid::now_v7(),
                alert_count_1h: 0,
                alert_count_24h: 0,
                alert_count_7d: 0,
                unique_users: 0,
                unique_hosts: 0,
                unique_ips: 0,
                avg_severity: 0.0,
                provenance: SourceProvenance::from_parts(std::iter::empty::<&str>(), false),
            },
        ];

        let qb = AppState::build_detection_rule_metrics_batch_insert(&rows, now);
        let sql = qb.into_string();
        assert!(sql.contains("INSERT INTO detection_rule_metrics"));
        assert!(sql.contains("FROM (VALUES ("));
        assert!(sql.contains("::uuid"));
        assert!(sql.contains("::timestamptz"));
        assert!(sql.contains("::text[]"));
        assert!(sql.contains("::boolean"));
        assert!(sql.contains("INNER JOIN detection_rules dr ON dr.id = v.rule_id"));
        // 2 rows * 11 bound parameters = 22 placeholders (`$22` present, `$23` absent).
        assert!(sql.contains("$22"), "expected 22 bind placeholders in: {sql}");
        assert!(!sql.contains("$23"), "unexpected extra bind placeholder in: {sql}");
    }

    #[tokio::test]
    async fn paused_rule_retains_7d_history_across_incremental_ticks_and_checkpoint_until_unpaused()
    {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_pause_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_paused = Uuid::now_v7();
        let rule_other = Uuid::now_v7();

        commit_seg(
            &dir,
            "seg_pause_seed",
            vec![
                make_2004_record(
                    t0 - 2 * WINDOW_24H_MS,
                    1,
                    rule_paused,
                    "low",
                    "alice",
                    "host-a",
                    "10.0.0.1",
                    &["aws_cloudtrail"],
                ),
                make_2004_record(
                    t0 - 6 * WINDOW_1H_MS,
                    2,
                    rule_paused,
                    "high",
                    "bob",
                    "host-b",
                    "10.0.0.2",
                    &["okta"],
                ),
                make_2004_record(
                    t0 - 10 * 60_000,
                    3,
                    rule_paused,
                    "critical",
                    "carol",
                    "host-c",
                    "10.0.0.3",
                    &["okta"],
                ),
            ],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let ckpt_path = dir.join("tuning_rollup_pause.zbin");
        let mut state = TuningRollupState::new(TuningRollupConfig::default());

        // Tick 1: both rules active -> bootstrap populates 7d history for `rule_paused`.
        let (rows1, _) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_paused, rule_other],
            &[rule_paused, rule_other],
            t0,
        )
        .await
        .unwrap();
        let m1 = rows1.iter().find(|m| m.rule_id == rule_paused).unwrap();
        assert_eq!(m1.alert_count_1h, 1);
        assert_eq!(m1.alert_count_24h, 2);
        assert_eq!(m1.alert_count_7d, 3);
        assert_eq!(m1.unique_users, 3);

        // Tick 2 (+5m): `rule_paused` is PAUSED (omitted from `emit_rule_ids`, retained in `non_archived`).
        // Must NOT emit a metrics row for `rule_paused`, yet MUST retain its 7d history across checkpoint!
        let t1 = t0 + DEFAULT_BUCKET_MS;
        let (rows2, plan2) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_other],
            &[rule_paused, rule_other],
            t1,
        )
        .await
        .unwrap();
        assert!(matches!(plan2, TickPlan::IncrementalDelta { .. }));
        assert!(
            rows2.iter().all(|m| m.rule_id != rule_paused),
            "paused rule must not emit a detection_rule_metrics row"
        );
        assert_eq!(
            state.tracked_rule_count(),
            1,
            "paused rule must retain its 7-day rollup buckets in state"
        );

        let ckpt = state.to_checkpoint().unwrap();
        ckpt.save_atomic(&ckpt_path).unwrap();
        drop(state);

        // Tick 3 (+10m): process restarts and `rule_paused` is UNPAUSED.
        // IncrementalDelta scans ONLY [t1 - 90m, t2] — it CANNOT re-read the -2d or -6h buckets!
        let t2 = t0 + 2 * DEFAULT_BUCKET_MS;
        let mut restored =
            TuningRollupState::load_checkpoint(&ckpt_path, TuningRollupConfig::default(), t2)
                .unwrap();
        let (rows3, plan3) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut restored,
            &[rule_paused, rule_other],
            &[rule_paused, rule_other],
            t2,
        )
        .await
        .unwrap();
        assert!(matches!(plan3, TickPlan::IncrementalDelta { .. }));
        let m3 = rows3.iter().find(|m| m.rule_id == rule_paused).unwrap();
        assert_eq!(m3.alert_count_1h, 1);
        assert_eq!(
            m3.alert_count_24h, 2,
            "unpaused rule must retain historical -6h bucket across pause + checkpoint"
        );
        assert_eq!(
            m3.alert_count_7d, 3,
            "unpaused rule must retain historical -2d bucket across pause + checkpoint"
        );
        assert_eq!(m3.unique_users, 3);

        // Tick 4 (+15m): `rule_paused` is ARCHIVED (dropped from `retained_rule_ids`) -> MUST be evicted!
        let t3 = t0 + 3 * DEFAULT_BUCKET_MS;
        let _ = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut restored,
            &[rule_other],
            &[rule_other],
            t3,
        )
        .await
        .unwrap();
        assert_eq!(
            restored.tracked_rule_count(),
            0,
            "archived rule must be evicted from rollup state"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn entity_query_failure_preserves_cached_entities_and_commits_fresh_alert_counts() {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_ent_fb_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        let old_seg_recs = vec![make_2004_record(
            t0 - 3 * WINDOW_24H_MS,
            1,
            rule_id,
            "low",
            "alice",
            "host-a",
            "10.0.0.1",
            &["aws_cloudtrail"],
        )];
        commit_seg(&dir, "seg_old_3d", old_seg_recs.clone());
        commit_seg(
            &dir,
            "seg_recent",
            vec![make_2004_record(
                t0 - 10 * 60_000,
                2,
                rule_id,
                "high",
                "bob",
                "host-b",
                "10.0.0.2",
                &["okta"],
            )],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut state = TuningRollupState::new(TuningRollupConfig::default());

        // Tick 1: bootstrap populates exact counts AND cached distinct entities (`unique_users = 2`).
        let (rows1, _) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_id],
            &[rule_id],
            t0,
        )
        .await
        .unwrap();
        assert_eq!(rows1[0].alert_count_1h, 1);
        assert_eq!(rows1[0].alert_count_7d, 2);
        assert_eq!(rows1[0].unique_users, 2);

        // Save valid bytes of `seg_old_3d.seg` so we can simulate a transient historical
        // corruption outside the 90m incremental delta window (inside the 7d entity window!).
        let old_seg_path = dir.join("seg_old_3d.seg");
        let old_seg_backup = std::fs::read(&old_seg_path).unwrap();

        // Ingest a new healthy finding at t0 + 60s, then corrupt `seg_old_3d.seg` and reopen
        // `NanoOcsfBackend` so `seg_old_3d.seg` is quarantined in the 7d window (but outside 90m delta).
        let t1 = t0 + 3 * DEFAULT_BUCKET_MS; // +15m: entity refresh cooldown elapsed
        commit_seg(
            &dir,
            "seg_delta_t1",
            vec![make_2004_record(
                t0 + 60_000,
                3,
                rule_id,
                "critical",
                "carol",
                "host-c",
                "10.0.0.3",
                &["sysmon"],
            )],
        );
        std::fs::write(&old_seg_path, b"transient-corrupt-3d-segment").unwrap();
        let nano_degraded = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        // Tick 2 (+15m): delta buckets succeed (90m window is healthy), 7d entity query fails
        // on corrupt `seg_old_3d.seg` -> MUST still succeed, advance watermark, publish fresh
        // alert counts (`1h=2, 7d=3`), and preserve cached `unique_users=2`!
        let (rows2, plan2) = AppState::collect_nano_tuning_metrics_tick(
            &nano_degraded,
            &mut state,
            &[rule_id],
            &[rule_id],
            t1,
        )
        .await
        .expect("7d entity query failure must degrade gracefully instead of stalling fresh alert counts");
        assert!(matches!(plan2, TickPlan::IncrementalDelta { .. }));
        assert_eq!(state.watermark_ms(), Some(t1));
        assert_eq!(rows2[0].alert_count_1h, 2);
        assert_eq!(rows2[0].alert_count_7d, 3);
        assert_eq!(
            rows2[0].unique_users, 2,
            "cached unique entity counts must be preserved on transient entity query failure"
        );
        assert_eq!(rows2[0].unique_hosts, 2);
        assert_eq!(rows2[0].unique_ips, 2);

        // Restore `seg_old_3d.seg` and run Tick 3 (+5m later, < 15m cooldown):
        // because Tick 2 did NOT advance `refreshed_at_ms` and kept `entities_dirty = true`,
        // Tick 3 immediately retries and updates `unique_users` to 3!
        std::fs::write(&old_seg_path, &old_seg_backup).unwrap();
        let nano_healed = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let t2 = t1 + DEFAULT_BUCKET_MS;
        let (rows3, _) = AppState::collect_nano_tuning_metrics_tick(
            &nano_healed,
            &mut state,
            &[rule_id],
            &[rule_id],
            t2,
        )
        .await
        .unwrap();
        assert_eq!(rows3[0].alert_count_7d, 3);
        assert_eq!(
            rows3[0].unique_users, 3,
            "healed 7d entity query must retry immediately on the next tick"
        );
        assert_eq!(rows3[0].unique_hosts, 3);
        assert_eq!(rows3[0].unique_ips, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn periodic_6h_reconcile_fallback_keeps_metrics_flowing_across_old_corrupt_segment() {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_6h_fb_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        commit_seg(
            &dir,
            "seg_old_3d",
            vec![make_2004_record(
                t0 - 3 * WINDOW_24H_MS,
                1,
                rule_id,
                "low",
                "alice",
                "host-a",
                "10.0.0.1",
                &["aws_cloudtrail"],
            )],
        );
        commit_seg(
            &dir,
            "seg_recent_t0",
            vec![make_2004_record(
                t0 - 10 * 60_000,
                2,
                rule_id,
                "high",
                "bob",
                "host-b",
                "10.0.0.2",
                &["okta"],
            )],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut state = TuningRollupState::new(TuningRollupConfig::default());

        // Tick 1 (t0): cold bootstrap populates state + last_full_reconcile_ms = t0.
        let (rows1, plan1) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_id],
            &[rule_id],
            t0,
        )
        .await
        .unwrap();
        assert!(plan1.is_full_bootstrap());
        assert_eq!(rows1[0].alert_count_7d, 2);
        assert_eq!(rows1[0].unique_users, 2);
        assert_eq!(state.last_full_reconcile_ms(), Some(t0));

        // Corrupt the 3-day-old segment on disk (preserving valid bytes for later heal).
        let old_seg_path = dir.join("seg_old_3d.seg");
        let old_seg_backup = std::fs::read(&old_seg_path).unwrap();
        std::fs::write(&old_seg_path, b"corrupt-3d-segment").unwrap();

        // Confirm cold start (watermark == None) STILL fails closed against the corrupt store.
        let nano_degraded = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut cold_state = TuningRollupState::new(TuningRollupConfig::default());
        assert!(
            AppState::collect_nano_tuning_metrics_tick(
                &nano_degraded,
                &mut cold_state,
                &[rule_id],
                &[rule_id],
                t0,
            )
            .await
            .is_err(),
            "cold start with no watermark must still fail closed"
        );

        // Advance to +5h45 with a fresh finding (`carol`): incremental delta succeeds.
        let t_5h45 = t0 + 5 * WINDOW_1H_MS + 45 * 60_000;
        commit_seg(
            &dir,
            "seg_5h45",
            vec![make_2004_record(
                t_5h45 - 5 * 60_000,
                3,
                rule_id,
                "medium",
                "carol",
                "host-c",
                "10.0.0.3",
                &["sysmon"],
            )],
        );
        let nano_degraded = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let (rows_5h45, plan_5h45) = AppState::collect_nano_tuning_metrics_tick(
            &nano_degraded,
            &mut state,
            &[rule_id],
            &[rule_id],
            t_5h45,
        )
        .await
        .unwrap();
        assert!(matches!(plan_5h45, TickPlan::IncrementalDelta { .. }));
        assert_eq!(rows_5h45[0].alert_count_1h, 1);
        assert_eq!(rows_5h45[0].alert_count_24h, 2);
        assert_eq!(rows_5h45[0].alert_count_7d, 3);

        // Advance past 6h periodic reconcile (+6h05) with a fresh finding (`dave`):
        // `plan_tick` schedules FullBootstrap, which fails on corrupt `seg_old_3d.seg` ->
        // MUST fall back cleanly to IncrementalDelta, defer reconcile retry by 1h, and publish fresh counts!
        let t_6h05 = t0 + 6 * WINDOW_1H_MS + 5 * 60_000;
        assert!(
            state.plan_tick(t_6h05).is_full_bootstrap(),
            "periodic 6h reconcile should be due at +6h05"
        );
        commit_seg(
            &dir,
            "seg_6h05",
            vec![make_2004_record(
                t_6h05 - 2 * 60_000,
                4,
                rule_id,
                "critical",
                "dave",
                "host-d",
                "10.0.0.4",
                &["sysmon"],
            )],
        );
        let nano_degraded = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let (rows_6h05, plan_6h05) = AppState::collect_nano_tuning_metrics_tick(
            &nano_degraded,
            &mut state,
            &[rule_id],
            &[rule_id],
            t_6h05,
        )
        .await
        .expect("periodic 6h reconcile failure must fall back to incremental delta");
        assert!(
            matches!(plan_6h05, TickPlan::IncrementalDelta { .. }),
            "6h reconcile fallback must execute IncrementalDelta, got {plan_6h05:?}"
        );
        assert_eq!(state.watermark_ms(), Some(t_6h05));
        assert_eq!(
            state.last_full_reconcile_ms(),
            Some(t0),
            "deferred reconcile must not falsely advance last_full_reconcile_ms"
        );
        assert_eq!(rows_6h05[0].alert_count_1h, 2);
        assert_eq!(rows_6h05[0].alert_count_24h, 3);
        assert_eq!(rows_6h05[0].alert_count_7d, 4);
        assert_eq!(rows_6h05[0].unique_users, 2, "cached entity count preserved");

        // At +6h10 (within 1h retry backoff), `plan_tick` stays IncrementalDelta without hammering 7d.
        let t_6h10 = t_6h05 + DEFAULT_BUCKET_MS;
        assert!(
            matches!(state.plan_tick(t_6h10), TickPlan::IncrementalDelta { .. }),
            "reconcile retry must be deferred for 1h after fallback"
        );

        // Heal `seg_old_3d.seg` and advance +1h (`t_7h05`): reconcile retries and succeeds!
        std::fs::write(&old_seg_path, &old_seg_backup).unwrap();
        let nano_healed = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let t_7h05 = t_6h05 + WINDOW_1H_MS;
        assert!(
            state.plan_tick(t_7h05).is_full_bootstrap(),
            "periodic reconcile must retry once 1h backoff elapses"
        );
        let (rows_7h05, plan_7h05) = AppState::collect_nano_tuning_metrics_tick(
            &nano_healed,
            &mut state,
            &[rule_id],
            &[rule_id],
            t_7h05,
        )
        .await
        .unwrap();
        assert!(plan_7h05.is_full_bootstrap());
        assert_eq!(state.last_full_reconcile_ms(), Some(t_7h05));
        assert_eq!(rows_7h05[0].alert_count_7d, 4);
        assert_eq!(rows_7h05[0].unique_users, 4, "alice, bob, carol, dave");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn off_boundary_straddle_query_failure_falls_back_to_whole_bucket_instead_of_stalling_tick()
    {
        let dir = std::env::temp_dir().join(format!("nano_api_tuning_straddle_fb_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let t0 = (chrono::Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let t1 = t0 + DEFAULT_BUCKET_MS + 137_000; // +5m + 137s (off-boundary!)
        let b_24h = (t0 - WINDOW_24H_MS) + DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        // Place two findings inside the 24h straddling bucket `b_24h` spanning across
        // `cutoff_24h = b_24h + 137s` (`b_24h + 60s` and `b_24h + 200s`) so the segment
        // overlaps `[b_24h + 137s, b_24h + 299.999s]`, plus a recent finding at `t0 - 10m`.
        commit_seg(
            &dir,
            "seg_24h_straddle",
            vec![
                make_2004_record(
                    b_24h + 60_000,
                    1,
                    rule_id,
                    "medium",
                    "alice",
                    "host-a",
                    "10.0.0.1",
                    &["okta"],
                ),
                make_2004_record(
                    b_24h + 200_000,
                    11,
                    rule_id,
                    "medium",
                    "alice2",
                    "host-a2",
                    "10.0.0.11",
                    &["okta"],
                ),
            ],
        );
        commit_seg(
            &dir,
            "seg_recent",
            vec![make_2004_record(
                t0 - 10 * 60_000,
                2,
                rule_id,
                "high",
                "bob",
                "host-b",
                "10.0.0.2",
                &["okta"],
            )],
        );

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut state = TuningRollupState::new(TuningRollupConfig::default());

        // Tick 1 (aligned t0): bootstrap populates `b_24h` (2 findings) and `t0 - 10m` (1 finding).
        let (rows1, _) = AppState::collect_nano_tuning_metrics_tick(
            &nano,
            &mut state,
            &[rule_id],
            &[rule_id],
            t0,
        )
        .await
        .unwrap();
        assert_eq!(rows1[0].alert_count_1h, 1);
        assert_eq!(rows1[0].alert_count_24h, 3);
        assert_eq!(rows1[0].alert_count_7d, 3);

        // Corrupt `seg_24h_straddle.seg` (outside the 90m delta window, but intersected by
        // the off-boundary 24h straddle query at `t1 = t0 + 5m + 137s`), and ingest a fresh
        // finding at `t0 + 60s`.
        commit_seg(
            &dir,
            "seg_delta_t1",
            vec![make_2004_record(
                t0 + 60_000,
                3,
                rule_id,
                "critical",
                "carol",
                "host-c",
                "10.0.0.3",
                &["sysmon"],
            )],
        );
        std::fs::write(dir.join("seg_24h_straddle.seg"), b"corrupt-24h-straddle").unwrap();
        let nano_degraded = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        // Sanity-check that `t1` triggers the 24h straddle query over `b_24h` AND that
        // the straddle query genuinely errors on corrupt `seg_24h_straddle.seg`.
        let expected_straddles = state.straddle_queries(t1);
        let sq_24h = expected_straddles
            .iter()
            .find(|sq| sq.bucket_start_ms == b_24h)
            .expect("expected off-boundary 24h straddle query over b_24h");
        assert!(
            nano_degraded
                .aggregate_tuning_signal_window_totals(sq_24h.start_ms, sq_24h.end_ms)
                .await
                .is_err(),
            "straddle query over corrupt overlapping segment must return Err"
        );

        // Tick 2 (off-boundary `t1`): straddle query fails on corrupt `seg_24h_straddle.seg`,
        // MUST fall back cleanly to counting whole bucket `b_24h` (2 findings + 2 recent = 4)
        // instead of stalling the tick or inserting an empty override (which would yield 2)!
        let (rows2, plan2) = AppState::collect_nano_tuning_metrics_tick(
            &nano_degraded,
            &mut state,
            &[rule_id],
            &[rule_id],
            t1,
        )
        .await
        .expect("straddle cutoff query failure must fall back to whole 5-minute bucket");
        assert!(matches!(plan2, TickPlan::IncrementalDelta { .. }));
        assert_eq!(state.watermark_ms(), Some(t1));
        assert_eq!(rows2[0].alert_count_1h, 2);
        assert_eq!(
            rows2[0].alert_count_24h, 4,
            "omitting failed straddle override must include whole 5m bucket b_24h (2+2=4, <=5m skew) instead of stalling or dropping to 2"
        );
        assert_eq!(rows2[0].alert_count_7d, 4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// NAN-4940: register the first-party catalogs on a first boot and reconcile
/// them on an upgrade (see `nanosiem_core::content_catalog_defaults`). Only
/// called from the egress schedulers, which air-gapped installs never start.
/// Never fatal: on a database error it returns `false` and the caller retries
/// on its next poll.
pub(crate) async fn reconcile_first_party_catalogs(state: &AppState) -> bool {
    use nanosiem_core::content_catalog_defaults::{
        ensure_first_party_catalogs, CatalogPlan, FirstPartyCatalog,
    };
    let profile = match nanosiem_core::schema::active_profile_from_env() {
        Ok(profile) => profile.id(),
        Err(error) => {
            // Boot fails fast on a bad profile; never guess a content channel.
            tracing::warn!(%error, "First-party content catalog reconcile skipped: schema profile unresolved");
            return true;
        }
    };
    match ensure_first_party_catalogs(&state.pool, profile).await {
        Ok(outcomes) => {
            for outcome in &outcomes {
                if !outcome.changed() {
                    tracing::debug!(catalog = %outcome.catalog.url(), plan = ?outcome.plan, "First-party content catalog unchanged");
                    continue;
                }
                let created = matches!(outcome.plan, CatalogPlan::Create { .. });
                let parsers = outcome.catalog == FirstPartyCatalog::Parsers.spec();
                let (source, action, resource) = match (parsers, created) {
                    (true, true) => (
                        AuditSource::ParserRepo,
                        PARSER_REPO_CREATED,
                        "parser_repository",
                    ),
                    (true, false) => (
                        AuditSource::ParserRepo,
                        PARSER_REPO_UPDATED,
                        "parser_repository",
                    ),
                    (false, true) => (AuditSource::RuleRepo, RULE_REPO_CREATED, "rule_repository"),
                    (false, false) => (AuditSource::RuleRepo, RULE_REPO_UPDATED, "rule_repository"),
                };
                tracing::info!(
                    catalog = %outcome.catalog.url(),
                    repository_id = ?outcome.repository_id,
                    plan = ?outcome.plan,
                    "First-party content catalog reconciled"
                );
                state.emit_audit(
                    AuditEvent::builder(source, action)
                        .resource(resource, outcome.repository_id, Some(outcome.name.clone()))
                        .details(outcome.audit_details())
                        .build(),
                );
            }
            true
        }
        Err(error) => {
            tracing::warn!(%error, "First-party content catalog reconcile failed; retrying on the next poll");
            false
        }
    }
}

/// Audit record for one scheduled (system-initiated) repository sync.
fn scheduled_sync_audit(
    source: AuditSource,
    action: &str,
    resource: &str,
    id: uuid::Uuid,
    name: &str,
    branch: &str,
    outcome: Result<serde_json::Value, String>,
) -> AuditEvent {
    let success = outcome.is_ok();
    let mut details = serde_json::json!({"scheduled": true, "branch": branch});
    match outcome {
        Ok(summary) => details["summary"] = summary,
        Err(error) => details["error"] = error.into(),
    }
    AuditEvent::builder(source, action)
        .resource(resource, Some(id), Some(name.to_owned()))
        .success(success)
        .details(details)
        .build()
}

/// Repo auto-sync poll interval from its env override (default 15 minutes).
///
/// NAN-3405: clamped to at least one second. `tokio::time::interval(0)`
/// panics, and the jobs binary supervises leader schedulers as loops, so an
/// operator setting `*_REPO_SYNC_INTERVAL_SECS=0` turned into an exit-70
/// crash loop.
///
/// NAN-4940: the default poll is 15 minutes (was 12 hours). A poll only
/// selects repositories past their own `sync_interval_hours`, so it costs one
/// PostgreSQL query; the old 12-hour poll capped every repository at twice a
/// day whatever its interval said, so the hourly first-party catalogs could
/// not stay current.
fn repo_sync_interval_secs(raw: Option<&str>) -> u64 {
    poll_interval_secs(raw, 900)
}

/// NAN-4946: delay before the first marketplace sync. Defaults to 60 s (was a
/// hard-coded 30 minutes); zero is allowed (sync at once).
pub(crate) fn marketplace_initial_delay_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(60)
}

/// Decide whether a rule's case-permission/playbook metadata must be forwarded
/// to [`CaseGroupingHook::group_alert`].
///
/// Crucially, even **public** rules with no `case_assigned_group` must forward
/// [`AlertCasePermissions`] whenever `playbook_selector_mode != "none"` or
/// `playbook_id.is_some()` so SOAR playbooks execute on Tier-0 / Tier-1
/// nanostore alerts.
pub(crate) fn resolve_alert_case_permissions_for_rule(
    case_visibility: &str,
    case_assigned_group: Option<uuid::Uuid>,
    playbook_selector_mode: &str,
    playbook_id: Option<uuid::Uuid>,
) -> Option<nanosiem_core::extensions::AlertCasePermissions> {
    let visibility = if case_visibility.trim().is_empty() {
        "public"
    } else {
        case_visibility.trim()
    };
    let selector = if playbook_selector_mode.trim().is_empty() {
        "none"
    } else {
        playbook_selector_mode.trim()
    };
    let has_non_default_visibility =
        !visibility.eq_ignore_ascii_case("public") || case_assigned_group.is_some();
    let has_playbook = !selector.eq_ignore_ascii_case("none") || playbook_id.is_some();
    if !has_non_default_visibility && !has_playbook {
        return None;
    }
    Some(nanosiem_core::extensions::AlertCasePermissions {
        visibility: visibility.to_string(),
        group_ids: case_assigned_group.map(|g| vec![g]),
        assigned_group: case_assigned_group,
        playbook_selector_mode: selector.to_string(),
        playbook_id,
    })
}

/// The one way the API wires cases into a detection path (scheduled rules,
/// `SignalProcessor`, `NanoSignalProcessor`).
///
/// Every write to `cases` goes through the live license check: normal grouping
/// through [`LicensedCaseGroupingHook`](crate::license_admission::LicensedCaseGroupingHook),
/// and storm overflow through the gated store that same hook hands the breaker.
#[cfg(feature = "enterprise")]
pub(crate) fn licensed_case_grouping_hook(
    cases: Arc<dyn nanosiem_core::extensions::CaseGroupingHook>,
    license_status: Arc<tokio::sync::RwLock<nanosiem_core::license::LicenseStatus>>,
    breaker: nanosiem_rules::detection::CaseStormBreaker,
    pool: sqlx::PgPool,
    source: &'static str,
) -> Arc<dyn nanosiem_core::extensions::CaseGroupingHook> {
    let licensed = PlaybookThreadingCaseGroupingHook::new(
        Arc::new(crate::license_admission::LicensedCaseGroupingHook::new(
            cases,
            license_status,
        )),
        pool.clone(),
    );
    Arc::new(
        nanosiem_rules::detection::StormBreakerCaseGroupingHook::new(Arc::new(licensed), breaker)
            .with_system_health(nanosiem_core::system_health::SystemHealthRepository::new(pool))
            .with_source(source),
    )
}

/// Decorator around [`CaseGroupingHook`] that hydrates missing [`AlertCasePermissions`]
/// (including `playbook_selector_mode` and `playbook_id`) from PostgreSQL
/// `detection_rules` when an upstream caller passes `permissions = None` (e.g.
/// `NanoSignalProcessor` firing alerts for public rules with attached SOAR playbooks).
#[cfg(feature = "enterprise")]
pub(crate) struct PlaybookThreadingCaseGroupingHook {
    inner: Arc<dyn nanosiem_core::extensions::CaseGroupingHook>,
    pool: sqlx::PgPool,
}

#[cfg(feature = "enterprise")]
impl PlaybookThreadingCaseGroupingHook {
    pub(crate) fn new(
        inner: Arc<dyn nanosiem_core::extensions::CaseGroupingHook>,
        pool: sqlx::PgPool,
    ) -> Self {
        Self { inner, pool }
    }
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_core::extensions::CaseGroupingHook for PlaybookThreadingCaseGroupingHook {
    async fn group_alert(
        &self,
        alert: &nanosiem_core::models::Alert,
        rule_name: Option<&str>,
        permissions: Option<nanosiem_core::extensions::AlertCasePermissions>,
    ) -> Result<
        Option<nanosiem_core::extensions::AlertGrouped>,
        nanosiem_core::extensions::ExtensionError,
    > {
        let effective_permissions = match permissions {
            Some(existing) => Some(existing),
            None => {
                if let Some(rule_id) = alert.rule_id {
                    match sqlx::query_as::<_, (String, Option<uuid::Uuid>, String, Option<uuid::Uuid>)>(
                        "SELECT COALESCE(case_visibility, 'public'), \
                                case_assigned_group, \
                                COALESCE(playbook_selector_mode, 'none'), \
                                playbook_id \
                         FROM detection_rules WHERE id = $1",
                    )
                    .bind(rule_id)
                    .fetch_optional(&self.pool)
                    .await
                    {
                        Ok(Some((vis, group, mode, pb_id))) => {
                            resolve_alert_case_permissions_for_rule(&vis, group, &mode, pb_id)
                        }
                        Ok(None) => None,
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                %rule_id,
                                "Failed to hydrate rule playbook/case permissions for alert grouping"
                            );
                            None
                        }
                    }
                } else {
                    None
                }
            }
        };

        self.inner
            .group_alert(alert, rule_name, effective_permissions)
            .await
    }

    fn storm_rollup_store(
        &self,
    ) -> Option<Arc<dyn nanosiem_core::extensions::StormRollupStore>> {
        self.inner.storm_rollup_store()
    }
}

/// Evaluate a single metric monitor against `nanostore`'s native `OtelStore` strictly
/// scoped to `tenant_id` (`NAN-6063` / `W10-P0-2`, zero ClickHouse calls).
///
/// Uses the full lifecycle series cap (`MONITOR_LIFECYCLE_SERIES_CAP`, matching ClickHouse's
/// `LIMIT 100000`) — NEVER the 100-row UI preview sample — and delegates to `nanosiem-search`
/// in Multi-VM topologies where `jobs` has `NANO_OTEL_REMOTE_SYNC=false`.
pub(crate) async fn evaluate_metric_monitor_nano_for_tenant(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    monitor: &nanosiem_core::observability::MetricMonitor,
    now: chrono::DateTime<chrono::Utc>,
    tenant_id: &str,
) -> anyhow::Result<Vec<(String, Option<f64>)>> {
    let (_summary, rows) = if let Some((base_url, token)) =
        crate::handlers::observability_search_proxy::resolve_otel_search_proxy(nano)
    {
        crate::handlers::observability_search_proxy::proxy_evaluate_metric_monitor(
            &base_url,
            &token,
            Some(tenant_id),
            monitor.clone(),
            now,
            true,
        )
        .await?
    } else {
        nano.otel_evaluate_metric_monitor_lifecycle_for_tenant(Some(tenant_id), monitor, now)
            .await
            .map_err(|e| anyhow::anyhow!("nanostore metric query failed: {e}"))?
    };
    // Map the single synthetic `(series_key="", no_data=true)` placeholder returned on
    // empty series back to `Vec::new()` so `apply_evaluation` records the monitor-level
    // no-data state cleanly for both grouped and ungrouped monitors.
    if rows.len() == 1 && rows[0].series_key.is_empty() && rows[0].no_data {
        Ok(Vec::new())
    } else {
        Ok(rows
            .into_iter()
            .map(|r| (r.series_key, if r.no_data { None } else { r.value }))
            .collect())
    }
}

/// Emit a single OCSF 1.10.0 `metadata.log_source = "synthetics"` probe result event to
/// `nanostore` `/ingest`, logging non-2xx rejections and transport failures at `warn!`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_nano_synthetic_probe_event(
    ingest_http: &reqwest::Client,
    ingest_base: &str,
    ingest_token: Option<&str>,
    internal_token: Option<&str>,
    check: &nanosiem_core::observability::SyntheticCheck,
    status_code: u16,
    success: bool,
    latency_ms: f64,
    err_msg: &str,
    ts_ms: i64,
) -> Result<(), String> {
    let event = serde_json::json!({
        "class_uid": 4002,
        "category_uid": 4,
        "activity_id": 1,
        "type_uid": 400201,
        "severity_id": if success { 1 } else { 4 },
        "status_id": if success { 1 } else { 2 },
        "time": ts_ms,
        "duration": latency_ms.round() as i64,
        "source_type": "synthetics",
        "metadata": {
            "version": "1.10.0",
            "log_source": "synthetics",
            "product": {
                "name": "NanoSIEM",
                "vendor_name": "NanoSIEM",
            }
        },
        "message": if success {
            format!("Synthetic check '{}' succeeded (HTTP {}) in {:.1}ms", check.name, status_code, latency_ms)
        } else {
            format!("Synthetic check '{}' failed (HTTP {}): {}", check.name, status_code, err_msg)
        },
        "unmapped": {
            "synthetic_check_id": check.id.to_string(),
            "check_name": check.name,
            "target_url": check.target_url,
            "expected_status": check.expected_status,
            "status_code": status_code,
            "success": success,
            "latency_ms": latency_ms,
            "error": err_msg,
        }
    });
    // R2 bug 4: NanoStore ingest has no `/ingest/ocsf` route; post to `/ingest` as trusted internal OCSF.
    let ingest_url = format!("{}/ingest", ingest_base.trim_end_matches('/'));
    let mut req = ingest_http
        .post(&ingest_url)
        .header("X-Source-Type", "synthetics")
        .json(&[&event]);
    if let Some(tok) = ingest_token {
        req = req.header("X-Nano-Ingest-Token", tok);
    }
    if let Some(tok) = internal_token {
        req = req.header(
            crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
            tok,
        );
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                Ok(())
            } else {
                let body = resp.text().await.unwrap_or_default();
                let preview: String = body.chars().take(512).collect();
                tracing::warn!(
                    check = %check.id,
                    status = status.as_u16(),
                    body = %preview,
                    "Nanostore synthetic probe event rejected by ingest"
                );
                Err(format!("HTTP {}: {}", status.as_u16(), preview))
            }
        }
        Err(e) => {
            tracing::warn!(
                check = %check.id,
                error = %e,
                "Nanostore synthetic probe event emit failed"
            );
            Err(e.to_string())
        }
    }
}

/// Whether a normalized `source_type` represents platform-generated internal telemetry
/// (`class_uid=2004` findings/signals, SIEM audit logs, or synthetic probe events) that must be
/// excluded from billable customer `daily_usage` metering (matching ClickHouse `ingest_volume_1h`
/// `platform = 1` exclusion).
fn is_platform_internal_usage_source_type(source_type: &str) -> bool {
    matches!(
        source_type.trim().to_ascii_lowercase().as_str(),
        "audit" | "siem_audit" | "nano_audit" | "findings" | "signals" | "synthetics"
    )
}

/// Compute billable `(row_count, raw_wire_bytes)` for one segment metadata summary, excluding
/// platform-generated segments (`class_uid == 2004`, `audit`, `findings`, `signals`, `synthetics`)
/// and proportionally subtracting platform rows if a compacted segment mixes customer + platform
/// sources.
fn billable_segment_volume(
    class_uid: u32,
    row_count: u64,
    raw_wire_bytes: u64,
    bytes: u64,
    source_type_ids: &[u16],
    source_type_names: &std::collections::BTreeMap<u16, String>,
    source_type_counts: &std::collections::BTreeMap<u16, u64>,
) -> Option<(u64, u64)> {
    const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
    if class_uid == OCSF_CLASS_DETECTION_FINDING {
        return None;
    }
    let wire_bytes = if raw_wire_bytes > 0 {
        raw_wire_bytes
    } else {
        bytes
    };
    if row_count == 0 && wire_bytes == 0 {
        return None;
    }

    let mut platform_ids: std::collections::HashSet<u16> = source_type_names
        .iter()
        .filter(|(_, name)| is_platform_internal_usage_source_type(name))
        .map(|(&id, _)| id)
        .collect();
    // Fallback when a segment only carries numeric `source_type_ids` without a name map.
    if source_type_names.is_empty() && !source_type_ids.is_empty() {
        for reserved in ["audit", "siem_audit", "nano_audit", "findings", "signals", "synthetics"] {
            let rid = nano_spool::ingest::deterministic_source_type_id(reserved);
            if source_type_ids.contains(&rid) {
                platform_ids.insert(rid);
            }
        }
    }

    if platform_ids.is_empty() {
        return Some((row_count, wire_bytes));
    }

    // If every source type present in this segment is platform-internal, exclude 100%.
    let all_platform = if !source_type_names.is_empty() {
        source_type_names.keys().all(|id| platform_ids.contains(id))
    } else {
        !source_type_ids.is_empty() && source_type_ids.iter().all(|id| platform_ids.contains(id))
    };
    if all_platform {
        return None;
    }

    // Mixed compacted segment: subtract platform rows proportionally when per-source counts exist.
    if !source_type_counts.is_empty() && row_count > 0 {
        let platform_rows: u64 = source_type_counts
            .iter()
            .filter(|(id, _)| platform_ids.contains(id))
            .map(|(_, &c)| c)
            .sum();
        if platform_rows >= row_count {
            return None;
        }
        let billable_rows = row_count.saturating_sub(platform_rows);
        let billable_bytes = ((wire_bytes as u128).saturating_mul(billable_rows as u128)
            / (row_count as u128)) as u64;
        return Some((billable_rows, billable_bytes));
    }

    Some((row_count, wire_bytes))
}

/// Tenant-scoped billable segment volume entry collected from [`NanoMetadataSnapshot`]
/// without dropping `tenant_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsageSegmentEntry {
    pub tenant_id: String,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub row_count: u64,
    pub raw_wire_bytes: u64,
}

impl From<(i64, i64, u64, u64)> for UsageSegmentEntry {
    fn from((min_event_time_ms, max_event_time_ms, row_count, raw_wire_bytes): (i64, i64, u64, u64)) -> Self {
        Self {
            tenant_id: "default".to_string(),
            min_event_time_ms,
            max_event_time_ms,
            row_count,
            raw_wire_bytes,
        }
    }
}

fn resolve_segment_tenant_id(primary: Option<&str>, tenant_ids: &[String]) -> String {
    if let Some(t) = primary.map(str::trim).filter(|s| !s.is_empty()) {
        if t != "default" || tenant_ids.is_empty() {
            return t.to_string();
        }
    }
    tenant_ids
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

/// Collect deduplicated billable [`UsageSegmentEntry`] records (preserving `tenant_id`)
/// across hot and cold segments for `daily_usage` metering using metadata-only catalog
/// projections (`W10-P1-7`: ZERO `.seg` footer HTTP `Range` reads).
///
/// Deduplicates hot + cold segments by `segment_id` so overlapping tiered segments before hot
/// eviction are NEVER double-counted (`GREATEST` latch), excludes platform-generated segments
/// (`class_uid=2004`, `audit`, `findings`, `signals`, `synthetics`), and returns metadata snapshot
/// errors instead of silently swallowing them.
fn collect_usage_segment_entries(
    nano: &nanosiem_search::NanoOcsfBackend,
) -> anyhow::Result<Vec<UsageSegmentEntry>> {
    let meta_snap = nano.metadata_snapshot()?;
    Ok(collect_usage_segment_entries_from_snapshot(&meta_snap))
}

fn collect_usage_segment_entries_from_snapshot(
    meta_snap: &nanosiem_search::nano_ocsf::backend::NanoMetadataSnapshot,
) -> Vec<UsageSegmentEntry> {
    let mut seen_segment_ids: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(meta_snap.hot_segments.len());
    let mut out =
        Vec::with_capacity(meta_snap.hot_segments.len() + meta_snap.cold_segments.len());

    for seg in &meta_snap.hot_segments {
        if !seen_segment_ids.insert(seg.segment_id.as_str()) {
            continue;
        }
        if let Some((rows, bytes)) = billable_segment_volume(
            seg.class_uid,
            seg.row_count,
            seg.raw_wire_bytes,
            seg.bytes,
            &seg.source_type_ids,
            &seg.source_type_names,
            &seg.source_type_counts,
        ) {
            let tenant_id = resolve_segment_tenant_id(Some(&seg.tenant_id), &seg.tenant_ids);
            out.push(UsageSegmentEntry {
                tenant_id,
                min_event_time_ms: seg.min_event_time_ms,
                max_event_time_ms: seg.max_event_time_ms,
                row_count: rows,
                raw_wire_bytes: bytes,
            });
        }
    }

    for cold in &meta_snap.cold_segments {
        // Deduplicate by `segment_id`: a segment tiered to cold before hot eviction must count once!
        if !seen_segment_ids.insert(cold.segment_id.as_str()) {
            continue;
        }
        if let Some((rows, bytes)) = billable_segment_volume(
            cold.class_uid,
            cold.row_count,
            cold.raw_wire_bytes,
            cold.bytes,
            &cold.source_type_ids,
            &cold.source_type_names,
            &cold.source_type_counts,
        ) {
            let tenant_id = resolve_segment_tenant_id(None, &cold.tenant_ids);
            out.push(UsageSegmentEntry {
                tenant_id,
                min_event_time_ms: cold.min_event_time_ms,
                max_event_time_ms: cold.max_event_time_ms,
                row_count: rows,
                raw_wire_bytes: bytes,
            });
        }
    }

    out
}

/// Fallible variant of [`aggregate_nano_daily_usage`] surfacing `metadata_snapshot()` errors so
/// `start_usage_meter` logs and retries instead of silently swallowing catalog failures.
pub(crate) fn aggregate_nano_daily_usage_result(
    nano: &nanosiem_search::NanoOcsfBackend,
    from: chrono::NaiveDate,
    to: chrono::NaiveDate,
) -> anyhow::Result<Vec<nanosiem_core::log_telemetry::DailyIngestTotal>> {
    let entries = collect_usage_segment_entries(nano)?;
    Ok(aggregate_nano_daily_usage_entries(entries, from, to))
}

/// Aggregate per-UTC-day customer ingest volume (`events` and `raw_wire_bytes`)
/// natively from a live [`nanosiem_search::NanoOcsfBackend`] snapshot (deduplicated hot + cold
/// billable customer segments) over `[from, to]` inclusive for PostgreSQL `daily_usage` metering.
///
/// Multi-day and historical cold segments are split proportionally across their
/// exact UTC day millisecond overlaps (`[min_event_time_ms, max_event_time_ms]`)
/// with exact integer row/byte conservation instead of dumping 100% of a segment's
/// volume onto `max_event_time_ms`'s UTC day (`NEW-P2-3`).
pub(crate) fn aggregate_nano_daily_usage(
    nano: &nanosiem_search::NanoOcsfBackend,
    from: chrono::NaiveDate,
    to: chrono::NaiveDate,
) -> Vec<nanosiem_core::log_telemetry::DailyIngestTotal> {
    match aggregate_nano_daily_usage_result(nano, from, to) {
        Ok(totals) => totals,
        Err(error) => {
            tracing::warn!(%error, "Nanostore daily usage metadata snapshot failed");
            Vec::new()
        }
    }
}

fn accumulate_usage_entry_into_days(
    entry: &UsageSegmentEntry,
    from: chrono::NaiveDate,
    to: chrono::NaiveDate,
    per_day: &mut std::collections::BTreeMap<chrono::NaiveDate, (u64, u64)>,
) {
    const MS_PER_DAY: i64 = 86_400_000;

    if entry.row_count == 0 && entry.raw_wire_bytes == 0 {
        return;
    }
    let eff_min = entry.min_event_time_ms.min(entry.max_event_time_ms);
    let eff_max = entry.min_event_time_ms.max(entry.max_event_time_ms);
    let (Some(min_dt), Some(max_dt)) = (
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(eff_min),
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis(eff_max),
    ) else {
        return;
    };
    let min_day = min_dt.date_naive();
    let max_day = max_dt.date_naive();
    if max_day < from || min_day > to {
        return;
    }

    if min_day == max_day {
        let bucket = per_day.entry(min_day).or_insert((0, 0));
        bucket.0 = bucket.0.saturating_add(entry.row_count);
        bucket.1 = bucket.1.saturating_add(entry.raw_wire_bytes);
        return;
    }

    // Telescoping cumulative-floor difference across the exact inclusive millisecond span
    // `[eff_min, eff_max]`: guarantees exact total row/byte conservation across all covered
    // UTC days in O(|window_days|) without ever iterating outside `[from, to]`.
    let total_span_ms = (i128::from(eff_max) - i128::from(eff_min) + 1).max(1) as u128;
    let iter_start = min_day.max(from);
    let iter_end = max_day.min(to);
    for day in iter_start.iter_days().take_while(|d| *d <= iter_end) {
        let Some(day_start_naive) = day.and_hms_opt(0, 0, 0) else {
            continue;
        };
        let day_start_ms = day_start_naive.and_utc().timestamp_millis();
        let day_end_ms = day_start_ms.saturating_add(MS_PER_DAY - 1);
        let ov_start = eff_min.max(day_start_ms);
        let ov_end = eff_max.min(day_end_ms);
        if ov_start > ov_end {
            continue;
        }
        let cum_prev_ms = (i128::from(ov_start) - i128::from(eff_min)).max(0) as u128;
        let cum_end_ms = (i128::from(ov_end) - i128::from(eff_min) + 1).max(0) as u128;
        let day_rows = (((entry.row_count as u128).saturating_mul(cum_end_ms) / total_span_ms)
            .saturating_sub(
                (entry.row_count as u128).saturating_mul(cum_prev_ms) / total_span_ms,
            )) as u64;
        let day_bytes = (((entry.raw_wire_bytes as u128).saturating_mul(cum_end_ms) / total_span_ms)
            .saturating_sub(
                (entry.raw_wire_bytes as u128).saturating_mul(cum_prev_ms) / total_span_ms,
            )) as u64;
        if day_rows > 0 || day_bytes > 0 {
            let bucket = per_day.entry(day).or_insert((0, 0));
            bucket.0 = bucket.0.saturating_add(day_rows);
            bucket.1 = bucket.1.saturating_add(day_bytes);
        }
    }
}

fn aggregate_nano_daily_usage_entries(
    entries: impl IntoIterator<Item = impl Into<UsageSegmentEntry>>,
    from: chrono::NaiveDate,
    to: chrono::NaiveDate,
) -> Vec<nanosiem_core::log_telemetry::DailyIngestTotal> {
    use std::collections::BTreeMap;

    if from > to {
        return Vec::new();
    }

    let mut per_day: BTreeMap<chrono::NaiveDate, (u64, u64)> = BTreeMap::new();
    for raw in entries {
        let entry: UsageSegmentEntry = raw.into();
        accumulate_usage_entry_into_days(&entry, from, to, &mut per_day);
    }

    from.iter_days()
        .take_while(|day| *day <= to)
        .filter_map(|day| {
            per_day.get(&day).map(|&(events, bytes)| {
                nanosiem_core::log_telemetry::DailyIngestTotal { day, events, bytes }
            })
        })
        .collect()
}

/// Aggregates billable daily usage preserving per-tenant isolation (`tenant_id -> daily totals`).
#[allow(dead_code)]
pub(crate) fn aggregate_nano_daily_usage_entries_by_tenant(
    entries: impl IntoIterator<Item = impl Into<UsageSegmentEntry>>,
    from: chrono::NaiveDate,
    to: chrono::NaiveDate,
) -> std::collections::BTreeMap<String, Vec<nanosiem_core::log_telemetry::DailyIngestTotal>> {
    use std::collections::BTreeMap;

    if from > to {
        return BTreeMap::new();
    }

    let mut per_tenant: BTreeMap<String, BTreeMap<chrono::NaiveDate, (u64, u64)>> = BTreeMap::new();
    for raw in entries {
        let entry: UsageSegmentEntry = raw.into();
        let tenant_days = per_tenant.entry(entry.tenant_id.clone()).or_default();
        accumulate_usage_entry_into_days(&entry, from, to, tenant_days);
    }

    per_tenant
        .into_iter()
        .map(|(tenant_id, per_day)| {
            let totals = from
                .iter_days()
                .take_while(|day| *day <= to)
                .filter_map(|day| {
                    per_day.get(&day).map(|&(events, bytes)| {
                        nanosiem_core::log_telemetry::DailyIngestTotal { day, events, bytes }
                    })
                })
                .collect();
            (tenant_id, totals)
        })
        .collect()
}

/// Split an nPL query at the first unquoted `|` pipe separator, returning `(base, pipe_tail)`.
fn split_npl_base_and_pipe(query: &str) -> (&str, &str) {
    let bytes = query.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if in_single || in_double => {
                escaped = true;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
            }
            b'"' if !in_single => {
                in_double = !in_double;
            }
            b'|' if !in_single && !in_double => {
                return (&query[..i], &query[i..]);
            }
            _ => {}
        }
        i += 1;
    }
    (query, "")
}

/// Append a top-level filter predicate to an nPL query's base search (before the
/// first unquoted `|`), preserving `OR` operator precedence cleanly.
pub(crate) fn append_npl_base_predicate(query: &str, predicate: &str) -> String {
    let (base, tail) = split_npl_base_and_pipe(query);
    let trimmed = base.trim();
    let combined = if trimmed.is_empty() || trimmed == "*" {
        predicate.to_string()
    } else {
        format!("({trimmed}) {predicate}")
    };
    if tail.is_empty() {
        combined
    } else {
        format!("{combined} {tail}")
    }
}

/// Exclude historical migration replay rows (`unmapped._nano_replay == true`) from
/// Tier-1 scheduled and 72h back-check detection scans (`NAN-6063` / `W10-P1-6`).
pub(crate) fn append_exclude_nano_replay_filter(query: &str) -> String {
    let (base, _) = split_npl_base_and_pipe(query);
    if base.to_ascii_lowercase().contains("unmapped._nano_replay") {
        return query.to_string();
    }
    append_npl_base_predicate(query, r#"unmapped._nano_replay!="true""#)
}

/// Constrain an nPL query to the strict half-open millisecond window
/// `[start_ms, end_exclusive_ms)` (`NAN-6063` / `W10-P2-2`), eliminating
/// off-by-1ms overlap at back-check bucket boundaries.
pub(crate) fn constrain_npl_query_to_half_open_window(
    query: &str,
    start_ms: i64,
    end_exclusive_ms: i64,
) -> String {
    append_npl_base_predicate(
        query,
        &format!("event_time_ms>={start_ms} event_time_ms<{end_exclusive_ms}"),
    )
}

fn value_is_truthy_replay(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(s) => s.trim().eq_ignore_ascii_case("true") || s.trim() == "1",
        serde_json::Value::Number(n) => n.as_i64() == Some(1),
        _ => false,
    }
}

fn json_object_has_nano_replay(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Object(map) => map
            .get("_nano_replay")
            .is_some_and(value_is_truthy_replay),
        serde_json::Value::String(raw) if raw.contains("_nano_replay") => {
            serde_json::from_str::<serde_json::Value>(raw)
                .ok()
                .and_then(|parsed| parsed.get("_nano_replay").cloned())
                .is_some_and(|v| value_is_truthy_replay(&v))
        }
        _ => false,
    }
}

fn is_nano_replay_row(row: &serde_json::Value) -> bool {
    let Some(obj) = row.as_object() else {
        return false;
    };
    if obj
        .get("unmapped._nano_replay")
        .is_some_and(value_is_truthy_replay)
    {
        return true;
    }
    if obj.get("unmapped").is_some_and(json_object_has_nano_replay) {
        return true;
    }
    if obj
        .get("unmapped_tail")
        .is_some_and(json_object_has_nano_replay)
    {
        return true;
    }
    false
}

/// Defense-in-depth post-filter removing replay-only matched rows / alerts before
/// Tier-1 signal persistence (`NAN-6063` / `W10-P1-6`).
pub(crate) fn filter_out_replay_alerts(
    alerts: Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>,
) -> Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert> {
    let mut out = Vec::with_capacity(alerts.len());
    for mut alert in alerts {
        if alert.matched_rows.is_empty() {
            out.push(alert);
            continue;
        }
        let orig_len = alert.matched_rows.len();
        alert.matched_rows.retain(|row| !is_nano_replay_row(row));
        if alert.matched_rows.is_empty() {
            continue;
        }
        if alert.matched_rows.len() != orig_len {
            let removed = (orig_len - alert.matched_rows.len()) as u64;
            alert.match_count = alert
                .match_count
                .saturating_sub(removed)
                .max(alert.matched_rows.len() as u64);
        }
        out.push(alert);
    }
    out
}

/// Convert a PostgreSQL [`nanosiem_core::models::DetectionRule`] into a stateless
/// [`nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec`] for nanostore evaluation,
/// honoring explicit `tenant:<id>` / `tenant=<id>` tags symmetrically with Tier-0 (falling back
/// to the authoritative deployment `tenant_id`, never `None`, `P1-10`/`P1 #11`), propagating
/// `alert_mode` + `risk_entity_field` (`P1 #5`), aligning RealTime suppression bucket width
/// (`P0 #2`), and excluding historical `_nano_replay == true` rows (`W10-P1-6`/`P2 #15`).
#[allow(dead_code)]
fn detection_rule_to_nano_spec(
    rule: &nanosiem_core::models::DetectionRule,
    default_lookback_minutes: i64,
    tenant_id: &str,
) -> nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec {
    detection_rule_to_nano_spec_with_suppression(rule, default_lookback_minutes, tenant_id, 60)
}

/// Returns `true` when a detection rule targets the behavioral `deviations` dataset
/// (`class_uid=2099`), either via `rule.dataset` or an inline `dataset=deviations` selector
/// (`NAN-6223`).
pub(crate) fn is_deviations_dataset_rule(rule: &nanosiem_core::models::DetectionRule) -> bool {
    let resolved_dataset = nanosiem_core::search::query_processing::resolve_dataset_selector(
        rule.query.trim(),
        rule.dataset.as_deref(),
    )
    .ok()
    .and_then(|(_, ds)| ds)
    .or_else(|| rule.dataset.clone());
    resolved_dataset.as_deref().is_some_and(|d| {
        d.eq_ignore_ascii_case("deviations") || d.eq_ignore_ascii_case("deviation")
    })
}

fn detection_rule_to_nano_spec_with_suppression(
    rule: &nanosiem_core::models::DetectionRule,
    default_lookback_minutes: i64,
    tenant_id: &str,
    default_suppression_window_secs: u64,
) -> nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec {
    use nanosiem_core::models::{AlertMode, DetectionMode, Severity};
    use nanosiem_search::nano_ocsf::detections::OCSF_CLASS_DEVIATION;
    use nanosiem_search::nano_ocsf::signals::{
        effective_suppression_window_secs, rule_tenant_scope_with_fallback,
    };

    let lookback_mins = rule
        .lookback_minutes
        .map(i64::from)
        .filter(|&m| m > 0)
        .unwrap_or(default_lookback_minutes)
        .max(1);
    let severity = match rule.severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Informational => "informational",
    };
    let effective_tenant = rule_tenant_scope_with_fallback(rule, tenant_id);
    let (resolved_query, resolved_dataset) =
        nanosiem_core::search::query_processing::resolve_dataset_selector(
            rule.query.trim(),
            rule.dataset.as_deref(),
        )
        .unwrap_or_else(|_| (rule.query.clone(), rule.dataset.clone()));
    let is_deviations = resolved_dataset.as_deref().is_some_and(|d| {
        d.eq_ignore_ascii_case("deviations") || d.eq_ignore_ascii_case("deviation")
    });
    let dedup_bucket_secs = (rule.detection_mode == DetectionMode::RealTime
        && rule.alert_mode == AlertMode::Grouped)
        .then(|| effective_suppression_window_secs(rule, default_suppression_window_secs));

    nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec {
        id: rule.id.to_string(),
        name: rule.name.clone(),
        tenant_id: Some(effective_tenant),
        npl_query: append_exclude_nano_replay_filter(&resolved_query),
        class_uid_hint: is_deviations.then_some(OCSF_CLASS_DEVIATION),
        lookback_secs: (lookback_mins as u64).saturating_mul(60),
        threshold: 1,
        severity: severity.to_string(),
        group_by_fields: Vec::new(),
        enabled: true,
        alert_mode: rule.alert_mode,
        risk_entity_field: rule.risk_entity_field.clone(),
        dedup_bucket_secs,
        last_run_at_ms: rule.last_run_at.map(|ts| ts.timestamp_millis()),
        claimed_in_flight: rule.claimed_at.is_some(),
        next_run_at_ms: rule.next_run_at.map(|ts| ts.timestamp_millis()),
        // A capped run stores its warning after the point it advanced to.
        last_run_partial: rule.last_error_at.is_some_and(|at| rule.last_run_at.is_some_and(|run| at >= run)),
        findings_denied: nanosiem_core::search::tenant_findings::is_tenant_rule(&rule.tags),
    }
}

/// Serializes Tier-0 rule hot-swaps behind an async mutex and monotonic requested/synced revision
/// counters so overlapping mutations can never push a stale snapshot over a newer one, while
/// coalescing redundant queued syncs once a newer snapshot has already been confirmed on all
/// configured ingest nodes.
#[derive(Default)]
pub(crate) struct Tier0RulesSyncCoordinator {
    sync_lock: tokio::sync::Mutex<()>,
    requested_rev: std::sync::atomic::AtomicU64,
    synced_rev: std::sync::atomic::AtomicU64,
}

impl Tier0RulesSyncCoordinator {
    pub(crate) fn bump_requested_revision(&self) -> u64 {
        self.requested_rev
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1
    }

    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync_lock.lock().await
    }

    #[cfg(test)]
    pub(crate) fn synced_revision(&self) -> u64 {
        self.synced_rev.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Execute `sync_fn` under `sync_lock` if `synced_rev < target_rev`. Captures the latest
    /// `requested_rev` BEFORE running `sync_fn` and advances `synced_rev` ONLY when `sync_fn`
    /// returns `Ok(())`.
    pub(crate) async fn sync_to_revision<F, Fut>(
        &self,
        target_rev: u64,
        sync_fn: F,
    ) -> Result<(), String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), String>>,
    {
        use std::sync::atomic::Ordering;

        let _guard = self.sync_lock.lock().await;
        if self.synced_rev.load(Ordering::Acquire) >= target_rev {
            return Ok(());
        }
        // Snapshot the monotonic revision BEFORE reading PG / fanning out HTTP so any mutation
        // arriving mid-flight increments `requested_rev` past `snap_rev` and forces a follow-up!
        let snap_rev = self.requested_rev.load(Ordering::Acquire).max(target_rev);
        sync_fn().await?;
        self.synced_rev.fetch_max(snap_rev, Ordering::AcqRel);
        Ok(())
    }
}

/// Serializes dynamic baseline definitions pushes (`PUT /internal/baseline/definitions`)
/// behind an async mutex and monotonic requested/synced revisions, with a wall-clock-seeded
/// monotonic wire revision so `nano-spool` never rejects updates across API restarts.
#[derive(Default)]
pub(crate) struct BaselineDefinitionsSyncCoordinator {
    sync_lock: tokio::sync::Mutex<()>,
    requested_rev: std::sync::atomic::AtomicU64,
    synced_rev: std::sync::atomic::AtomicU64,
    wire_rev: std::sync::atomic::AtomicU64,
}

impl BaselineDefinitionsSyncCoordinator {
    pub(crate) fn bump_requested_revision(&self) -> u64 {
        self.requested_rev
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1
    }

    #[cfg(test)]
    pub(crate) fn synced_revision(&self) -> u64 {
        self.synced_rev.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn next_wire_revision(&self) -> u64 {
        use std::sync::atomic::Ordering;
        let now_ms = chrono::Utc::now().timestamp_millis().max(1) as u64;
        loop {
            let prev = self.wire_rev.load(Ordering::Acquire);
            let next = now_ms.max(prev.saturating_add(1));
            if self
                .wire_rev
                .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }

    /// Execute `sync_fn` under `sync_lock` if `synced_rev < target_rev`. Allocates a strictly
    /// monotonic wire revision AFTER acquiring `sync_lock` so concurrent tasks can never emit
    /// out-of-order wire revisions, and advances `synced_rev` ONLY when every endpoint
    /// succeeded (`push_errors.is_empty()`).
    pub(crate) async fn sync_to_revision<F, Fut>(
        &self,
        target_rev: u64,
        sync_fn: F,
    ) -> Result<(usize, Vec<String>), String>
    where
        F: FnOnce(u64) -> Fut,
        Fut: std::future::Future<Output = Result<(usize, Vec<String>), String>>,
    {
        use std::sync::atomic::Ordering;

        let _guard = self.sync_lock.lock().await;
        if self.synced_rev.load(Ordering::Acquire) >= target_rev {
            return Ok((0, Vec::new()));
        }
        let snap_rev = self.requested_rev.load(Ordering::Acquire).max(target_rev);
        let wire_rev = self.next_wire_revision();
        let (pushed, errors) = sync_fn(wire_rev).await?;
        if errors.is_empty() {
            self.synced_rev.fetch_max(snap_rev, Ordering::AcqRel);
        }
        Ok((pushed, errors))
    }
}

/// Atomically publish `baseline_definitions` to `nanostore_control_state` and return the
/// globally monotonic PostgreSQL `version` so ALL API replicas emit strictly ordered wire
/// revisions to `nano-spool` (eliminating cross-replica `AtomicU64` / clock-skew drift).
///
/// Compares `(payload_json - 'revision')` for change detection and stamps `"revision": version`
/// inside the persisted JSONB via `jsonb_set`, so both PG control-plane sync and HTTP push carry
/// the exact same monotonic revision without redundant `NOTIFY` storms.
pub(crate) async fn publish_baseline_definitions_control_state(
    pool: &sqlx::PgPool,
    payload: &nanosiem_behavior::SpoolBaselineDefinitionsPayload,
) -> Result<Option<u64>, sqlx::Error> {
    use nanosiem_core::nanostore_control_plane::{
        is_undefined_table_error, CONTROL_PLANE_NOTIFY_CHANNEL, DOMAIN_BASELINE_DEFINITIONS,
    };
    use sqlx::Row;

    let mut cp_payload = serde_json::to_value(payload).map_err(|e| {
        sqlx::Error::Protocol(format!("serialize baseline_definitions control state: {e}"))
    })?;
    if let Some(obj) = cp_payload.as_object_mut() {
        obj.insert("revision".to_string(), serde_json::json!(0));
    }

    let mut conn = pool.acquire().await?;
    let changed_row = match sqlx::query(
        "INSERT INTO nanostore_control_state (domain, version, payload_json, updated_at)
         VALUES ($1, 1, jsonb_set($2::jsonb, '{revision}', to_jsonb(1::bigint), true), NOW())
         ON CONFLICT (domain) DO UPDATE
            SET version = nanostore_control_state.version + 1,
                payload_json = jsonb_set(
                    EXCLUDED.payload_json,
                    '{revision}',
                    to_jsonb(nanostore_control_state.version + 1),
                    true
                ),
                updated_at = NOW()
          WHERE (nanostore_control_state.payload_json - 'revision')
                IS DISTINCT FROM (EXCLUDED.payload_json - 'revision')
         RETURNING version",
    )
    .bind(DOMAIN_BASELINE_DEFINITIONS)
    .bind(&cp_payload)
    .fetch_optional(&mut *conn)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) => {
            tracing::warn!(
                domain = DOMAIN_BASELINE_DEFINITIONS,
                "nanostore_control_state table not yet present (N-1 upgrade); using fallback wire revision"
            );
            return Ok(None);
        }
        Err(err) => return Err(err),
    };

    if let Some(row) = changed_row {
        let version: i64 = row.try_get("version")?;
        let notify_payload = format!("{DOMAIN_BASELINE_DEFINITIONS}:{version}");
        if let Err(err) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CONTROL_PLANE_NOTIFY_CHANNEL)
            .bind(&notify_payload)
            .execute(&mut *conn)
            .await
        {
            tracing::warn!(
                domain = DOMAIN_BASELINE_DEFINITIONS,
                version,
                error = %err,
                "best-effort pg_notify for baseline_definitions failed (5s poll fallback will converge)"
            );
        }
        return Ok(u64::try_from(version).ok().filter(|&v| v > 0));
    }

    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT version FROM nanostore_control_state WHERE domain = $1",
    )
    .bind(DOMAIN_BASELINE_DEFINITIONS)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(existing.and_then(|v| u64::try_from(v).ok()).filter(|&v| v > 0))
}

/// Wire response subset inspected from `nano-spool`'s `PUT /internal/baseline/definitions`
/// `200 OK` JSON response so stale-ignored pushes (`stale_ignored: true`, e.g. rc.1 in-place
/// upgrades where spool retained a larger epoch-ms revision) are surfaced as sync failures
/// instead of silently reported as synced.
#[derive(Debug, Default, serde::Deserialize)]
struct BaselineDefinitionsPushAckWire {
    #[serde(default)]
    stale_ignored: bool,
    #[serde(default)]
    revision: Option<u64>,
}

/// Push dynamic baseline definitions to a single `nanostore` ingest node
/// (`PUT /internal/baseline/definitions`) attaching `X-Nano-Internal-Token` whenever configured.
///
/// Inspects the response JSON for `stale_ignored: true` (and spool `revision`); if spool
/// ignored the push as stale, logs a warning with both revisions and returns `Err(...)` so the
/// coordinator does NOT advance `synced_rev` and callers notice and retry.
pub(crate) async fn push_baseline_definitions_to_endpoint(
    client: &reqwest::Client,
    base_url: &str,
    payload: &nanosiem_behavior::SpoolBaselineDefinitionsPayload,
    internal_token: Option<&str>,
) -> anyhow::Result<()> {
    let url = format!(
        "{}/internal/baseline/definitions",
        base_url.trim_end_matches('/')
    );
    let mut req = client.put(&url).json(payload);
    if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header(
            crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
            tok,
        );
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("PUT {url} failed: {e}"))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow::anyhow!("PUT {url} returned HTTP {status}: {body}"));
    }
    if !body.trim().is_empty() {
        let ack: BaselineDefinitionsPushAckWire = serde_json::from_str(&body).map_err(|err| {
            tracing::warn!(
                url = %url,
                pushed_revision = payload.revision,
                error = %err,
                "PUT /internal/baseline/definitions returned HTTP 200 with invalid JSON ack"
            );
            anyhow::anyhow!("PUT {url} returned invalid JSON ack: {err}")
        })?;
        if ack.stale_ignored {
            tracing::warn!(
                url = %url,
                pushed_revision = payload.revision,
                spool_revision = ack.revision,
                "PUT /internal/baseline/definitions ignored by nano-spool as stale (stale_ignored=true)"
            );
            return Err(anyhow::anyhow!(
                "PUT {url} rejected as stale_ignored (pushed_revision={}, spool_revision={})",
                payload.revision,
                ack.revision
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ));
        }
    }
    Ok(())
}

/// Fan out dynamic baseline definitions across all active `nano-spool` ingest endpoints concurrently.
pub(crate) async fn fanout_baseline_definitions_sync(
    client: &reqwest::Client,
    endpoints: &[String],
    payload: &nanosiem_behavior::SpoolBaselineDefinitionsPayload,
    internal_token: Option<&str>,
) -> Vec<(String, anyhow::Result<()>)> {
    let futs = endpoints.iter().map(|ep| async move {
        let res = push_baseline_definitions_to_endpoint(client, ep, payload, internal_token).await;
        (ep.clone(), res)
    });
    futures::future::join_all(futs).await
}

fn build_internal_tier0_http_client() -> Result<reqwest::Client, reqwest::Error> {
    crate::handlers::parsers_forge::nanostore_client_builder()
        .connect_timeout(std::time::Duration::from_secs(3))
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Round 3 #13: the source_type -> timezone map nanostore should apply, from enabled
/// `log_sources` rows. A source type whose enabled sources disagree on the zone is left out
/// (and reported) rather than guessed; nanostore then uses the parser's own default.
pub(crate) fn build_source_timezone_map(
    rows: &[(String, String)],
) -> (std::collections::HashMap<String, String>, Vec<String>) {
    let mut by_type: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (source_type, tz) in rows {
        let st = source_type.trim().to_ascii_lowercase();
        let tz = tz.trim();
        if st.is_empty() || tz.is_empty() {
            continue;
        }
        by_type.entry(st).or_default().insert(tz.to_string());
    }
    let mut map = std::collections::HashMap::new();
    let mut conflicts = Vec::new();
    for (st, zones) in by_type {
        if zones.len() == 1 {
            map.insert(st, zones.into_iter().next().unwrap_or_default());
        } else {
            conflicts.push(format!("{st}: {}", zones.into_iter().collect::<Vec<_>>().join(", ")));
        }
    }
    (map, conflicts)
}

/// Read enabled log sources' timezones and `PUT /internal/sources/timezones` on every node.
pub(crate) async fn push_source_timezones_to_nanostore(
    pool: &sqlx::PgPool,
    client: &reqwest::Client,
    endpoints: &[String],
    internal_token: Option<&str>,
) -> anyhow::Result<usize> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT source_type, timezone FROM log_sources WHERE enabled")
            .fetch_all(pool)
            .await
            .map_err(|e| anyhow::anyhow!("read log_sources timezones: {e}"))?;
    let (map, conflicts) = build_source_timezone_map(&rows);
    if !conflicts.is_empty() {
        tracing::warn!(
            conflicts = %conflicts.join("; "),
            "log sources sharing a source type disagree on timezone; nanostore keeps the parser default for them"
        );
    }
    let body = serde_json::json!({ "timezones": map });
    let mut errors = Vec::new();
    for base in endpoints {
        let url = format!("{}/internal/sources/timezones", base.trim_end_matches('/'));
        let mut req = client.put(&url).json(&body);
        if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header(crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => {
                let status = r.status();
                errors.push(format!("{url}: HTTP {status}: {}", r.text().await.unwrap_or_default()));
            }
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    if errors.is_empty() {
        Ok(map.len())
    } else {
        Err(anyhow::anyhow!(errors.join("; ")))
    }
}

/// Push Tier-0 rules to a single `nanostore` ingest node (`PUT /internal/detections/tier0/rules`)
/// attaching `X-Nano-Internal-Token` whenever configured.
async fn tier0_sync_rules_to_endpoint(
    client: &reqwest::Client,
    base_url: &str,
    specs: &[nano_spool::detection::Tier0RuleSpec],
    internal_token: Option<&str>,
) -> anyhow::Result<nano_spool::detection::RuleLoadReport> {
    let url = format!(
        "{}/internal/detections/tier0/rules",
        base_url.trim_end_matches('/')
    );
    let mut req = client.put(&url).json(&serde_json::json!({ "rules": specs }));
    if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header(
            crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
            tok,
        );
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("PUT {url} failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!("PUT {url} returned HTTP {status}: {body}"));
    }
    resp.json::<nano_spool::detection::RuleLoadReport>()
        .await
        .map_err(|e| anyhow::anyhow!("failed to decode RuleLoadReport from {url}: {e}"))
}

/// Fan out Tier-0 rule hot-swap across all configured ingest endpoints concurrently (`P1-1`).
async fn fanout_tier0_rule_sync(
    client: &reqwest::Client,
    endpoints: &[String],
    specs: &[nano_spool::detection::Tier0RuleSpec],
    internal_token: Option<&str>,
) -> Vec<(
    String,
    anyhow::Result<nano_spool::detection::RuleLoadReport>,
)> {
    let futs = endpoints.iter().map(|ep| async move {
        let res = tier0_sync_rules_to_endpoint(client, ep, specs, internal_token).await;
        (ep.clone(), res)
    });
    futures::future::join_all(futs).await
}

/// Compute the tightest `(min_start_ms, window_end_ms)` time envelope across a batch of
/// Tier-1 rules so pruned window snapshot loading (`W10-P1-7`) opens ONLY overlapping segments.
pub(crate) fn compute_batch_window_bounds(
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    window_end_ms: i64,
) -> (i64, i64) {
    let max_lookback_ms = specs
        .iter()
        .filter(|s| s.enabled)
        .map(|s| (s.lookback_secs.max(1) as i64).saturating_mul(1_000))
        .max()
        .unwrap_or(60_000);
    (window_end_ms.saturating_sub(max_lookback_ms), window_end_ms)
}

/// Where a scheduled rule's watermark may advance after a run (R2 G2). Uncapped: the window end.
/// Alert cap hit: the first dropped alert's bucket (alerts are emitted oldest first), so the next
/// run re-covers it. Row cap hit (no position known): half the window, so the next run covers
/// the rest in a smaller window. Windows of a minute or less advance fully (with the existing
/// `[partial]` warning) so a rule cannot get stuck, unless `more_new_alerts`: the rule stores its
/// alerts, so the next run skips them and gets to the ones that are left (NAN-6342).
pub(crate) fn capped_run_advance_point(
    window_start: chrono::DateTime<chrono::Utc>,
    window_end: chrono::DateTime<chrono::Utc>,
    alert_capped: bool,
    alert_resume_ms: Option<i64>,
    scan_capped: bool,
    more_new_alerts: bool,
) -> chrono::DateTime<chrono::Utc> {
    let span = window_end - window_start;
    if span <= chrono::Duration::seconds(60) && !more_new_alerts {
        return window_end;
    }
    let mut point = window_end;
    if alert_capped {
        match alert_resume_ms.and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis) {
            Some(ts) => point = point.min(ts.max(window_start + chrono::Duration::seconds(1))),
            None => point = point.min(window_start + span / 2),
        }
    }
    if scan_capped {
        point = point.min(window_start + span / 2);
    }
    point
}

/// Planned evaluation window and optional unrecoverable coverage gap for one nanostore scheduled
/// detection rule (`A4.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NanoRuleWindowPlan {
    pub window_start: chrono::DateTime<chrono::Utc>,
    pub window_end: chrono::DateTime<chrono::Utc>,
    pub coverage_gap: Option<nanosiem_core::db::repository::detection_rules::DetectionCoverageGap>,
    /// The window is one slice of a catch-up and ends more than a minute before the present.
    pub behind: bool,
}

/// How far a run got, and whether the rule is behind and goes on soon.
///
/// A rule that stopped at a limit does not wait for its schedule: for a daily rule the next run
/// is past the catch-up horizon. A rule that stores no alerts would find the same ones again, so
/// at the alert limit it keeps its schedule.
pub(crate) fn progress_after_run(
    plan: &NanoRuleWindowPlan,
    alert_capped: bool,
    alert_cap_resume_ms: Option<i64>,
    scan_capped: bool,
    more_new_alerts: bool,
) -> (chrono::DateTime<chrono::Utc>, bool) {
    let advance_to = capped_run_advance_point(
        plan.window_start,
        plan.window_end,
        alert_capped,
        alert_cap_resume_ms,
        scan_capped,
        more_new_alerts,
    );
    let held = advance_to < plan.window_end;
    (advance_to, plan.behind || more_new_alerts || (held && !alert_capped))
}

/// Compute a watermark-aware evaluation window from `rule.last_run_at` clamped to
/// `max_catchup_minutes`, populating a real [`DetectionCoverageGap`] whenever the elapsed gap
/// exceeds the max catch-up horizon (`A4.1`).
pub(crate) fn plan_nano_rule_window(
    rule: &nanosiem_core::models::DetectionRule,
    window_end: chrono::DateTime<chrono::Utc>,
    default_lookback_minutes: i64,
    max_catchup_minutes: i64,
) -> NanoRuleWindowPlan {
    use nanosiem_core::db::repository::detection_rules::{rule_error_text, DetectionCoverageGap};
    use nanosiem_search::nano_ocsf::detections::{
        compute_rule_window_start_ms_with_overlap, DEVIATION_WATERMARK_OVERLAP_BUFFER_MS,
        WATERMARK_OVERLAP_BUFFER_MS,
    };

    let lookback_mins = rule
        .lookback_minutes
        .map(i64::from)
        .filter(|&m| m > 0)
        .unwrap_or(default_lookback_minutes)
        .max(1);
    // Three hours more than the lookback: a run that stopped at the alert limit goes on a minute
    // later, or after a pause of 15 minutes, and must still reach the start of its window.
    let eff_max_catchup_mins = max_catchup_minutes.max(lookback_mins.saturating_add(180));
    let lookback_ms = lookback_mins.saturating_mul(60_000);
    let max_catchup_ms = eff_max_catchup_mins.saturating_mul(60_000);
    let end_ms = window_end.timestamp_millis();
    let last_run_ms = rule.last_run_at.map(|ts| ts.timestamp_millis());
    let overlap_ms = if is_deviations_dataset_rule(rule) {
        DEVIATION_WATERMARK_OVERLAP_BUFFER_MS
    } else {
        WATERMARK_OVERLAP_BUFFER_MS
    };

    let (start_ms, gap_ms) = compute_rule_window_start_ms_with_overlap(
        end_ms,
        lookback_ms,
        last_run_ms,
        max_catchup_ms,
        overlap_ms,
    );
    let window_start = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(start_ms)
        .unwrap_or_else(|| window_end - chrono::Duration::minutes(lookback_mins));
    // R2 G2: catch up in slices instead of one wide window: a long outage is when the alert and
    // row caps hit, and threshold rules should count over about their lookback, not hours.
    // The 5-minute margin keeps ordinary windows (lookback plus a small overlap) whole.
    let slice = chrono::Duration::minutes(lookback_mins.max(15) + 5);
    let slice_end = window_end.min(window_start + slice);
    let behind = window_end - slice_end > chrono::Duration::seconds(60);
    let window_end = slice_end;
    let coverage_gap = gap_ms.and_then(|(gs, ge)| {
        let gap_start = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(gs)?;
        let gap_end = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ge)?;
        (gap_start < gap_end).then(|| DetectionCoverageGap {
            window_start: gap_start,
            window_end: gap_end,
            attempts: i32::from(rule.consecutive_failures.max(0)),
            error_message: rule_error_text(&format!(
                "[catchup_horizon] elapsed gap exceeded max_catchup_minutes ({eff_max_catchup_mins}m); skipped [{} .. {}]",
                gap_start.to_rfc3339(),
                gap_end.to_rfc3339()
            )),
        })
    });

    NanoRuleWindowPlan {
        window_start,
        window_end,
        coverage_gap,
        behind,
    }
}

/// When a rule runs next after a good run (NAN-6320 f087).
///
/// A run reads one slice of about the rule's lookback. A rule that runs less often than that
/// (hourly with a lookback of 15 minutes) would lose more time than it gains if it waited for its
/// schedule after each slice, and skip events for good at the catch-up horizon. So a rule that is
/// `behind` runs again after a minute. Rules are claimed in order of `next_run_at`, so every other
/// due rule has its turn first. A rule that is not behind keeps its schedule.
pub(crate) fn next_run_after(
    scheduled_next: chrono::DateTime<chrono::Utc>,
    behind: bool,
    release_now: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    if behind {
        scheduled_next.min(release_now + chrono::Duration::seconds(60))
    } else {
        scheduled_next
    }
}

/// When a rule runs next after its breaker skipped it (NAN-6320 f087).
///
/// A rule that is behind gets its probe right after the pause. On its schedule, a claim that came a
/// second too early would delay a daily rule by a day, and that time could be skipped for good.
/// The five seconds are for the clocks of the database and this process.
fn next_run_after_skip(
    rule: &nanosiem_core::models::DetectionRule,
    scheduled_next: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
    release_now: chrono::DateTime<chrono::Utc>,
    default_lookback_minutes: i64,
    max_catchup_minutes: i64,
) -> chrono::DateTime<chrono::Utc> {
    let resume = until.max(release_now);
    if plan_nano_rule_window(rule, resume, default_lookback_minutes, max_catchup_minutes).behind {
        resume + chrono::Duration::seconds(5)
    } else {
        scheduled_next.max(until)
    }
}

/// Build a real [`DetectionCoverageGap`] for a scheduled window skipped while the per-rule
/// circuit breaker is `SoftPaused` (`A4.1`).
pub(crate) fn build_breaker_skip_coverage_gap(
    rule: &nanosiem_core::models::DetectionRule,
    release_now: chrono::DateTime<chrono::Utc>,
    paused_until: chrono::DateTime<chrono::Utc>,
    reason: nanosiem_rules::detection::service::circuit_breaker::BreakerTripReason,
    consecutive_failures: u32,
    consecutive_storms: u32,
    default_lookback_minutes: i64,
) -> Option<nanosiem_core::db::repository::detection_rules::DetectionCoverageGap> {
    use nanosiem_core::db::repository::detection_rules::{rule_error_text, DetectionCoverageGap};

    let lookback_mins = rule
        .lookback_minutes
        .map(i64::from)
        .filter(|&m| m > 0)
        .unwrap_or(default_lookback_minutes)
        .max(1);
    let gap_start = rule
        .last_run_at
        .filter(|&t| t < release_now)
        .unwrap_or_else(|| release_now - chrono::Duration::minutes(lookback_mins));
    let gap_end = release_now;
    (gap_start < gap_end).then(|| DetectionCoverageGap {
        window_start: gap_start,
        window_end: gap_end,
        attempts: i32::try_from(consecutive_failures.max(consecutive_storms)).unwrap_or(i32::MAX),
        error_message: rule_error_text(&format!(
            "[circuit_breaker:{}] skipped window while rule soft-paused until {}",
            reason.as_str(),
            paused_until.to_rfc3339()
        )),
    })
}

/// Determine per-rule outcome after `process_tier1_alerts` completes for a shared batch (`A4.3`).
///
/// Any rule that suffered an evaluation error OR a transient PostgreSQL alert persistence failure
/// returns `Err(...)` so `ClaimRelease` NEVER marks the run `Ok` or advances `last_run_at` past
/// failed alert commits!
pub(crate) fn evaluate_tier1_batch_rule_outcome(
    rule_id: &str,
    eval_error: Option<String>,
    emitted_alerts_for_rule: usize,
    tier1_report: &nanosiem_search::nano_ocsf::signals::NanoTier1BatchReport,
) -> Result<usize, String> {
    if let Some(err_msg) = eval_error {
        return Err(err_msg);
    }
    if tier1_report.failed_rule_ids.contains(rule_id)
        || (tier1_report.failed_alerts > 0
            && emitted_alerts_for_rule > 0
            && tier1_report.failed_rule_ids.is_empty())
    {
        return Err(format!(
            "failed to persist alert(s) for rule {rule_id} to PostgreSQL (failed_alerts={}, transient_errors={}); holding last_run_at for retry",
            tier1_report.failed_alerts, tier1_report.transient_errors
        ));
    }
    Ok(emitted_alerts_for_rule)
}

/// Format an operator-visible `[partial]` warning when a scheduled rule hit the per-tick alert
/// storm cap or the post-pipeline scan cap (`A4.3` / `A4.5`).
pub(crate) fn build_partial_truncation_warning(
    hit_alert_storm_cap: bool,
    hit_scan_cap: bool,
    batch_truncated_alerts: usize,
) -> Option<String> {
    match (hit_alert_storm_cap, hit_scan_cap) {
        (false, false) => None,
        (true, false) => Some(format!(
            "[partial] rule exceeded per-tick alert cap ({batch_truncated_alerts} alert(s) truncated in batch)"
        )),
        (false, true) => Some(
            "[partial] rule hit post-pipeline scan cap (50,000 rows); matches beyond cap were not evaluated"
                .to_string(),
        ),
        (true, true) => Some(format!(
            "[partial] rule hit both post-pipeline scan cap (50,000 rows) and per-tick alert cap ({batch_truncated_alerts} alert(s) truncated in batch)"
        )),
    }
}

/// Let every rule run on this store leave matches that already have an alert out of its alert
/// limit (NAN-6342).
fn count_only_new_alerts(nano: &nanosiem_search::NanoOcsfBackend, pool: &sqlx::PgPool) {
    nano.set_already_alerted(std::sync::Arc::new(
        nanosiem_rules::detection::nano_signals::PgAlreadyAlerted::new(
            pool.clone(),
            tokio::runtime::Handle::current(),
        ),
    ));
}

/// Batch-evaluate co-due Tier-1 scheduled log rules through `NanoOcsfDetectionRunner::tick`
/// (shared-scan grouped execution via `evaluate_rule_group_shared` / `execute_shared_stripe_scan`)
/// with late-arrival back-checks disabled (`max_late_arrival_hours = 0`), dedup cache disabled
/// (so `NanoSignalProcessor` owns suppression & PG deduplication) (`NEW-P0-4`), and
/// `_nano_replay == true` rows excluded (`W10-P1-6`).
pub(crate) fn evaluate_scheduled_log_rules_shared(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    window_end_ms: i64,
) -> anyhow::Result<nanosiem_search::nano_ocsf::detections::DetectionTickReport> {
    let empty = std::collections::HashMap::new();
    evaluate_scheduled_log_rules_shared_with_watermarks(
        nano,
        specs,
        window_end_ms,
        &empty,
        nanosiem_search::nano_ocsf::detections::DEFAULT_MAX_CATCHUP_SECS,
    )
}

/// Watermark-aware variant of [`evaluate_scheduled_log_rules_shared`] (`A4.1`).
pub(crate) fn evaluate_scheduled_log_rules_shared_with_watermarks(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    window_end_ms: i64,
    last_run_ms_by_rule: &std::collections::HashMap<String, i64>,
    max_catchup_secs: u64,
) -> anyhow::Result<nanosiem_search::nano_ocsf::detections::DetectionTickReport> {
    let empty_windows = std::collections::HashMap::new();
    evaluate_scheduled_log_rules_shared_with_windows(
        nano,
        specs,
        window_end_ms,
        &empty_windows,
        last_run_ms_by_rule,
        max_catchup_secs,
    )
}

/// Planned-window variant of [`evaluate_scheduled_log_rules_shared_with_watermarks`] honoring
/// each rule's sliced catch-up `[batch_plan.window_start .. batch_plan.window_end]` so lagging
/// scheduled log rules never rescan multi-hour outage windows (`O(N^2)`) on every catch-up tick.
pub(crate) fn evaluate_scheduled_log_rules_shared_with_windows(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    now_ms: i64,
    planned_windows_by_rule: &std::collections::HashMap<String, (i64, i64)>,
    last_run_ms_by_rule: &std::collections::HashMap<String, i64>,
    max_catchup_secs: u64,
) -> anyhow::Result<nanosiem_search::nano_ocsf::detections::DetectionTickReport> {
    use nanosiem_search::nano_ocsf::detections::{
        LateArrivalBackcheckConfig, NanoOcsfDetectionRunner, NanoOcsfRuleSpec,
    };

    let (_min_window_start_ms, _max_window_end_ms) = compute_batch_window_bounds(specs, now_ms);
    let filtered_specs: Vec<NanoOcsfRuleSpec> = specs
        .iter()
        .map(|s| {
            let mut copy = s.clone();
            copy.npl_query = append_exclude_nano_replay_filter(&copy.npl_query);
            copy
        })
        .collect();

    let cfg = LateArrivalBackcheckConfig::from_env()
        .with_max_late_arrival_hours(0)
        .with_dedup_cache_capacity(0);
    let batch_runner = NanoOcsfDetectionRunner::with_config(Arc::clone(nano), cfg);
    // `NanoOcsfDetectionRunner::tick_with_planned_windows` prunes segments in metadata first and
    // lazily resolves ONLY surviving hot `.seg` + cold Parquet segments for each rule's exact
    // sliced catch-up window.
    let mut report = batch_runner.tick_with_planned_windows(
        &filtered_specs,
        now_ms,
        planned_windows_by_rule,
        Some(last_run_ms_by_rule),
        max_catchup_secs,
    )?;
    report.alerts = filter_out_replay_alerts(report.alerts);
    Ok(report)
}

/// Evaluate eligible Tier-0 RealTime rules through Tier-1 shared scan across `[gap_start_ms .. now_ms]`
/// (clamped to `max_catchup_secs`) to close restart, ring-overflow, or flood-throttle blind spots (`A4.2`).
pub(crate) fn evaluate_realtime_gap_catchup_shared(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    rt_specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    gap_start_ms: i64,
    now_ms: i64,
    max_catchup_secs: u64,
) -> anyhow::Result<nanosiem_search::nano_ocsf::detections::DetectionTickReport> {
    let mut watermarks = std::collections::HashMap::with_capacity(rt_specs.len());
    for spec in rt_specs {
        watermarks.insert(spec.id.clone(), gap_start_ms);
    }
    let mut report = evaluate_scheduled_log_rules_shared_with_watermarks(
        nano,
        rt_specs,
        now_ms,
        &watermarks,
        max_catchup_secs,
    )?;
    // Gap catch-up reconciliation recovers events asynchronously (up to 15m+ after ingest),
    // so tag recovered alerts as backcheck rather than distorting real-time detection latency.
    for alert in &mut report.alerts {
        alert.is_late_arrival_backcheck = true;
    }
    Ok(report)
}

/// Result of [`evaluate_realtime_gap_with_late_arrivals`].
pub(crate) struct GapSweep {
    pub report: nanosiem_search::nano_ocsf::detections::DetectionTickReport,
    /// Late segments that are done once the alerts in `report` are stored.
    pub late_segments: Vec<String>,
    /// Dedup hashes of the alerts in `report` that only the late pass found.
    pub late_hashes: std::collections::HashSet<String>,
    /// Rules that matched more late events than one pass reads.
    pub late_capped: Vec<String>,
    /// More late segments wait for the next tick.
    pub late_unfinished: bool,
}

/// One tick of closing a real-time gap: the events stamped inside it, and the events stamped
/// outside it, a limited number of segments at a time. While some of those wait, the first part
/// is repeated only now and then, and once more at the end. With the late check switched off this
/// is the catch-up sweep of v2.7.6 and nothing else.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_realtime_gap_with_late_arrivals(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    rt_specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    sweeper: &mut super::late_arrivals::LateSweeper,
    late_enabled: bool,
    gap: super::late_arrivals::RealtimeGap,
    max_late_arrival_hours: u64,
    max_catchup_secs: u64,
) -> anyhow::Result<GapSweep> {
    use super::late_arrivals::{merge_sweep_reports, LateSweep};
    let regular = || {
        evaluate_realtime_gap_catchup_shared(
            nano,
            rt_specs,
            gap.start_ms,
            gap.sweep_end_ms,
            max_catchup_secs,
        )
    };
    if !late_enabled {
        return Ok(GapSweep {
            report: regular()?,
            late_segments: Vec::new(),
            late_hashes: std::collections::HashSet::new(),
            late_capped: Vec::new(),
            late_unfinished: false,
        });
    }
    let mut late = sweeper
        .sweep(nano, rt_specs, gap, max_late_arrival_hours, max_catchup_secs)
        .unwrap_or_else(|error| LateSweep::failed(&gap, &error));
    let clean = late.is_clean();
    let late_segments = if clean { late.segments } else { Vec::new() };
    let mut late_capped = std::mem::take(&mut late.report.truncated_rules);
    late_capped.append(&mut late.report.scan_cap_truncated_rules);
    let mut late_hashes: std::collections::HashSet<String> =
        late.report.alerts.iter().map(|a| a.dedup_hash.clone()).collect();
    if clean && late.unfinished && !late.regular_due {
        return Ok(GapSweep {
            report: late.report,
            late_segments,
            late_hashes,
            late_capped,
            late_unfinished: true,
        });
    }
    let mut report = regular()?;
    for alert in &report.alerts {
        late_hashes.remove(&alert.dedup_hash);
    }
    merge_sweep_reports(&mut report, late.report);
    Ok(GapSweep { report, late_segments, late_hashes, late_capped, late_unfinished: false })
}

/// Where the periodic real-time safety check starts after a restart or a leader change: one
/// interval before the last back-check that is known to have run, so nothing that arrived around
/// the switch is left out. At most one catch-up run back.
pub(crate) fn resume_safety_reconcile_ms(
    last_tick_ms: Option<i64>,
    safety_reconcile_secs: u64,
    max_catchup_secs: u64,
    now_ms: i64,
) -> i64 {
    let secs = |s: u64| i64::try_from(s).unwrap_or(i64::MAX / 1_000).saturating_mul(1_000);
    last_tick_ms.map_or(now_ms, |tick| {
        tick.saturating_sub(secs(safety_reconcile_secs))
            .max(now_ms.saturating_sub(secs(max_catchup_secs)))
            .min(now_ms)
    })
}

/// Decision computed after a Tier-1 RealTime gap catch-up sweep (`P1-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GapReconcileDecision {
    /// Entire `[scanned_from_ms, scanned_to_ms]` was swept without errors, truncation, or
    /// coverage gaps; clear the gap via generation-fenced update.
    FullClear {
        scanned_from_ms: i64,
        scanned_to_ms: i64,
    },
    /// Sweep hit `catchup_horizon_exceeded:` (e.g. >24h gap clamped to 24h) and succeeded on
    /// `[scanned_from_ms, scanned_to_ms]`, leaving `[gap_start_ms, scanned_from_ms]` uncovered.
    /// Narrow `gap_end_ms` so the next bounded catch-up pass finishes the earlier prefix!
    NarrowUncoveredPrefix {
        scanned_from_ms: i64,
        scanned_to_ms: i64,
    },
    /// Sweep encountered errors, alert persistence failures, truncation, non-horizon coverage
    /// gaps (such as a circuit-breaker soft pause), or could not make forward progress.
    RetainUnchanged,
}

pub(crate) fn decide_realtime_gap_reconciliation(
    gap_start_ms: i64,
    sweep_end_ms: i64,
    report: &nanosiem_search::nano_ocsf::detections::DetectionTickReport,
    failed_alerts: usize,
) -> GapReconcileDecision {
    if !report.errors.is_empty()
        || failed_alerts > 0
        || !report.truncated_rules.is_empty()
        || !report.scan_cap_truncated_rules.is_empty()
    {
        return GapReconcileDecision::RetainUnchanged;
    }
    if report.coverage_gaps.is_empty() {
        return GapReconcileDecision::FullClear {
            scanned_from_ms: gap_start_ms,
            scanned_to_ms: sweep_end_ms,
        };
    }
    let mut max_horizon_floor_ms: Option<i64> = None;
    for cg in &report.coverage_gaps {
        if !cg.reason.starts_with("catchup_horizon_exceeded:") {
            return GapReconcileDecision::RetainUnchanged;
        }
        max_horizon_floor_ms = Some(
            max_horizon_floor_ms.map_or(cg.window_end_ms, |prev| prev.max(cg.window_end_ms)),
        );
    }
    match max_horizon_floor_ms {
        Some(scanned_from_ms)
            if scanned_from_ms > gap_start_ms && scanned_from_ms < sweep_end_ms =>
        {
            GapReconcileDecision::NarrowUncoveredPrefix {
                scanned_from_ms,
                scanned_to_ms: sweep_end_ms,
            }
        }
        _ => GapReconcileDecision::RetainUnchanged,
    }
}

/// Remove events already recorded in `detection_matches` (e.g. by Tier-0 RealTime streaming)
/// from Tier-1 RealTime gap catch-up alerts so the 15-minute `periodic_safety_net` sweep never
/// emits duplicate matches with stale latency for events Tier-0 already caught.
pub(crate) fn dedup_realtime_catchup_alerts_against_seen_ids(
    alerts: Vec<nanosiem_search::nano_ocsf::detections::NanoDetectionAlert>,
    seen_by_rule: &std::collections::HashMap<String, std::collections::HashSet<String>>,
) -> Vec<nanosiem_search::nano_ocsf::detections::NanoDetectionAlert> {
    let mut out = Vec::with_capacity(alerts.len());
    for mut alert in alerts {
        let Some(seen_ids) = seen_by_rule.get(&alert.rule_id) else {
            out.push(alert);
            continue;
        };
        if seen_ids.is_empty() || alert.matched_rows.is_empty() {
            out.push(alert);
            continue;
        }
        let before = alert.matched_rows.len();
        alert.matched_rows.retain(|row| {
            match row
                .get("_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => !seen_ids.contains(id),
                None => true,
            }
        });
        let removed = before.saturating_sub(alert.matched_rows.len());
        if removed > 0 {
            alert.match_count = alert.match_count.saturating_sub(removed as u64);
            if alert.matched_rows.is_empty() && alert.match_count == 0 {
                continue;
            }
        }
        out.push(alert);
    }
    out
}

/// Query PostgreSQL `detection_matches` over `[gap_start_ms - 120s ..]` for the candidate rule IDs
/// and strip already-matched `_id`s from Tier-1 RealTime gap catch-up alerts. Fails open on DB
/// errors so a transient Postgres hiccup can never suppress a genuinely missed catch-up alert.
async fn filter_already_matched_realtime_catchup_alerts(
    pool: &sqlx::PgPool,
    gap_start_ms: i64,
    alerts: Vec<nanosiem_search::nano_ocsf::detections::NanoDetectionAlert>,
) -> Vec<nanosiem_search::nano_ocsf::detections::NanoDetectionAlert> {
    let mut rule_uuids: Vec<uuid::Uuid> = Vec::new();
    let mut seen_rule_uuid: std::collections::HashSet<uuid::Uuid> = std::collections::HashSet::new();
    for alert in &alerts {
        let has_row_ids = alert.matched_rows.iter().any(|row| {
            row.get("_id")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        });
        if !has_row_ids {
            continue;
        }
        if let Ok(uid) = uuid::Uuid::parse_str(&alert.rule_id) {
            if seen_rule_uuid.insert(uid) {
                rule_uuids.push(uid);
            }
        }
    }
    if rule_uuids.is_empty() {
        return alerts;
    }

    let since_ms = gap_start_ms.saturating_sub(120_000);
    let Some(since_dt) = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(since_ms) else {
        return alerts;
    };

    let rows: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
        r#"
        SELECT DISTINCT m.rule_id::text, elem->>'_id' AS event_id
        FROM detection_matches m,
             LATERAL jsonb_array_elements(m.matched_events) AS elem
        WHERE m.rule_id = ANY($1)
          AND m.detected_at >= $2
          AND jsonb_typeof(m.matched_events) = 'array'
          AND elem->>'_id' IS NOT NULL
          AND elem->>'_id' <> ''
        "#,
    )
    .bind(&rule_uuids)
    .bind(since_dt)
    .fetch_all(pool)
    .await;

    match rows {
        Ok(pairs) => {
            if pairs.is_empty() {
                return alerts;
            }
            let mut seen_by_rule: std::collections::HashMap<
                String,
                std::collections::HashSet<String>,
            > = std::collections::HashMap::new();
            for (rule_id, event_id) in pairs {
                seen_by_rule
                    .entry(rule_id)
                    .or_default()
                    .insert(event_id.trim().to_string());
            }
            dedup_realtime_catchup_alerts_against_seen_ids(alerts, &seen_by_rule)
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed loading already-matched event IDs for Tier-1 RealTime catch-up dedup; proceeding fail-open"
            );
            alerts
        }
    }
}

/// Lightweight per-segment metadata projection used to plan 72h late-arrival back-checks
/// without forcing full `.seg` reader materialization (`W10-P1-7`).
#[derive(Debug, Clone)]
pub(crate) struct BackcheckSegmentMeta {
    pub segment_id: String,
    pub tenant_id: String,
    pub class_uid: u32,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub compaction_level: u8,
    pub created_at_ms: i64,
    /// Every tenant with rows here, when there are more than one.
    pub tenant_ids: Vec<String>,
}

impl BackcheckSegmentMeta {
    pub(crate) fn holds_tenant(&self, tenant: Option<&str>) -> bool {
        tenant.is_none_or(|t| self.tenant_id == t || self.tenant_ids.iter().any(|id| id == t))
    }
}

#[inline]
pub(crate) fn is_compacted_segment_for_backcheck(segment_id: &str, compaction_level: u8) -> bool {
    compaction_level >= 2
        || segment_id.starts_with("l2_")
        || segment_id.starts_with("l3_")
        || segment_id.starts_with("compacted_")
}

fn collect_live_segment_ids_for_backcheck_within_horizon(
    nano: &nanosiem_search::NanoOcsfBackend,
    horizon_cutoff_ms: i64,
) -> std::collections::HashSet<String> {
    let Ok(meta_snap) = nano.metadata_snapshot() else {
        return std::collections::HashSet::new();
    };
    meta_snap
        .hot_segments
        .into_iter()
        .filter(|s| s.max_event_time_ms >= horizon_cutoff_ms)
        .map(|s| s.segment_id)
        .chain(
            meta_snap
                .cold_segments
                .into_iter()
                .filter(|c| c.max_event_time_ms >= horizon_cutoff_ms)
                .map(|c| c.segment_id),
        )
        .collect()
}

pub(crate) fn collect_backcheck_segment_meta(
    nano: &nanosiem_search::NanoOcsfBackend,
) -> Vec<BackcheckSegmentMeta> {
    let Ok(meta_snap) = nano.metadata_snapshot() else {
        return Vec::new();
    };
    let mut out: Vec<BackcheckSegmentMeta> = meta_snap
        .hot_segments
        .into_iter()
        .map(|seg| BackcheckSegmentMeta {
            segment_id: seg.segment_id,
            tenant_id: seg.tenant_id,
            class_uid: seg.class_uid,
            min_event_time_ms: seg.min_event_time_ms,
            max_event_time_ms: seg.max_event_time_ms,
            compaction_level: seg.compaction_level,
            created_at_ms: seg.created_at_ms,
            tenant_ids: seg.tenant_ids,
        })
        .collect();
    for cold in meta_snap.cold_segments {
        let tenant_id = cold
            .tenant_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "default".to_string());
        out.push(BackcheckSegmentMeta {
            segment_id: cold.segment_id,
            tenant_id,
            class_uid: cold.class_uid,
            min_event_time_ms: cold.min_event_time_ms,
            max_event_time_ms: cold.max_event_time_ms,
            compaction_level: 1,
            created_at_ms: cold.tiered_at_ms,
            tenant_ids: cold.tenant_ids,
        });
    }
    out
}

/// Scoped `(tenant_id, class_uid, ranges, completed_rules)` metadata for a pending/deferred
/// segment so when L1→L2 (or L2→L2) compaction replaces a pending segment, ONLY compacted
/// segments of the same `(tenant_id, class_uid)` have ONLY the overlapping pending sub-range(s)
/// evaluated — never disabling `can_skip_compacted` globally or re-scanning a full-day L2 span
/// (`NAN-6223`, Fable R2 P1-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingSegmentMeta {
    pub tenant_id: String,
    pub class_uid: u32,
    /// Sorted, merged non-overlapping `[min_ms, max_ms]` sub-ranges still pending evaluation.
    pub ranges: Vec<(i64, i64)>,
    /// Rule IDs that already completed evaluation (or determined no back-check work was needed)
    /// for this segment's pending ranges so repeated ticks / L2 re-compactions never re-scan them.
    pub completed_rules: std::collections::HashSet<String>,
    /// What normal runs have read of this segment.
    pub coverage: SegmentCoverage,
}

/// Which rows of a segment the normal runs of a rule read. Such rows need no late check, and a
/// second look in other windows could alert again (NAN-6345). In memory only: after a restart it
/// starts anew.
///
/// Nothing here trusts an event's own time to say that the event was seen. A row counts as read
/// only when a run that started after its segment showed up here covered the row's time. A failed
/// run does not move `last_run_at`, and a capped run moves it only as far as it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SegmentCoverage {
    first_seen_ms: i64,
    /// When the oldest rows here began to wait for a run. The 72 hours count from then, so a row
    /// does not get too old for the late check while it waits.
    since_ms: i64,
    /// Per rule, the latest time at which the next run to finish can start reading: the end of the
    /// run before it, or the time of the last tick while a run was going on.
    next_from: std::collections::HashMap<String, i64>,
    /// Set by the first run after the segment showed up: rows from here on are read by that run
    /// or by the ones after it.
    covered_from: std::collections::HashMap<String, i64>,
    /// Set for a segment merged from waiting ones: the event times each rule still has to read.
    /// Rules wait for different runs, so what one rule finished must not start again for it only
    /// because another rule still waited. A rule that is not listed reads all pending ranges.
    open: std::collections::HashMap<String, Vec<(i64, i64)>>,
}

impl SegmentCoverage {
    /// A run sees a segment only when it starts this long after the segment showed up here.
    const VISIBLE_MS: i64 = 5_000;

    /// How long rows wait for a run that is late, or for a rule that was switched off.
    const MAX_WAIT_MS: i64 = 24 * 3_600_000;

    fn new(now_ms: i64, since_ms: i64) -> Self {
        Self {
            first_seen_ms: now_ms,
            since_ms,
            next_from: Default::default(),
            covered_from: Default::default(),
            open: Default::default(),
        }
    }

    /// What `rule` has not read of a waiting segment with these pending `ranges`.
    fn open_ranges(&self, rule: &str, ranges: &[(i64, i64)]) -> Vec<(i64, i64)> {
        let below = self.covered_from.get(rule).map_or(i64::MAX, |from| from.saturating_sub(1));
        let open = self.open.get(rule).map_or(ranges, Vec::as_slice);
        open.iter().map(|&(lo, hi)| (lo, hi.min(below))).filter(|(lo, hi)| lo <= hi).collect()
    }

    /// The waiting rows of `old` are in this new segment now.
    fn take_over(&mut self, old: &Self) {
        self.since_ms = self.since_ms.min(old.since_ms);
        for (rule, from) in &old.next_from {
            if !old.covered_from.contains_key(rule) {
                let known = self.next_from.entry(rule.clone()).or_insert(*from);
                *known = (*known).max(*from);
            }
        }
    }

    /// Older events than this are too old for the late check.
    fn cutoff(&self, now_ms: i64, max_late_ms: i64) -> i64 {
        self.since_ms.max(now_ms.saturating_sub(Self::MAX_WAIT_MS)).saturating_sub(max_late_ms)
    }

    /// `true` while a rule outside `active` (switched off for now) has not read the rows.
    fn waits_for_other_rule(
        &self,
        active: &std::collections::HashSet<&str>,
        completed: &std::collections::HashSet<String>,
        now_ms: i64,
    ) -> bool {
        now_ms.saturating_sub(self.since_ms) < Self::MAX_WAIT_MS
            && self.next_from.keys().any(|rule| {
                !active.contains(rule.as_str())
                    && !completed.contains(rule)
                    && !self.covered_from.contains_key(rule)
            })
    }

    /// `(limit, waiting)`: rows from `limit` on are read, or will be by the next run while
    /// `waiting`. That is judged by the window of the run that is due next. When it is late or
    /// fails, `limit` moves on, and the late check reads the rows that fell out of the window.
    fn limit(
        &mut self,
        spec: &nanosiem_search::nano_ocsf::NanoOcsfRuleSpec,
        last_run_ms: i64,
        lookback_ms: i64,
        overlap_ms: i64,
        now_ms: i64,
    ) -> (i64, bool) {
        if let Some(from) = self.covered_from.get(&spec.id) {
            return (*from, false);
        }
        let known = self.next_from.get(&spec.id).copied();
        if last_run_ms < self.first_seen_ms.saturating_add(Self::VISIBLE_MS) {
            let next_from = if spec.claimed_in_flight { now_ms } else { last_run_ms };
            self.next_from.insert(spec.id.clone(), next_from);
            let next_run_ms = match spec.next_run_at_ms {
                Some(due) if !spec.claimed_in_flight => due.max(now_ms),
                _ => now_ms,
            };
            let limit =
                next_run_ms.saturating_sub(lookback_ms).min(last_run_ms.saturating_sub(overlap_ms));
            return (limit, true);
        }
        let mut from = known.unwrap_or(self.first_seen_ms).saturating_sub(overlap_ms);
        if !spec.last_run_partial {
            from = from.min(last_run_ms.saturating_sub(lookback_ms));
        }
        let catchup_ms = (nanosiem_search::nano_ocsf::detections::DEFAULT_MAX_CATCHUP_SECS as i64)
            .saturating_mul(1_000)
            .max(lookback_ms);
        let from = from.max(now_ms.saturating_sub(catchup_ms));
        self.covered_from.insert(spec.id.clone(), from);
        (from, false)
    }
}

/// `true` for a segment that was written from other segments, so its rows are not new.
fn is_rewritten_segment(segment_id: &str, compaction_level: u8) -> bool {
    is_compacted_segment_for_backcheck(segment_id, compaction_level)
        || segment_id.starts_with("l1_")
        || segment_id.starts_with("l0_gdpr_")
}

/// Sort and merge overlapping/adjacent `[min_ms, max_ms]` event-time intervals (`NAN-6223`).
fn merge_event_time_ranges(mut ranges: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    ranges.retain(|&(lo, hi)| lo <= hi);
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        merged.push((lo, hi));
    }
    merged
}

/// Non-dropping per-`(segment_id, rule_id, window_start_ms)` back-check watermark state
/// matching `NanoOcsfDetectionRunner::tick` (`detections.rs:887-914`, `NEW-P0-4`) and
/// durably persisted in PostgreSQL `nanostore_tier1_backcheck_watermarks` (`W10-P1-5`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ScheduledBackcheckState {
    pub seen_segment_ids: std::collections::HashSet<String>,
    /// `segment_id -> rule_id -> set of successfully evaluated bucket_start_ms`.
    pub pending_segment_evaluated:
        std::collections::HashMap<String, std::collections::HashMap<String, std::collections::HashSet<i64>>>,
    /// In-memory scoped metadata (`tenant_id`, `class_uid`, pending sub-ranges, completed rules)
    /// for segments currently in `pending_segment_evaluated` (`NAN-6223`, Fable R2 P1-1).
    pub pending_segment_meta: std::collections::HashMap<String, PendingSegmentMeta>,
    /// Timestamp (`now_ms`) of the most recent completed back-check tick, persisted on the
    /// `__bootstrap__` sentinel row (`window_start_ms`) so compacted `l2_*` segments are only
    /// auto-skipped during continuous healthy operation when no pending L1 was interrupted (Opus `H2`).
    pub last_tick_ms: Option<i64>,
    /// Arrival times read so far after an outage, when there are too many segments for one tick.
    pub arrival_times: ArrivalTimes,
    pub pace: LateCheckPace,
}

/// Shares the windows of a tick between rules, so one rule with many late events does not keep the
/// others waiting. In memory only.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LateCheckPace {
    /// Whose turn it was last: the tenant, and the rule of each tenant.
    last_tenant: Option<String>,
    last_rule: std::collections::BTreeMap<String, String>,
    /// Rules at the alert limit: ticks in a row, and until when the rule waits.
    storms: std::collections::BTreeMap<String, (u32, i64)>,
}

impl LateCheckPace {
    /// Like normal runs: ten in a row at the alert limit, then a pause.
    const STORM_TICKS: u32 = 10;
    const STORM_PAUSE_MS: i64 = 15 * 60_000;

    fn waits(&self, rule: &str, now_ms: i64) -> bool {
        self.storms.get(rule).is_some_and(|&(_, until)| now_ms < until)
    }

    fn note(&mut self, rule: &str, at_limit: bool, now_ms: i64) {
        if !at_limit {
            self.storms.remove(rule);
            return;
        }
        let (ticks, until) = self.storms.entry(rule.to_string()).or_default();
        *ticks += 1;
        if *ticks >= Self::STORM_TICKS {
            (*ticks, *until) = (0, now_ms.saturating_add(Self::STORM_PAUSE_MS));
            tracing::warn!(
                rule_id = %rule,
                "A rule reached the alert limit in ten late checks in a row; its late check goes on in 15 minutes"
            );
        }
    }

    /// Give out `cap` windows in turns: one tenant after the other, and in each tenant one rule
    /// after the other. The oldest window of a rule goes first.
    fn share(
        &mut self,
        wanted: &std::collections::BTreeMap<usize, std::collections::BTreeSet<(i64, i64)>>,
        specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
        cap: usize,
    ) -> std::collections::BTreeSet<(usize, i64, i64)> {
        use std::collections::{BTreeMap, VecDeque};
        let mut tenants: BTreeMap<&str, BTreeMap<&str, (usize, VecDeque<(i64, i64)>)>> =
            BTreeMap::new();
        for (&idx, windows) in wanted.iter().filter(|(_, windows)| !windows.is_empty()) {
            let tenant = specs[idx].tenant_id.as_deref().unwrap_or("");
            let windows = windows.iter().copied().collect();
            tenants.entry(tenant).or_default().insert(&specs[idx].id, (idx, windows));
        }
        self.last_rule.retain(|tenant, _| tenants.contains_key(tenant.as_str()));
        fn in_turn<'a, T>(items: BTreeMap<&'a str, T>, last: Option<&str>) -> VecDeque<(&'a str, T)> {
            let (mut next, before): (VecDeque<_>, VecDeque<_>) =
                items.into_iter().partition(|(id, _)| last.is_none_or(|last| *id > last));
            next.extend(before);
            next
        }
        let mut queue: VecDeque<_> = in_turn(tenants, self.last_tenant.as_deref())
            .into_iter()
            .map(|(tenant, rules)| {
                (tenant, in_turn(rules, self.last_rule.get(tenant).map(String::as_str)))
            })
            .collect();
        let mut out = std::collections::BTreeSet::new();
        while out.len() < cap {
            let Some((tenant, mut rules)) = queue.pop_front() else { break };
            if let Some((rule, (idx, mut windows))) = rules.pop_front() {
                out.extend(windows.pop_front().map(|(start, end)| (idx, start, end)));
                self.last_tenant = Some(tenant.to_string());
                self.last_rule.insert(tenant.to_string(), rule.to_string());
                if !windows.is_empty() {
                    rules.push_back((rule, (idx, windows)));
                }
            }
            if !rules.is_empty() {
                queue.push_back((tenant, rules));
            }
        }
        out
    }
}

/// The late rows of new segments, read a limited number of segments per tick. In memory only:
/// `last_tick_ms` stays where it was until all are read, so a restart starts this read again.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ArrivalTimes {
    /// `None` for a segment that could not be read.
    read: std::collections::HashMap<String, Option<Vec<(i64, i64)>>>,
    ticks: usize,
}

impl ArrivalTimes {
    pub(crate) const SEGMENTS_PER_TICK: usize = 256;

    /// Grows a little with every tick, so a node that writes many segments also comes to an end.
    fn limit(&self) -> usize {
        Self::SEGMENTS_PER_TICK + self.ticks * Self::SEGMENTS_PER_TICK / 4
    }
}

impl ScheduledBackcheckState {
    pub(crate) fn from_seen(seen_segment_ids: std::collections::HashSet<String>) -> Self {
        Self {
            seen_segment_ids,
            pending_segment_evaluated: std::collections::HashMap::new(),
            pending_segment_meta: std::collections::HashMap::new(),
            last_tick_ms: None,
            arrival_times: ArrivalTimes::default(),
            pace: LateCheckPace::default(),
        }
    }

    /// Compare only tracked segment/window watermarks, ignoring `last_tick_ms` so a
    /// quiet 15s tick does not trigger a full-catalog PostgreSQL upsert storm (`D30-15`).
    pub(crate) fn watermarks_equal(&self, other: &Self) -> bool {
        self.seen_segment_ids == other.seen_segment_ids
            && self.pending_segment_evaluated == other.pending_segment_evaluated
    }
}

/// Coalesce `last_tick_ms`-only heartbeat updates to once every 5 minutes (`D30-15`).
pub(crate) const TIER1_BACKCHECK_HEARTBEAT_PERSIST_INTERVAL_MS: i64 = 5 * 60 * 1_000;

pub(crate) fn should_persist_tier1_backcheck_heartbeat(
    last_persisted_tick_ms: Option<i64>,
    now_ms: i64,
) -> bool {
    match last_persisted_tick_ms {
        None => true,
        Some(prev) => now_ms.saturating_sub(prev) >= TIER1_BACKCHECK_HEARTBEAT_PERSIST_INTERVAL_MS,
    }
}

/// Process-wide guard preventing repeated `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`
/// DDL locks on `nanostore_tier1_backcheck_watermarks` every 15 seconds (`D30-15`).
static TIER1_BACKCHECK_TABLE_VERIFIED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("42P01")
    )
}

/// Sentinel marker stored in `nanostore_tier1_backcheck_watermarks` once a cluster has
/// completed its initial bootstrap so future restarts never re-seed downtime-arrived
/// segments as already seen even if all previously tracked segments rolled off.
const TIER1_BACKCHECK_BOOTSTRAP_SENTINEL: &str = "__bootstrap__";
const TIER1_BACKCHECK_SEEN_RULE_SENTINEL: &str = "__segment_seen__";
/// Pseudo rule of a segment that still waits for its check; the "window" is the time since when.
/// An older version reads it as a window of a rule that does not exist.
const TIER1_BACKCHECK_SINCE_SENTINEL: &str = "__pending_since__";

/// Single PostgreSQL watermark row mirroring `nanostore_tier1_backcheck_watermarks`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Tier1BackcheckWatermarkRow {
    pub segment_id: String,
    pub rule_id: String,
    pub window_start_ms: i64,
    pub segment_completed: bool,
}

/// Pure hydration function turning persisted PostgreSQL watermark rows + currently live
/// segment IDs into `(state, bootstrapped_fresh)` (`NAN-6063` / `W10-P1-5`).
///
/// - When `rows` is empty (fresh install / first run): seeds all `live_segment_ids` as seen
///   to avoid a 72-hour historical back-check storm on pre-existing data, returning `bootstrapped = true`.
/// - When `rows` is non-empty (restart after prior run): restores completed `seen_segment_ids`
///   and partially drained `pending_segment_evaluated` windows for still-live segments, prunes
///   vanished/compacted segments, and leaves any segment that arrived during downtime UN-SEEN
///   so its 72h back-check runs on the very next tick!
pub(crate) fn hydrate_backcheck_state_from_rows(
    rows: &[Tier1BackcheckWatermarkRow],
    live_segment_ids: &std::collections::HashSet<String>,
) -> (ScheduledBackcheckState, bool) {
    if rows.is_empty() {
        return (
            ScheduledBackcheckState::from_seen(live_segment_ids.clone()),
            true,
        );
    }

    let mut state = ScheduledBackcheckState::default();
    for row in rows {
        if row.segment_id == TIER1_BACKCHECK_BOOTSTRAP_SENTINEL {
            if row.window_start_ms > 0 {
                state.last_tick_ms = Some(row.window_start_ms);
            }
            continue;
        }
        // A segment that waited and was merged while jobs was down: its rows are in another one now.
        if !live_segment_ids.contains(&row.segment_id)
            && row.rule_id != TIER1_BACKCHECK_SINCE_SENTINEL
        {
            continue;
        }
        if row.segment_completed || row.rule_id == TIER1_BACKCHECK_SEEN_RULE_SENTINEL {
            state.seen_segment_ids.insert(row.segment_id.clone());
        } else {
            state
                .pending_segment_evaluated
                .entry(row.segment_id.clone())
                .or_default()
                .entry(row.rule_id.clone())
                .or_default()
                .insert(row.window_start_ms);
        }
    }
    // Completed segments never carry stale pending windows.
    for seen in &state.seen_segment_ids {
        state.pending_segment_evaluated.remove(seen);
    }

    (state, false)
}

/// Serialize a [`ScheduledBackcheckState`] into deterministic PostgreSQL watermark rows
/// (always including the bootstrap sentinel row).
pub(crate) fn serialize_backcheck_watermark_rows(
    state: &ScheduledBackcheckState,
) -> Vec<Tier1BackcheckWatermarkRow> {
    let mut rows = Vec::with_capacity(
        1 + state.seen_segment_ids.len() + state.pending_segment_evaluated.len() * 4,
    );
    rows.push(Tier1BackcheckWatermarkRow {
        segment_id: TIER1_BACKCHECK_BOOTSTRAP_SENTINEL.to_string(),
        rule_id: TIER1_BACKCHECK_BOOTSTRAP_SENTINEL.to_string(),
        window_start_ms: state.last_tick_ms.unwrap_or(0),
        segment_completed: true,
    });
    for seg_id in &state.seen_segment_ids {
        rows.push(Tier1BackcheckWatermarkRow {
            segment_id: seg_id.clone(),
            rule_id: TIER1_BACKCHECK_SEEN_RULE_SENTINEL.to_string(),
            window_start_ms: -1,
            segment_completed: true,
        });
    }
    for (seg_id, rules) in &state.pending_segment_evaluated {
        if state.seen_segment_ids.contains(seg_id) {
            continue;
        }
        for (rule_id, windows) in rules {
            for &window_start_ms in windows {
                rows.push(Tier1BackcheckWatermarkRow {
                    segment_id: seg_id.clone(),
                    rule_id: rule_id.clone(),
                    window_start_ms,
                    segment_completed: false,
                });
            }
        }
    }
    rows
}

/// Ensure the PostgreSQL `nanostore_tier1_backcheck_watermarks` table exists
/// (mirrors `nanostore_tier0_watermarks` in `signals.rs`).
///
/// D30-15 (F-07): Fast-paths via `to_regclass(...)` without issuing DDL locks when
/// migration 413 already created the table, and caches readiness per process so the
/// 15s detection loop never runs `CREATE TABLE/INDEX IF NOT EXISTS` on steady-state ticks.
pub(crate) async fn ensure_tier1_backcheck_watermark_table(
    pool: &sqlx::PgPool,
) -> anyhow::Result<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.nanostore_tier1_backcheck_watermarks') IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    if !exists {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_tier1_backcheck_watermarks (
                segment_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                window_start_ms BIGINT NOT NULL,
                segment_completed BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (segment_id, rule_id, window_start_ms)
            )
            "#,
        )
        .execute(pool)
        .await?;
        sqlx::query(
            r#"
            CREATE INDEX IF NOT EXISTS idx_nanostore_tier1_backcheck_watermarks_segment
                ON nanostore_tier1_backcheck_watermarks (segment_id, segment_completed)
            "#,
        )
        .execute(pool)
        .await?;
    }
    TIER1_BACKCHECK_TABLE_VERIFIED.store(true, std::sync::atomic::Ordering::Release);
    Ok(())
}

/// Load persisted Tier-1 back-check watermarks from PostgreSQL on startup, or seed
/// and persist on initial bootstrap (`NAN-6063` / `W10-P1-5`).
pub(crate) async fn load_or_seed_tier1_backcheck_state(
    pool: &sqlx::PgPool,
    live_segment_ids: &std::collections::HashSet<String>,
) -> anyhow::Result<(ScheduledBackcheckState, bool)> {
    ensure_tier1_backcheck_watermark_table(pool).await?;
    let rows: Vec<Tier1BackcheckWatermarkRow> = sqlx::query_as(
        r#"
        SELECT segment_id, rule_id, window_start_ms, segment_completed
        FROM nanostore_tier1_backcheck_watermarks
        "#,
    )
    .fetch_all(pool)
    .await?;

    let (state, bootstrapped) = hydrate_backcheck_state_from_rows(&rows, live_segment_ids);
    if bootstrapped {
        persist_tier1_backcheck_state(pool, &state).await?;
    }
    Ok((state, bootstrapped))
}

/// Persist ONLY the 1-row `__bootstrap__` heartbeat timestamp (`D30-15`), avoiding
/// full-table segment array upserts when no segment watermarks changed.
pub(crate) async fn persist_tier1_backcheck_heartbeat(
    pool: &sqlx::PgPool,
    last_tick_ms: i64,
) -> anyhow::Result<()> {
    if !TIER1_BACKCHECK_TABLE_VERIFIED.load(std::sync::atomic::Ordering::Acquire) {
        ensure_tier1_backcheck_watermark_table(pool).await?;
    }
    let write_once = || async {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "DELETE FROM nanostore_tier1_backcheck_watermarks WHERE segment_id = $1 AND window_start_ms <> $2",
        )
        .bind(TIER1_BACKCHECK_BOOTSTRAP_SENTINEL)
        .bind(last_tick_ms)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            INSERT INTO nanostore_tier1_backcheck_watermarks
                (segment_id, rule_id, window_start_ms, segment_completed, updated_at)
            VALUES ($1, $1, $2, TRUE, NOW())
            ON CONFLICT (segment_id, rule_id, window_start_ms) DO UPDATE SET
                updated_at = NOW()
            "#,
        )
        .bind(TIER1_BACKCHECK_BOOTSTRAP_SENTINEL)
        .bind(last_tick_ms)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<(), sqlx::Error>(())
    };

    match write_once().await {
        Ok(()) => Ok(()),
        Err(err) if is_pg_undefined_table(&err) => {
            ensure_tier1_backcheck_watermark_table(pool).await?;
            write_once().await?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Atomically persist the full Tier-1 back-check watermark snapshot inside a single
/// PostgreSQL transaction (batched `UNNEST` upsert, zero N+1 round trips) (`W10-P1-5` / `D30-15`).
pub(crate) async fn persist_tier1_backcheck_state(
    pool: &sqlx::PgPool,
    state: &ScheduledBackcheckState,
) -> anyhow::Result<()> {
    if !TIER1_BACKCHECK_TABLE_VERIFIED.load(std::sync::atomic::Ordering::Acquire) {
        ensure_tier1_backcheck_watermark_table(pool).await?;
    }
    let rows = serialize_backcheck_watermark_rows(state);

    let mut seg_ids: Vec<String> = Vec::with_capacity(rows.len());
    let mut rule_ids: Vec<String> = Vec::with_capacity(rows.len());
    let mut window_starts: Vec<i64> = Vec::with_capacity(rows.len());
    let mut completed_flags: Vec<bool> = Vec::with_capacity(rows.len());
    for row in rows {
        seg_ids.push(row.segment_id);
        rule_ids.push(row.rule_id);
        window_starts.push(row.window_start_ms);
        completed_flags.push(row.segment_completed);
    }

    let mut live_seg_ids: Vec<String> = Vec::with_capacity(
        state.seen_segment_ids.len() + state.pending_segment_evaluated.len() + 1,
    );
    live_seg_ids.push(TIER1_BACKCHECK_BOOTSTRAP_SENTINEL.to_string());
    live_seg_ids.extend(state.seen_segment_ids.iter().cloned());
    for seg_id in state.pending_segment_evaluated.keys() {
        if !state.seen_segment_ids.contains(seg_id) {
            live_seg_ids.push(seg_id.clone());
        }
    }
    let completed_seg_ids: Vec<String> = state.seen_segment_ids.iter().cloned().collect();

    let persist_once = || async {
        // FP-4 / D30-15: Incremental upsert + retired/expired-segment prune instead of
        // full-table DELETE+INSERT on every tick.
        let mut tx = pool.begin().await?;
        sqlx::query(
            "DELETE FROM nanostore_tier1_backcheck_watermarks WHERE segment_id = $1 AND window_start_ms <> $2",
        )
        .bind(TIER1_BACKCHECK_BOOTSTRAP_SENTINEL)
        .bind(state.last_tick_ms.unwrap_or(0))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM nanostore_tier1_backcheck_watermarks WHERE segment_id <> $1 AND NOT (segment_id = ANY($2))",
        )
        .bind(TIER1_BACKCHECK_BOOTSTRAP_SENTINEL)
        .bind(&live_seg_ids)
        .execute(&mut *tx)
        .await?;

        if !completed_seg_ids.is_empty() {
            sqlx::query(
                "DELETE FROM nanostore_tier1_backcheck_watermarks WHERE segment_id = ANY($1) AND segment_completed = FALSE",
            )
            .bind(&completed_seg_ids)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO nanostore_tier1_backcheck_watermarks
                (segment_id, rule_id, window_start_ms, segment_completed, updated_at)
            SELECT seg_id, rule_id, win_start, completed, NOW()
            FROM UNNEST($1::text[], $2::text[], $3::bigint[], $4::bool[])
                AS t(seg_id, rule_id, win_start, completed)
            ON CONFLICT (segment_id, rule_id, window_start_ms) DO UPDATE SET
                segment_completed = EXCLUDED.segment_completed,
                updated_at = NOW()
            WHERE nanostore_tier1_backcheck_watermarks.segment_completed IS DISTINCT FROM EXCLUDED.segment_completed
            "#,
        )
        .bind(&seg_ids)
        .bind(&rule_ids)
        .bind(&window_starts)
        .bind(&completed_flags)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok::<(), sqlx::Error>(())
    };

    match persist_once().await {
        Ok(()) => Ok(()),
        Err(err) if is_pg_undefined_table(&err) => {
            ensure_tier1_backcheck_watermark_table(pool).await?;
            persist_once().await?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Alerts of one late window, and whether the alert limit left some for the next tick.
type LateWindowAlerts = (Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, bool);

/// Batch-evaluate multiple rules sharing the exact same historical back-check bucket
/// `[b_start, b_end_exclusive)` (strict half-open interval where `b_end_exclusive = b_end + 1`)
/// via `NanoOcsfDetectionRunner::tick`'s shared stripe scan (`NEW-P0-4`, `W10-P1-6`, `W10-P2-2`).
///
/// Explicitly pins each rule query to `event_time_ms>=b_start event_time_ms<b_end_exclusive`
/// so `tick`'s integer-second lookback calculation (`b_end - span_secs * 1000 = b_start - 1`)
/// can NEVER overlap the previous bucket's final millisecond (`b_start - 1`).
fn evaluate_backcheck_bucket_shared(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    rule_indices: &[usize],
    b_start: i64,
    b_end: i64,
    config: &nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig,
) -> anyhow::Result<std::collections::HashMap<usize, Result<LateWindowAlerts, String>>> {
    use nanosiem_search::nano_ocsf::detections::{
        compute_alert_dedup_hash, NanoOcsfDetectionRunner, NanoOcsfRuleSpec,
    };
    use std::collections::HashMap;

    let b_end_exclusive = b_end.saturating_add(1);
    let span_ms = b_end_exclusive.saturating_sub(b_start).max(1);
    let span_secs = ((span_ms.saturating_add(999)) / 1_000).max(1) as u64;
    let mut id_to_idx: HashMap<String, usize> = HashMap::with_capacity(rule_indices.len());
    let bucket_specs: Vec<NanoOcsfRuleSpec> = rule_indices
        .iter()
        .map(|&idx| {
            let mut s = specs[idx].clone();
            s.lookback_secs = span_secs;
            let replay_safe = append_exclude_nano_replay_filter(&s.npl_query);
            s.npl_query =
                constrain_npl_query_to_half_open_window(&replay_safe, b_start, b_end_exclusive);
            id_to_idx.insert(s.id.clone(), idx);
            s
        })
        .collect();

    let cfg = config.clone().with_max_late_arrival_hours(0).with_dedup_cache_capacity(0);
    let batch_runner = NanoOcsfDetectionRunner::with_config(Arc::clone(nano), cfg);
    // `NanoOcsfDetectionRunner::tick` prunes segments in metadata first via `metadata_snapshot()`
    // and lazily resolves ONLY surviving hot `.seg` + cold Parquet segments for `[b_start, b_end]`.
    let mut report = batch_runner.tick(&bucket_specs, b_end)?;
    report.alerts = filter_out_replay_alerts(report.alerts);

    let mut per_rule_alerts: HashMap<usize, Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>> =
        HashMap::new();
    for mut alert in report.alerts {
        if let Some(&idx) = id_to_idx.get(&alert.rule_id) {
            alert.is_late_arrival_backcheck = true;
            alert.window_start_ms = b_start;
            alert.window_end_ms = b_end;
            alert.window_bucket_start_ms = b_start;
            // NAN-6223: Preserve PerEvent event-id dedup hashes so overlapping normal + backcheck
            // PerEvent alerts deduplicate 1:1 instead of collapsing onto a bucket hash.
            if specs[idx].alert_mode != nanosiem_core::models::AlertMode::PerEvent {
                alert.dedup_hash = compute_alert_dedup_hash(
                    &alert.rule_id,
                    alert.tenant_id.as_deref(),
                    &alert.entity_key,
                    b_start,
                );
            }
            per_rule_alerts.entry(idx).or_default().push(alert);
        }
    }

    let mut per_rule_errors: HashMap<usize, String> = HashMap::new();
    for err in report.errors {
        if let Some(&idx) = id_to_idx.get(&err.rule_id) {
            per_rule_errors.entry(idx).or_insert(err.error);
        }
    }

    let mut out = HashMap::with_capacity(rule_indices.len());
    for &idx in rule_indices {
        if let Some(err_msg) = per_rule_errors.remove(&idx) {
            out.insert(idx, Err(err_msg));
        } else {
            let more = report.rules_with_more_alerts.contains(&specs[idx].id);
            out.insert(idx, Ok((per_rule_alerts.remove(&idx).unwrap_or_default(), more)));
        }
    }
    Ok(out)
}

/// Evaluate 72-hour late-arrival historical buckets ONLY for newly arrived late segments on
/// scheduled log rules, returning `(updated_state, backcheck_alerts, windows_evaluated)`.
///
/// Guarantees (`NEW-P0-4`, `W10-P1-5`, `W10-P1-6`, `W10-P2-2`):
/// - Plans windows from `collect_backcheck_segment_meta(nano)` (ready for 1-line `metadata_snapshot()`
///   swap via `COORDINATOR MERGE HOOK (W12-SCHED-PRUNE)`).
/// - Tracks per-`(segment_id, rule_id, window_start_ms)` completion cleanly across ticks & PG restarts.
/// - NEVER promotes `seg_id` into `seen_segment_ids` if any of its backcheck windows hit `cap`
///   (`max_backcheck_windows_per_tick`, default `64`) OR returned `Err(...)`.
/// - Evaluates strict half-open `[b_start, b_start + lookback_ms)` buckets (zero 1ms boundary overlap).
/// - Excludes `_nano_replay == true` migration replay rows on both single-rule and shared-bucket paths.
/// - Never evaluates normal current windows so scheduled rules strictly follow their `schedule_cron`
///   / `SKIP LOCKED` cadence without double-firing.
pub(crate) fn run_late_arrival_backchecks_for_scheduled_rules(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    runner: &nanosiem_search::nano_ocsf::NanoOcsfDetectionRunner,
    specs: &[nanosiem_search::nano_ocsf::NanoOcsfRuleSpec],
    prev_state: &ScheduledBackcheckState,
    config: &nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig,
    now_ms: i64,
) -> anyhow::Result<(
    ScheduledBackcheckState,
    Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>,
    usize,
)> {
    use nano_spool::detection::extract_class_uid_hint;
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_search::nano_ocsf::detections::{
        bucket_floor_ms, DEFAULT_MAX_CATCHUP_SECS, DEVIATION_WATERMARK_OVERLAP_BUFFER_MS,
        OCSF_CLASS_DEVIATION, WATERMARK_OVERLAP_BUFFER_MS,
    };
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
    /// Visibility margin (`5s`) around `rule.last_run_at` so segments committed just before a
    /// scheduled run (while a search pod's catalog snapshot had not yet refreshed) are still
    /// eligible for late-arrival back-check (`NAN-6223`).
    const CATALOG_VISIBILITY_MARGIN_MS: i64 = 5_000;
    /// Bounded hold window (`10s` = `2 * CATALOG_VISIBILITY_MARGIN_MS`) keeping freshly committed
    /// high-lag Multi-VM segments pending until any concurrent scheduled run can no longer read a
    /// pre-commit catalog snapshot (in-flight runs that started earlier are independently protected
    /// by `spec.claimed_in_flight`, `NAN-6223`).
    const INFLIGHT_HIGH_LAG_HOLD_MS: i64 = 10_000;
    /// A segment spanning more than this may hold long stretches without events.
    const WIDE_SEGMENT_MS: i64 = 600_000;
    const WIDE_SEGMENTS_PER_TICK: usize = 64;
    /// Events further apart than this are separate ranges.
    const EVENT_GAP_MS: i64 = 60_000;
    const MAX_RANGES_PER_SEGMENT: usize = 256;
    /// Rows of a merged segment that arrived this long before the last tick are checked too: a
    /// row is visible only some time after it arrived.
    const MERGED_ARRIVAL_MARGIN_MS: i64 = 120_000;
    /// Rows of merged segments that arrived within this time after their event need no check. A
    /// run reads again what is up to 30 seconds older than the run before it, so it finds every
    /// event that rules can see within 30 seconds. Until then an event needs this delay, up to 15
    /// seconds in the ingest buffer (`ADAPTIVE_HIGH_FLUSH_SECS`) and 5 seconds to show up in the
    /// catalog (`CATALOG_VISIBILITY_MARGIN_MS`). That leaves 5 seconds for clocks that differ.
    const ON_TIME_MS: i64 = 5_000;
    const _: () = assert!(
        ON_TIME_MS
            + nano_spool::storage::adaptive_flush::ADAPTIVE_HIGH_FLUSH_SECS as i64 * 1_000
            + CATALOG_VISIBILITY_MARGIN_MS
            < WATERMARK_OVERLAP_BUFFER_MS
    );

    // D30-15 (F-07): Bound tracked watermark segments strictly to the late-arrival
    // lookback horizon (`max_late_arrival_hours`, default 72h). Segments older than
    // `late_cutoff_ms` can never trigger a late-arrival back-check and MUST be pruned
    // rather than retained across 90-365d retention catalogs.
    let all_segment_metas = collect_backcheck_segment_meta(nano);
    let max_late_ms = (config.max_late_arrival_hours as i64).saturating_mul(3_600_000);
    let late_cutoff_ms = now_ms.saturating_sub(max_late_ms);

    // Fable R2 P1-1: Track disappeared pending segments per `(tenant_id, class_uid)` with their
    // exact pending `[min_ms, max_ms]` sub-ranges, already-evaluated `(rule_id, bucket)` map, and
    // already-completed `rule_id`s. Only fail closed globally (`had_unknown_disappeared_pending`)
    // if a persisted pending segment vanished across a restart before its in-memory metadata was
    // populated.
    struct DisappearedPending {
        ranges: Vec<(i64, i64)>,
        evaluated: HashMap<String, HashSet<i64>>,
        completed_rules: HashSet<String>,
        coverage: SegmentCoverage,
    }
    let mut disappeared_by_key: HashMap<(String, u32), Vec<DisappearedPending>> = HashMap::new();
    let mut had_unknown_disappeared_pending = false;
    let mut unknown_since: Option<i64> = None;
    {
        let all_live_ids: HashSet<&str> = all_segment_metas
            .iter()
            .map(|meta| meta.segment_id.as_str())
            .collect();
        for (seg_id, eval_map) in &prev_state.pending_segment_evaluated {
            if all_live_ids.contains(seg_id.as_str()) {
                continue;
            }
            if let Some(pmeta) = prev_state.pending_segment_meta.get(seg_id) {
                let live_ranges: Vec<(i64, i64)> = pmeta
                    .ranges
                    .iter()
                    .copied()
                    .filter(|&(_, hi)| hi >= pmeta.coverage.cutoff(now_ms, max_late_ms))
                    .collect();
                if !live_ranges.is_empty() {
                    disappeared_by_key
                        .entry((pmeta.tenant_id.clone(), pmeta.class_uid))
                        .or_default()
                        .push(DisappearedPending {
                            ranges: live_ranges,
                            evaluated: eval_map.clone(),
                            completed_rules: pmeta.completed_rules.clone(),
                            coverage: pmeta.coverage.clone(),
                        });
                }
            } else {
                had_unknown_disappeared_pending = true;
                let since = eval_map.get(TIER1_BACKCHECK_SINCE_SENTINEL).into_iter().flatten();
                unknown_since = since.copied().chain(unknown_since).min();
            }
        }
    }
    // Rows that wait for a run keep the time limit they had when they arrived, also when their
    // segment was merged or jobs restarted meanwhile.
    let since = |id: &str| -> Option<i64> {
        let since = prev_state.pending_segment_evaluated.get(id)?.get(TIER1_BACKCHECK_SINCE_SENTINEL)?;
        since.iter().min().copied()
    };
    let lost_pending = had_unknown_disappeared_pending || !disappeared_by_key.is_empty();
    let segment_metas: Vec<BackcheckSegmentMeta> = all_segment_metas
        .into_iter()
        .filter(|meta| {
            let waited = match since(&meta.segment_id) {
                Some(since) => (now_ms - since).clamp(0, SegmentCoverage::MAX_WAIT_MS),
                None if lost_pending && is_rewritten_segment(&meta.segment_id, meta.compaction_level) => {
                    SegmentCoverage::MAX_WAIT_MS
                }
                None => 0,
            };
            meta.max_event_time_ms >= late_cutoff_ms.saturating_sub(waited)
        })
        .collect();
    let mut merged: HashMap<String, SegmentCoverage> = HashMap::new();
    let active_segment_ids: HashSet<String> = segment_metas
        .iter()
        .map(|meta| meta.segment_id.clone())
        .collect();

    let mut next_state = prev_state.clone();
    next_state.last_tick_ms = Some(now_ms);
    next_state
        .seen_segment_ids
        .retain(|id| active_segment_ids.contains(id));
    next_state
        .pending_segment_evaluated
        .retain(|id, _| active_segment_ids.contains(id));
    next_state
        .pending_segment_meta
        .retain(|id, _| active_segment_ids.contains(id));

    // Backfill in-memory `pending_segment_meta` for still-live pending segments hydrated from PG.
    for meta in &segment_metas {
        if next_state.pending_segment_evaluated.contains_key(&meta.segment_id) {
            next_state
                .pending_segment_meta
                .entry(meta.segment_id.clone())
                .or_insert_with(|| PendingSegmentMeta {
                    tenant_id: meta.tenant_id.clone(),
                    class_uid: meta.class_uid,
                    ranges: vec![(meta.min_event_time_ms, meta.max_event_time_ms)],
                    completed_rules: HashSet::new(),
                    coverage: SegmentCoverage::new(
                        now_ms,
                        since(&meta.segment_id).unwrap_or(now_ms),
                    ),
                });
        }
    }

    if specs.is_empty() {
        next_state.pending_segment_meta.retain(|_, m| {
            m.coverage.waits_for_other_rule(&HashSet::new(), &m.completed_rules, now_ms)
        });
        for meta in &segment_metas {
            if !next_state.pending_segment_meta.contains_key(&meta.segment_id) {
                next_state.pending_segment_evaluated.remove(&meta.segment_id);
                next_state.seen_segment_ids.insert(meta.segment_id.clone());
            }
        }
        return Ok((next_state, Vec::new(), 0));
    }

    // A merged segment is new by name only. But a late event can be merged before any tick saw
    // the segment it came in, so look for rows that arrived late since the last tick (NAN-6345).
    // After downtime the same goes for every segment: the catch-up of the normal runs reads the
    // events that arrived on time. Past the catch-up horizon everything is checked.
    let known_since_ms = prev_state.last_tick_ms.filter(|&tick| {
        let gap_ms = now_ms.saturating_sub(tick);
        gap_ms <= (DEFAULT_MAX_CATCHUP_SECS as i64).saturating_mul(1_000)
    });
    let after_downtime = known_since_ms.is_some_and(|tick| now_ms.saturating_sub(tick) > 60_000);
    let ArrivalTimes { read: mut late_rows, ticks } = std::mem::take(&mut next_state.arrival_times);
    let mut may_read = prev_state.arrival_times.limit();
    let mut unread = false;
    if let Some(tick) = known_since_ms {
        // A segment that still waited for its check at a restart may be in the merge.
        let merged_since_ms = if had_unknown_disappeared_pending {
            i64::MIN
        } else {
            tick.saturating_sub(MERGED_ARRIVAL_MARGIN_MS)
        };
        // Being on time proves nothing for rows of an outage, or of a segment that still waited:
        // no run may have read them. While `unread` the position stays, so this holds until all
        // steps are done. A segment that was not merged holds only rows of the outage.
        let min_delay_ms = if had_unknown_disappeared_pending || after_downtime {
            i64::MIN
        } else {
            ON_TIME_MS
        };
        for (merged, arrived_since_ms, min_delay_ms) in
            [(true, merged_since_ms, min_delay_ms), (false, i64::MIN, i64::MIN)]
        {
            let mut ids: Vec<String> = segment_metas
                .iter()
                .filter(|m| {
                    m.class_uid != OCSF_CLASS_DEVIATION
                        && !late_rows.contains_key(&m.segment_id)
                        && is_rewritten_segment(&m.segment_id, m.compaction_level) == merged
                        && (merged || after_downtime)
                        && !next_state.seen_segment_ids.contains(&m.segment_id)
                        && !next_state.pending_segment_meta.contains_key(&m.segment_id)
                })
                .map(|m| m.segment_id.clone())
                .collect();
            unread |= ids.len() > may_read;
            ids.truncate(may_read);
            may_read -= ids.len();
            if ids.is_empty() {
                continue;
            }
            let ids: HashSet<String> = ids.into_iter().collect();
            let late = nanosiem_search::nano_ocsf::backend::LateRows {
                arrived_since_ms,
                min_delay_ms,
            };
            let mut found = nano
                .segment_event_time_ranges(&ids, EVENT_GAP_MS, MAX_RANGES_PER_SEGMENT, Some(late))
                .unwrap_or_else(|error| {
                    tracing::warn!(
                        %error,
                        "Reading arrival times of new segments failed; checking their whole time range"
                    );
                    HashMap::new()
                });
            for id in ids {
                let ranges = found.remove(&id);
                if ranges.is_none() {
                    // Merged or removed meanwhile: its successor has another name and is read then.
                    tracing::warn!(
                        segment_id = %id,
                        "Arrival times of a segment could not be read; its whole time range is checked"
                    );
                }
                late_rows.insert(id, ranges);
            }
        }
    }
    if unread {
        // After an outage. Nothing is checked and no position moves until all are read.
        let mut state = prev_state.clone();
        state.arrival_times = ArrivalTimes { read: late_rows, ticks: ticks + 1 };
        return Ok((state, Vec::new(), 0));
    }

    // Pair each candidate unseen segment with its exact `(eval_ranges, completed_rules)` scope.
    let mut new_segments: Vec<(&BackcheckSegmentMeta, Vec<(i64, i64)>, HashSet<String>)> =
        Vec::new();
    for meta in &segment_metas {
        if next_state.seen_segment_ids.contains(&meta.segment_id) {
            continue;
        }
        if let Some(existing) = next_state.pending_segment_meta.get(&meta.segment_id).cloned() {
            new_segments.push((meta, existing.ranges, existing.completed_rules));
            continue;
        }
        if let Some(late) = late_rows.get(&meta.segment_id) {
            let mut overlapping_ranges: Vec<(i64, i64)> = Vec::new();
            // Fable R3 P1-1: Intersect (NEVER union!) already-evaluated `(rule_id, bucket)` sets
            // across co-compacted disappeared pending segments so a bucket is only skipped on the
            // compacted L2 if EVERY overlapping disappeared pending segment already evaluated it.
            let mut carried_eval: Option<HashMap<String, HashSet<i64>>> = None;
            let mut old_segments: Vec<&DisappearedPending> = Vec::new();

            if let Some(dps) = disappeared_by_key.get(&(meta.tenant_id.clone(), meta.class_uid)) {
                for dp in dps {
                    let mut dp_overlaps = false;
                    for &(r_min, r_max) in &dp.ranges {
                        if r_min <= meta.max_event_time_ms && r_max >= meta.min_event_time_ms {
                            dp_overlaps = true;
                            overlapping_ranges.push((
                                r_min.max(meta.min_event_time_ms),
                                r_max.min(meta.max_event_time_ms),
                            ));
                        }
                    }
                    if dp_overlaps {
                        old_segments.push(dp);
                        carried_eval = Some(match carried_eval {
                            None => dp.evaluated.clone(),
                            Some(prev) => {
                                let mut inter = HashMap::new();
                                for (rid, prev_buckets) in prev {
                                    if let Some(dp_buckets) = dp.evaluated.get(&rid) {
                                        let shared: HashSet<i64> = prev_buckets
                                            .intersection(dp_buckets)
                                            .copied()
                                            .collect();
                                        if !shared.is_empty() {
                                            inter.insert(rid, shared);
                                        }
                                    }
                                }
                                inter
                            }
                        });
                    }
                }
            }

            // A segment that could not be read may hold late events, so all of it is checked.
            let whole = vec![(meta.min_event_time_ms, meta.max_event_time_ms)];
            let late = late.as_ref().unwrap_or(&whole);
            if !late.is_empty() {
                // What an interrupted segment had finished says nothing about these rows.
                overlapping_ranges.extend(late);
                carried_eval = None;
            }
            let mut completed: HashSet<String> = HashSet::new();
            if !old_segments.is_empty() {
                let mut read = SegmentCoverage::new(now_ms, now_ms);
                let mut rules: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
                for old in &old_segments {
                    read.take_over(&old.coverage);
                    rules.extend(old.completed_rules.iter().map(String::as_str));
                    rules.extend(old.coverage.next_from.keys().map(String::as_str));
                }
                for rule in rules {
                    let mut open = late.clone();
                    for old in old_segments.iter().filter(|o| !o.completed_rules.contains(rule)) {
                        open.extend(old.coverage.open_ranges(rule, &old.ranges));
                    }
                    if open.is_empty() {
                        completed.insert(rule.to_string());
                    } else {
                        read.open.insert(rule.to_string(), merge_event_time_ranges(open));
                    }
                }
                merged.insert(meta.segment_id.clone(), read);
            }
            let scoped_ranges = merge_event_time_ranges(overlapping_ranges);
            if scoped_ranges.is_empty() {
                next_state.seen_segment_ids.insert(meta.segment_id.clone());
                next_state.pending_segment_evaluated.remove(&meta.segment_id);
                next_state.pending_segment_meta.remove(&meta.segment_id);
                continue;
            }

            if let Some(eval_map) = carried_eval.filter(|m| !m.is_empty()) {
                let target = next_state
                    .pending_segment_evaluated
                    .entry(meta.segment_id.clone())
                    .or_default();
                for (rid, buckets) in eval_map {
                    target.entry(rid).or_default().extend(buckets);
                }
            }
            new_segments.push((meta, scoped_ranges, completed));
            continue;
        }
        let span = (meta.min_event_time_ms, meta.max_event_time_ms);
        new_segments.push((meta, vec![span], HashSet::new()));
    }
    // One event stamped 71 hours back stretches a segment's range over 71 hours. Read where the
    // events really are, so only windows that received events are checked (NAN-6345).
    let wide: HashSet<String> = new_segments
        .iter()
        .filter(|(meta, ranges, _)| {
            *ranges == [(meta.min_event_time_ms, meta.max_event_time_ms)]
                && meta.max_event_time_ms - meta.min_event_time_ms > WIDE_SEGMENT_MS
        })
        .take(WIDE_SEGMENTS_PER_TICK)
        .map(|(meta, _, _)| meta.segment_id.clone())
        .collect();
    if !wide.is_empty() {
        match nano.segment_event_time_ranges(&wide, EVENT_GAP_MS, MAX_RANGES_PER_SEGMENT, None) {
            Ok(found) => {
                for (meta, ranges, _) in &mut new_segments {
                    if let Some(real) = found.get(&meta.segment_id).filter(|r| !r.is_empty()) {
                        *ranges = real.clone();
                    }
                }
            }
            Err(error) => tracing::warn!(
                %error,
                "Reading the event times of new segments failed; checking their whole time range"
            ),
        }
    }
    if new_segments.is_empty() {
        return Ok((next_state, Vec::new(), 0));
    }

    let cap = config.max_backcheck_windows_per_tick.max(1);

    let prepared: Vec<(usize, i64, i64, Option<u32>)> = specs
        .iter()
        .enumerate()
        .filter(|(_, s)| s.enabled)
        .map(|(idx, s)| {
            let lookback_ms = (s.lookback_secs.max(1) as i64).saturating_mul(1_000);
            let current_window_start = now_ms.saturating_sub(lookback_ms);
            let class_hint = s.class_uid_hint.or_else(|| {
                nano_spool::query::parse_npl(&s.npl_query)
                    .ok()
                    .and_then(|plan| extract_class_uid_hint(&plan.search))
                    // Fable P2-2: Never let a `dataset="logs"` query escalate into `class_uid=2099`
                    // (deviations); `2099` is ONLY allowed via explicit `spec.class_uid_hint`.
                    .filter(|&cls| cls != OCSF_CLASS_DEVIATION)
            });
            (idx, lookback_ms, current_window_start, class_hint)
        })
        .collect();

    // Per rule the windows it needs, at most as many as one tick can read.
    let mut wanted: BTreeMap<usize, BTreeSet<(i64, i64)>> = BTreeMap::new();
    let mut window_segments: HashMap<(usize, i64, i64), Vec<String>> = HashMap::new();
    let mut segment_has_remaining: HashMap<String, bool> = HashMap::new();
    let mut segment_rule_has_remaining: HashSet<(String, String)> = HashSet::new();
    let mut expired_segments: HashSet<String> = HashSet::new();

    let mut coverage: HashMap<String, SegmentCoverage> = HashMap::new();
    for (meta, eval_ranges, completed_rules) in &new_segments {
        let seg_id = &meta.segment_id;
        let read = coverage.entry(seg_id.clone()).or_insert_with(|| {
            next_state
                .pending_segment_meta
                .get(seg_id)
                .map_or_else(
                    || {
                        merged.remove(seg_id).unwrap_or_else(|| {
                            let rewritten = is_rewritten_segment(seg_id, meta.compaction_level);
                            let since = unknown_since.filter(|_| rewritten).unwrap_or(now_ms);
                            SegmentCoverage::new(now_ms, since)
                        })
                    },
                    |m| m.coverage.clone(),
                )
        });
        let late_cutoff_ms = read.cutoff(now_ms, max_late_ms);
        if meta.max_event_time_ms < late_cutoff_ms {
            expired_segments.insert(seg_id.clone());
            continue;
        }
        let seg_eval_map = next_state.pending_segment_evaluated.get(seg_id);

        for &(rule_idx, lookback_ms, current_window_start, class_hint) in &prepared {
            let spec = &specs[rule_idx];
            if completed_rules.contains(&spec.id) {
                continue;
            }
            if spec
                .tenant_id
                .as_deref()
                .is_some_and(|expected| expected != meta.tenant_id)
            {
                continue;
            }
            if class_hint.is_some_and(|cls| cls != meta.class_uid) {
                continue;
            }
            if class_hint.is_none()
                && (meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    || meta.class_uid == OCSF_CLASS_DEVIATION)
            {
                continue;
            }
            // NAN-6223: Determine the exact event-time range in `meta` that this rule may have
            // missed, rather than blindly skipping `>= now - lookback` and marking `meta` seen!
            let eff_created_t = if meta.created_at_ms > 0 {
                meta.created_at_ms
            } else {
                now_ms
            };
            let overlap_ms = if class_hint == Some(OCSF_CLASS_DEVIATION) {
                DEVIATION_WATERMARK_OVERLAP_BUFFER_MS
            } else {
                WATERMARK_OVERLAP_BUFFER_MS
            };
            let rule_eval_set = seg_eval_map.and_then(|m| m.get(&spec.id));

            let open = read.open.get(&spec.id).cloned();
            for &(range_min, range_max) in open.as_ref().unwrap_or(eval_ranges) {
                if range_max < late_cutoff_ms {
                    continue;
                }
                let (eff_max_opt, defer_mark_seen) = if let Some(last_run_ms) = spec.last_run_at_ms {
                    let committed_after_last_run =
                        eff_created_t.saturating_add(CATALOG_VISIBILITY_MARGIN_MS) >= last_run_ms;
                    // Fable P1-2: Strict exclusive upper bound below the next scheduled run's overlap
                    // window (`last_run_ms - overlap_ms - 1`). Routine on-time segments inside
                    // `[last_run_ms - overlap_ms .. last_run_ms)` are handled by the normal scheduler's
                    // 30s/90s overlap (respecting `alert_cooldown_minutes` and preserving the 64-window
                    // back-check cap for genuine late arrivals!).
                    let overlap_floor_excl = last_run_ms.saturating_sub(overlap_ms).saturating_sub(1);
                    let backcheck_upper = if committed_after_last_run {
                        overlap_floor_excl
                    } else {
                        // Segment was already visible before `last_run_ms - margin`; only events
                        // older than `eff_created_t + margin - overlap_ms` (capped at
                        // `overlap_floor_excl`) could have been missed across watermark catch-up.
                        eff_created_t
                            .saturating_add(CATALOG_VISIBILITY_MARGIN_MS)
                            .saturating_sub(overlap_ms)
                            .saturating_sub(1)
                            .min(overlap_floor_excl)
                    };
                    let safe_future_floor = eff_created_t
                        .saturating_add(CATALOG_VISIBILITY_MARGIN_MS)
                        .saturating_sub(overlap_ms);
                    // Multi-VM only (`meta.created_at_ms > 0`) AND guarded against future clock skew
                    // (`now_ms >= eff_created_t`) so neither Single-VM (`created_at_ms == 0`) nor a
                    // future-skewed `created_at_ms > now_ms` can defer indefinitely (`Fable P1-2`).
                    let high_lag_recent = meta.created_at_ms > 0
                        && range_min < safe_future_floor
                        && now_ms >= eff_created_t
                        && now_ms.saturating_sub(eff_created_t) < INFLIGHT_HIGH_LAG_HOLD_MS;
                    // Defer marking `seg_id` seen whenever this range has events inside or newer
                    // than the next scheduled run's overlap window (`> overlap_floor_excl`) AND
                    // either an in-flight claim is executing OR `meta` arrived recently with high
                    // commit lag (`high_lag_recent`).
                    let defer = range_max > overlap_floor_excl
                        && (spec.claimed_in_flight || high_lag_recent);
                    let (limit, waiting) = if class_hint == Some(OCSF_CLASS_DEVIATION) {
                        (i64::MAX, false)
                    } else {
                        read.limit(spec, last_run_ms, lookback_ms, overlap_ms, now_ms)
                    };
                    let defer = defer || (waiting && range_max >= limit);
                    let backcheck_upper = backcheck_upper.min(limit.saturating_sub(1));
                    let upper = (range_min <= backcheck_upper)
                        .then(|| range_max.min(backcheck_upper));
                    (upper, defer)
                } else {
                    let defer = spec.claimed_in_flight && range_max >= current_window_start;
                    let upper = (range_min < current_window_start)
                        .then(|| range_max.min(current_window_start.saturating_sub(1)));
                    (upper, defer)
                };
                if defer_mark_seen {
                    segment_has_remaining.insert(seg_id.clone(), true);
                    segment_rule_has_remaining.insert((seg_id.clone(), spec.id.clone()));
                }
                let Some(eff_max) = eff_max_opt else {
                    continue;
                };
                let eff_min = range_min.max(late_cutoff_ms);
                if eff_min > eff_max {
                    continue;
                }
                let first_bucket = bucket_floor_ms(eff_min, lookback_ms);
                let last_bucket = bucket_floor_ms(eff_max, lookback_ms);
                let span_buckets = ((last_bucket.saturating_sub(first_bucket)) / lookback_ms.max(1))
                    .saturating_add(1) as usize;

                let mine = wanted.entry(rule_idx).or_default();
                if mine.len() >= cap {
                    let already_done = rule_eval_set
                        .map(|done| {
                            done.iter()
                                .filter(|&&b| b >= first_bucket && b <= last_bucket)
                                .count()
                        })
                        .unwrap_or(0);
                    if span_buckets.saturating_sub(already_done) > 0 {
                        segment_has_remaining.insert(seg_id.clone(), true);
                        segment_rule_has_remaining.insert((seg_id.clone(), spec.id.clone()));
                    }
                    continue;
                }

                let mut b_start = first_bucket;
                while b_start <= last_bucket {
                    if rule_eval_set.is_some_and(|done| done.contains(&b_start)) {
                        match b_start.checked_add(lookback_ms) {
                            Some(next) if next > b_start => b_start = next,
                            _ => break,
                        }
                        continue;
                    }
                    let b_end = b_start.saturating_add(lookback_ms).saturating_sub(1);
                    // Fable P1-2: Never evaluate an incomplete or future bucket (`b_end >= last_run_ms`
                    // or `b_end >= now_ms`)! Keep `seg_id` pending until the bucket finishes so late
                    // events in mid-bucket runs are caught cleanly without premature/future windows.
                    let bucket_incomplete = b_end >= now_ms
                        || spec
                            .last_run_at_ms
                            .is_some_and(|last_run_ms| b_end >= last_run_ms);
                    if bucket_incomplete {
                        segment_has_remaining.insert(seg_id.clone(), true);
                        segment_rule_has_remaining.insert((seg_id.clone(), spec.id.clone()));
                        break;
                    }
                    let win_key = (rule_idx, b_start, b_end);
                    if mine.contains(&(b_start, b_end)) || mine.len() < cap {
                        mine.insert((b_start, b_end));
                        window_segments
                            .entry(win_key)
                            .or_default()
                            .push(seg_id.clone());
                    } else {
                        // Cap reached: keep this segment pending for subsequent ticks!
                        segment_has_remaining.insert(seg_id.clone(), true);
                        segment_rule_has_remaining.insert((seg_id.clone(), spec.id.clone()));
                        break;
                    }
                    match b_start.checked_add(lookback_ms) {
                        Some(next) if next > b_start => b_start = next,
                        _ => break,
                    }
                }
            }
        }
    }

    wanted.retain(|&idx, _| !next_state.pace.waits(&specs[idx].id, now_ms));
    let planned = next_state.pace.share(&wanted, specs, cap);
    // The other windows wait for a later tick.
    window_segments.retain(|win_key, seg_ids| {
        let now = planned.contains(win_key);
        if !now {
            for seg_id in seg_ids.iter() {
                segment_has_remaining.insert(seg_id.clone(), true);
                segment_rule_has_remaining.insert((seg_id.clone(), specs[win_key.0].id.clone()));
            }
        }
        now
    });
    let mut at_limit: HashSet<usize> = HashSet::new();

    // Group planned windows by `(b_start, b_end)` so co-due backcheck rules sharing the same
    // bucket execute via shared-scan batching instead of sequential per-rule full scans.
    let mut by_bucket: BTreeMap<(i64, i64), Vec<usize>> = BTreeMap::new();
    for &(rule_idx, b_start, b_end) in &planned {
        by_bucket.entry((b_start, b_end)).or_default().push(rule_idx);
    }

    let mut alerts = Vec::new();
    let mut windows_evaluated = 0usize;

    for ((b_start, b_end), rule_indices) in by_bucket {
        if rule_indices.len() == 1 {
            let rule_idx = rule_indices[0];
            let mut spec = specs[rule_idx].clone();
            spec.npl_query = append_exclude_nano_replay_filter(&spec.npl_query);
            windows_evaluated += 1;
            let win_key = (rule_idx, b_start, b_end);
            let found = runner
                .evaluate_single_rule_range(&spec, b_start, b_end, &ScopeSet::unrestricted())
                .and_then(|found| runner.limit_new_alerts(&spec, filter_out_replay_alerts(found)));
            match found {
                Ok((mut found, more)) => {
                    at_limit.extend(more.then_some(rule_idx));
                    for a in &mut found {
                        a.is_late_arrival_backcheck = true;
                    }
                    alerts.extend(found);
                    if let Some(seg_ids) = window_segments.get(&win_key) {
                        for seg_id in seg_ids {
                            if more {
                                segment_has_remaining.insert(seg_id.clone(), true);
                                segment_rule_has_remaining
                                    .insert((seg_id.clone(), spec.id.clone()));
                                continue;
                            }
                            next_state
                                .pending_segment_evaluated
                                .entry(seg_id.clone())
                                .or_default()
                                .entry(spec.id.clone())
                                .or_default()
                                .insert(b_start);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        rule_id = %spec.id,
                        error = %format!("{err:#}"),
                        "Nanostore late-arrival back-check window failed; keeping segment pending for retry"
                    );
                    if let Some(seg_ids) = window_segments.get(&win_key) {
                        for seg_id in seg_ids {
                            segment_has_remaining.insert(seg_id.clone(), true);
                            segment_rule_has_remaining.insert((seg_id.clone(), spec.id.clone()));
                        }
                    }
                }
            }
        } else {
            windows_evaluated += rule_indices.len();
            match evaluate_backcheck_bucket_shared(
                nano, specs, &rule_indices, b_start, b_end, config,
            ) {
                Ok(mut outcomes) => {
                    for rule_idx in rule_indices {
                        let spec = &specs[rule_idx];
                        let win_key = (rule_idx, b_start, b_end);
                        match outcomes.remove(&rule_idx) {
                            Some(Ok((found, more))) => {
                                at_limit.extend(more.then_some(rule_idx));
                                alerts.extend(found);
                                if let Some(seg_ids) = window_segments.get(&win_key) {
                                    for seg_id in seg_ids {
                                        if more {
                                            segment_has_remaining.insert(seg_id.clone(), true);
                                            segment_rule_has_remaining
                                                .insert((seg_id.clone(), spec.id.clone()));
                                            continue;
                                        }
                                        next_state
                                            .pending_segment_evaluated
                                            .entry(seg_id.clone())
                                            .or_default()
                                            .entry(spec.id.clone())
                                            .or_default()
                                            .insert(b_start);
                                    }
                                }
                            }
                            Some(Err(err_msg)) => {
                                tracing::debug!(
                                    rule_id = %spec.id,
                                    error = %err_msg,
                                    "Nanostore shared late-arrival back-check window failed; keeping segment pending for retry"
                                );
                                if let Some(seg_ids) = window_segments.get(&win_key) {
                                    for seg_id in seg_ids {
                                        segment_has_remaining.insert(seg_id.clone(), true);
                                        segment_rule_has_remaining
                                            .insert((seg_id.clone(), spec.id.clone()));
                                    }
                                }
                            }
                            None => {
                                if let Some(seg_ids) = window_segments.get(&win_key) {
                                    for seg_id in seg_ids {
                                        segment_has_remaining.insert(seg_id.clone(), true);
                                        segment_rule_has_remaining
                                            .insert((seg_id.clone(), spec.id.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        error = %format!("{err:#}"),
                        "Nanostore shared late-arrival back-check batch failed; keeping segments pending for retry"
                    );
                    for rule_idx in rule_indices {
                        let win_key = (rule_idx, b_start, b_end);
                        let rule_id = &specs[rule_idx].id;
                        if let Some(seg_ids) = window_segments.get(&win_key) {
                            for seg_id in seg_ids {
                                segment_has_remaining.insert(seg_id.clone(), true);
                                segment_rule_has_remaining.insert((seg_id.clone(), rule_id.clone()));
                            }
                        }
                    }
                }
            }
        }
    }

    for rule_idx in planned.iter().map(|&(idx, ..)| idx).collect::<BTreeSet<_>>() {
        next_state.pace.note(&specs[rule_idx].id, at_limit.contains(&rule_idx), now_ms);
    }

    let active_rules: HashSet<&str> =
        prepared.iter().map(|&(rule_idx, ..)| specs[rule_idx].id.as_str()).collect();
    // ONLY promote a pending segment into `seen_segment_ids` once 100% of its eligible backcheck
    // windows succeeded without hitting `cap` or returning `Err`. Expired segments (>72h) are
    // pruned rather than persisted into `seen_segment_ids` (`D30-15`).
    for (meta, eval_ranges, mut completed_rules) in new_segments {
        let seg_id = &meta.segment_id;
        if expired_segments.contains(seg_id) {
            next_state.seen_segment_ids.remove(seg_id);
            next_state.pending_segment_evaluated.remove(seg_id);
            next_state.pending_segment_meta.remove(seg_id);
            continue;
        }
        let waits = coverage
            .get(seg_id)
            .is_some_and(|c| c.waits_for_other_rule(&active_rules, &completed_rules, now_ms));
        let has_remaining = waits || segment_has_remaining.get(seg_id).copied().unwrap_or(false);
        if !has_remaining {
            next_state.seen_segment_ids.insert(seg_id.clone());
            next_state.pending_segment_evaluated.remove(seg_id);
            next_state.pending_segment_meta.remove(seg_id);
        } else {
            // Fable R2 P1-1: Record every deferred/pending segment WITH its scoped
            // `(tenant_id, class_uid, ranges, completed_rules)` so if it compacts into a wide L2
            // segment, ONLY matching `(tenant_id, class_uid)` L2 replacements scan ONLY the
            // overlapping pending sub-range(s) for rules that have not already completed!
            for &(rule_idx, _, _, class_hint) in &prepared {
                let spec = &specs[rule_idx];
                if spec
                    .tenant_id
                    .as_deref()
                    .is_some_and(|expected| expected != meta.tenant_id)
                {
                    continue;
                }
                if class_hint.is_some_and(|cls| cls != meta.class_uid) {
                    continue;
                }
                if class_hint.is_none()
                    && (meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                        || meta.class_uid == OCSF_CLASS_DEVIATION)
                {
                    continue;
                }
                if !segment_rule_has_remaining.contains(&(seg_id.clone(), spec.id.clone())) {
                    completed_rules.insert(spec.id.clone());
                }
            }
            let read = coverage
                .remove(seg_id)
                .unwrap_or_else(|| SegmentCoverage::new(now_ms, now_ms));
            // Stored with the evaluated windows, so a segment that waits is known after a restart.
            next_state
                .pending_segment_evaluated
                .entry(seg_id.clone())
                .or_default()
                .insert(TIER1_BACKCHECK_SINCE_SENTINEL.to_string(), HashSet::from([read.since_ms]));
            next_state.pending_segment_meta.insert(
                seg_id.clone(),
                PendingSegmentMeta {
                    tenant_id: meta.tenant_id.clone(),
                    class_uid: meta.class_uid,
                    ranges: eval_ranges,
                    completed_rules,
                    coverage: read,
                },
            );
        }
    }

    Ok((next_state, alerts, windows_evaluated))
}

/// D30-17 (F-12): Detect Multi-VM object-store mode where segments live in
/// PostgreSQL catalog + GCS/S3/RustFS and `jobs` only holds an ephemeral read cache
/// (so local `manifest.lock` FIFO disk-pressure eviction does not apply).
pub(crate) fn is_multivm_object_store_mode_from<F>(get_env: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |key: &str| {
        get_env(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if non_empty("NANO_CATALOG_URL").is_some() {
        return true;
    }
    if non_empty("NANO_OCSF_OBJECT_STORE_URI").is_some()
        || non_empty("NANO_OBJECT_STORE_URI").is_some()
    {
        return true;
    }
    if let Some(backend) = non_empty("NANO_OBJECT_STORE_BACKEND") {
        let lower = backend.to_ascii_lowercase();
        if !matches!(lower.as_str(), "none" | "disabled" | "off" | "local") {
            return true;
        }
    }
    false
}

/// Configuration for the leader-only hourly PostgreSQL operational hygiene scheduler (`D30-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PgHygieneConfig {
    pub interval_secs: u64,
    pub initial_delay_secs: u64,
    pub retention_days: i32,
    pub api_key_grace_days: i32,
    pub batch_limit: i64,
    pub max_batches_per_table: usize,
}

impl PgHygieneConfig {
    pub(crate) fn from_env() -> Self {
        Self::from_env_lookup(|k| std::env::var(k).ok())
    }

    pub(crate) fn from_env_lookup<F>(get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let parse_u64 = |key: &str, default: u64, min: u64| {
            get_env(key)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(default)
                .max(min)
        };
        let parse_i32 = |key: &str, default: i32, min: i32| {
            get_env(key)
                .and_then(|v| v.trim().parse::<i32>().ok())
                .unwrap_or(default)
                .max(min)
        };
        let retention_days = parse_i32("PG_HYGIENE_RETENTION_DAYS", 90, 7);
        let api_key_grace_days =
            parse_i32("PG_HYGIENE_EXPIRED_API_KEY_GRACE_DAYS", 30, 0).min(retention_days);
        Self {
            interval_secs: parse_u64("PG_HYGIENE_INTERVAL_SECS", 3600, 60),
            initial_delay_secs: parse_u64("PG_HYGIENE_INITIAL_DELAY_SECS", 120, 1),
            retention_days,
            api_key_grace_days,
            batch_limit: parse_u64("PG_HYGIENE_BATCH_LIMIT", 5000, 100).min(50_000) as i64,
            max_batches_per_table: parse_u64("PG_HYGIENE_MAX_BATCHES_PER_TABLE", 20, 1).min(200)
                as usize,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgHygieneRetentionKind {
    /// Immediately eligible once expired (`0` extra days).
    ImmediateExpiry,
    /// Grace window for expired API keys (default `30` days, capped at global retention).
    ExpiredApiKeyGrace,
    /// Standard operational retention window (default `90` days via `PG_HYGIENE_RETENTION_DAYS`).
    OperationalRetention,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PgHygieneRule {
    pub table_name: &'static str,
    /// Bounded batch delete (`$1 = batch_limit: i64`, `$2 = retention_days: i32`).
    pub delete_sql: &'static str,
    pub retention_kind: PgHygieneRetentionKind,
}

impl PgHygieneRule {
    pub(crate) fn effective_retention_days(&self, cfg: &PgHygieneConfig) -> i32 {
        match self.retention_kind {
            PgHygieneRetentionKind::ImmediateExpiry => 0,
            PgHygieneRetentionKind::ExpiredApiKeyGrace => cfg.api_key_grace_days,
            PgHygieneRetentionKind::OperationalRetention => cfg.retention_days,
        }
    }
}

/// Ordered list of bounded (`LIMIT $1`) PostgreSQL operational hygiene rules (`D30-16`)
/// for tables present in open-core migrations (`migrations/postgres-open/` + `migrations/postgres/`).
/// Every table/column name AND foreign-key relationship is verified against `migrations/postgres/`:
/// - `audit_logs.api_key_id REFERENCES api_keys(id) ON DELETE SET NULL` (safe),
/// - `match_reviews.match_id REFERENCES detection_matches(id) ON DELETE CASCADE` (safe),
/// - `detection_matched_events` and `detection_matches` have no FK between them (both
///   reference `detection_rules(id) ON DELETE CASCADE` independently).
pub(crate) const PG_HYGIENE_RULES: &[PgHygieneRule] = &[
    PgHygieneRule {
        table_name: "sessions",
        delete_sql: "DELETE FROM public.sessions WHERE ctid IN (SELECT ctid FROM public.sessions WHERE expires_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::ImmediateExpiry,
    },
    PgHygieneRule {
        table_name: "api_keys",
        delete_sql: "DELETE FROM public.api_keys WHERE ctid IN (SELECT ctid FROM public.api_keys WHERE expires_at IS NOT NULL AND expires_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::ExpiredApiKeyGrace,
    },
    PgHygieneRule {
        table_name: "user_recent_activity",
        delete_sql: "DELETE FROM public.user_recent_activity WHERE ctid IN (SELECT ctid FROM public.user_recent_activity WHERE accessed_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "shared_searches",
        delete_sql: "DELETE FROM public.shared_searches WHERE ctid IN (SELECT ctid FROM public.shared_searches WHERE COALESCE(last_accessed_at, created_at) < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_matched_events",
        delete_sql: "DELETE FROM public.detection_matched_events WHERE ctid IN (SELECT ctid FROM public.detection_matched_events WHERE matched_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_matches",
        delete_sql: "DELETE FROM public.detection_matches WHERE ctid IN (SELECT ctid FROM public.detection_matches WHERE detected_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_finding_emissions",
        delete_sql: "DELETE FROM public.detection_finding_emissions WHERE ctid IN (SELECT ctid FROM public.detection_finding_emissions WHERE emitted_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_rule_metrics",
        delete_sql: "DELETE FROM public.detection_rule_metrics WHERE ctid IN (SELECT ctid FROM public.detection_rule_metrics WHERE \"timestamp\" < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "webhook_delivery_log",
        delete_sql: "DELETE FROM public.webhook_delivery_log WHERE ctid IN (SELECT ctid FROM public.webhook_delivery_log WHERE delivered_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "system_health_outbox",
        delete_sql: "DELETE FROM public.system_health_outbox WHERE ctid IN (SELECT ctid FROM public.system_health_outbox WHERE status IN ('delivered', 'dead') AND updated_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_coverage_gaps",
        delete_sql: "DELETE FROM public.detection_coverage_gaps WHERE ctid IN (SELECT ctid FROM public.detection_coverage_gaps WHERE recorded_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "detection_skipped_events",
        delete_sql: "DELETE FROM public.detection_skipped_events WHERE ctid IN (SELECT ctid FROM public.detection_skipped_events WHERE recorded_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "leader_lease_history",
        delete_sql: "DELETE FROM public.leader_lease_history WHERE ctid IN (SELECT ctid FROM public.leader_lease_history WHERE acquired_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "nanostore_tier0_signals",
        // P1-06: NEVER delete queued Tier-0 gap markers (`is_gap_marker = TRUE`) or synthetic
        // flood-breaker warning signals regardless of queue age! Unresolved gap markers MUST
        // survive >24h outages until atomically transferred into `nanostore_tier0_reconcile_gaps`.
        delete_sql: NANOSTORE_TIER0_SIGNALS_HYGIENE_DELETE_SQL,
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "nanostore_ingest_nodes",
        // Exempt `stopped_dirty` and stale `draining` rows so stranded retained-PVC alerts never
        // self-purge before an operator or scale-up recovers the volume.
        delete_sql: "DELETE FROM public.nanostore_ingest_nodes WHERE ctid IN (SELECT ctid FROM public.nanostore_ingest_nodes WHERE state = 'stopped' AND last_heartbeat_at < NOW() - make_interval(days => LEAST(GREATEST($2, 1), 7)) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "nanostore_gdpr_erase_node_acks",
        delete_sql: "DELETE FROM public.nanostore_gdpr_erase_node_acks WHERE ctid IN (SELECT ctid FROM public.nanostore_gdpr_erase_node_acks WHERE acked_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "nanostore_findings_delivery_receipts",
        // NEW-P1-04: Prune delivered idempotency receipts from the dedicated receipt table after
        // 24h (`nanostore_findings_outbox` holds only undelivered pending rows and is never pruned).
        delete_sql: "DELETE FROM public.nanostore_findings_delivery_receipts WHERE ctid IN (SELECT ctid FROM public.nanostore_findings_delivery_receipts WHERE delivered_at < NOW() - INTERVAL '24 hours' AND $2 >= 0 LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "nanostore_alert_hook_outbox",
        // NEW-P1-06: Prune completed post-alert case/webhook hook receipts after 7 days (exceeds
        // the 6-day duplicate-alert hook recovery window in `signals.rs` so dispatched receipts are
        // never pruned before replay cutoff); pending rows (`dispatched_at IS NULL`) are never pruned.
        delete_sql: "DELETE FROM public.nanostore_alert_hook_outbox WHERE ctid IN (SELECT ctid FROM public.nanostore_alert_hook_outbox WHERE dispatched_at IS NOT NULL AND dispatched_at < NOW() - INTERVAL '7 days' AND $2 >= 0 LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
];

/// Enterprise-only PostgreSQL operational hygiene rules (`migrations/postgres-enterprise/`).
#[cfg(feature = "enterprise")]
pub(crate) const PG_HYGIENE_ENTERPRISE_RULES: &[PgHygieneRule] = &[
    PgHygieneRule {
        table_name: "ai_failures",
        delete_sql: "DELETE FROM public.ai_failures WHERE ctid IN (SELECT ctid FROM public.ai_failures WHERE created_at < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "custom_enrichment_runs",
        delete_sql: "DELETE FROM public.custom_enrichment_runs WHERE ctid IN (SELECT ctid FROM public.custom_enrichment_runs WHERE status <> 'running' AND COALESCE(completed_at, started_at) < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
    PgHygieneRule {
        table_name: "playbook_runs",
        delete_sql: "DELETE FROM public.playbook_runs WHERE ctid IN (SELECT ctid FROM public.playbook_runs WHERE status <> 'active' AND COALESCE(finished_at, created_at) < NOW() - make_interval(days => $2) LIMIT $1)",
        retention_kind: PgHygieneRetentionKind::OperationalRetention,
    },
];

/// Iterate all PostgreSQL hygiene rules enabled for the compiled edition.
pub(crate) fn active_pg_hygiene_rules() -> impl Iterator<Item = &'static PgHygieneRule> {
    #[cfg(feature = "enterprise")]
    let enterprise: &[PgHygieneRule] = PG_HYGIENE_ENTERPRISE_RULES;
    #[cfg(not(feature = "enterprise"))]
    let enterprise: &[PgHygieneRule] = &[];
    PG_HYGIENE_RULES.iter().chain(enterprise.iter())
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PgHygienePassReport {
    pub total_deleted: u64,
    pub tables_touched: usize,
    pub tables_skipped_missing: usize,
    pub table_errors: usize,
}

/// Execute one bounded hygiene sweep across all configured PostgreSQL tables (`D30-16`).
/// Each table is isolated so an absent optional table or single-table error never blocks
/// the remaining tables.
pub(crate) async fn run_pg_hygiene_pass(
    pool: &sqlx::PgPool,
    fence: &nanosiem_core::leader::LeaderFence,
    shutdown: &nanosiem_core::shutdown::ShutdownToken,
    cfg: &PgHygieneConfig,
) -> PgHygienePassReport {
    let mut report = PgHygienePassReport::default();

    for rule in active_pg_hygiene_rules() {
        if shutdown.is_cancelled() || !fence.still_leader(pool).await {
            break;
        }
        let regclass = format!("public.{}", rule.table_name);
        match sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL")
            .bind(&regclass)
            .fetch_one(pool)
            .await
        {
            Ok(false) => {
                report.tables_skipped_missing += 1;
                tracing::debug!(
                    table = rule.table_name,
                    "PG hygiene skipped optional/uninitialized table"
                );
                continue;
            }
            Ok(true) => {}
            Err(err) => {
                report.table_errors += 1;
                tracing::warn!(
                    table = rule.table_name,
                    error = %err,
                    "PG hygiene failed checking table existence; skipping"
                );
                continue;
            }
        }

        let days = rule.effective_retention_days(cfg);
        let mut deleted_for_table: u64 = 0;

        for batch_idx in 0..cfg.max_batches_per_table {
            if shutdown.is_cancelled() {
                break;
            }
            if batch_idx > 0 && !fence.still_leader(pool).await {
                break;
            }
            let batch_res = if rule.table_name == "nanostore_tier0_signals" {
                // P1-06: When pruning expired (>24h) non-gap Tier-0 signals from the PG queue,
                // atomically record the earliest expired timestamp in `nanostore_tier0_reconcile_gaps`
                // inside the same transaction so Tier-1 reconciliation closes any >24h blind spot!
                // Gap-marker and flood-breaker rows are already excluded by `rule.delete_sql`.
                prune_expired_tier0_signals_batch_with_gap_handoff(
                    pool,
                    cfg.batch_limit,
                    days,
                )
                .await
            } else {
                sqlx::query(rule.delete_sql)
                    .bind(cfg.batch_limit)
                    .bind(days)
                    .execute(pool)
                    .await
                    .map(|res| res.rows_affected())
            };
            match batch_res {
                Ok(removed) => {
                    deleted_for_table = deleted_for_table.saturating_add(removed);
                    if (removed as i64) < cfg.batch_limit {
                        break;
                    }
                    // Yield briefly between batches so OLTP queries and autovacuum keep breathing room.
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                }
                Err(err)
                    if is_pg_undefined_table(&err)
                        || nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
                {
                    report.tables_skipped_missing += 1;
                    break;
                }
                Err(err) => {
                    report.table_errors += 1;
                    tracing::warn!(
                        table = rule.table_name,
                        error = %err,
                        "PG hygiene cleanup batch failed; continuing to next table"
                    );
                    break;
                }
            }
        }

        if deleted_for_table > 0 {
            report.tables_touched += 1;
            report.total_deleted = report.total_deleted.saturating_add(deleted_for_table);
            metrics::counter!(
                "nanosiem_pg_hygiene_deleted_rows_total",
                "table" => rule.table_name
            )
            .increment(deleted_for_table);
            tracing::debug!(
                table = rule.table_name,
                deleted = deleted_for_table,
                retention_days = days,
                "PG hygiene purged expired rows"
            );
        }
    }

    report
}

/// P1-06: Static DELETE statement for `nanostore_tier0_signals` PG hygiene. Excludes queued gap
/// markers (`is_gap_marker = TRUE`) and synthetic flood-breaker warning signals so >24h outages
/// never silently drop gap markers before reconciliation handoff.
const NANOSTORE_TIER0_SIGNALS_HYGIENE_DELETE_SQL: &str =
    "DELETE FROM public.nanostore_tier0_signals WHERE ctid IN (SELECT ctid FROM public.nanostore_tier0_signals WHERE is_gap_marker = FALSE AND COALESCE(payload_json->>'rule_uid', '') <> '__tier0_flood_breaker_warning__' AND created_at < NOW() - INTERVAL '24 hours' AND $2 >= 0 LIMIT $1)";

/// Static CTE wrapper returning deleted row count and earliest `created_at` epoch ms in the same
/// transaction for atomic gap handoff into `nanostore_tier0_reconcile_gaps`.
const NANOSTORE_TIER0_SIGNALS_HYGIENE_DELETE_RETURNING_SQL: &str = concat!(
    "WITH deleted AS (",
    "DELETE FROM public.nanostore_tier0_signals WHERE ctid IN (SELECT ctid FROM public.nanostore_tier0_signals WHERE is_gap_marker = FALSE AND COALESCE(payload_json->>'rule_uid', '') <> '__tier0_flood_breaker_warning__' AND created_at < NOW() - INTERVAL '24 hours' AND $2 >= 0 LIMIT $1)",
    " RETURNING created_at) SELECT COUNT(*)::bigint, (EXTRACT(EPOCH FROM MIN(created_at)) * 1000)::bigint FROM deleted"
);

/// P1-06: Prune one bounded batch of >24h non-gap rows from `nanostore_tier0_signals` while
/// atomically recording a durable Tier-0 reconciliation gap in `nanostore_tier0_reconcile_gaps`
/// whenever any expired signals are removed. Gap markers (`is_gap_marker = TRUE`) and flood-breaker
/// warning rows are excluded by `NANOSTORE_TIER0_SIGNALS_HYGIENE_DELETE_SQL` and NEVER deleted!
async fn prune_expired_tier0_signals_batch_with_gap_handoff(
    pool: &sqlx::PgPool,
    batch_limit: i64,
    days: i32,
) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let (deleted_count, earliest_ms): (i64, Option<i64>) =
        sqlx::query_as(NANOSTORE_TIER0_SIGNALS_HYGIENE_DELETE_RETURNING_SQL)
            .bind(batch_limit)
            .bind(days)
            .fetch_one(&mut *tx)
            .await?;

    if deleted_count > 0 {
        let gap_table_exists: bool = sqlx::query_scalar(
            "SELECT to_regclass('public.nanostore_tier0_reconcile_gaps') IS NOT NULL",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(false);
        if gap_table_exists {
            let gap_start_ms = earliest_ms
                .unwrap_or_else(|| chrono::Utc::now().timestamp_millis().saturating_sub(86_400_000))
                .saturating_sub(60_000)
                .max(1);
            sqlx::query("SAVEPOINT sp_hygiene_tier0_gap")
                .execute(&mut *tx)
                .await?;
            let upsert_res = sqlx::query(
                "INSERT INTO nanostore_tier0_reconcile_gaps \
                     (id, gap_start_ms, gap_end_ms, reason, generation, detected_at, reconciled_at) \
                 VALUES ('default', $1, NULL, 'tier0_pg_queue_hygiene_expired', 1, NOW(), NULL) \
                 ON CONFLICT (id) DO UPDATE SET \
                     gap_start_ms = CASE \
                         WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL \
                         THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms) \
                         ELSE EXCLUDED.gap_start_ms \
                     END, \
                     gap_end_ms = NULL, \
                     generation = nanostore_tier0_reconcile_gaps.generation + 1, \
                     reason = CASE \
                         WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL \
                              AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0 \
                         THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512) \
                         ELSE EXCLUDED.reason \
                     END, \
                     detected_at = NOW(), \
                     reconciled_at = NULL",
            )
            .bind(gap_start_ms)
            .execute(&mut *tx)
            .await;
            match upsert_res {
                Ok(_) => {
                    let _ = sqlx::query("RELEASE SAVEPOINT sp_hygiene_tier0_gap")
                        .execute(&mut *tx)
                        .await;
                }
                Err(err)
                    if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
                {
                    sqlx::query("ROLLBACK TO SAVEPOINT sp_hygiene_tier0_gap")
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query(
                        "INSERT INTO nanostore_tier0_reconcile_gaps \
                             (id, gap_start_ms, reason, detected_at, reconciled_at) \
                         VALUES ('default', $1, 'tier0_pg_queue_hygiene_expired', NOW(), NULL) \
                         ON CONFLICT (id) DO UPDATE SET \
                             gap_start_ms = CASE \
                                 WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL \
                                 THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms) \
                                 ELSE EXCLUDED.gap_start_ms \
                             END, \
                             reason = CASE \
                                 WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL \
                                      AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0 \
                                 THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512) \
                                 ELSE EXCLUDED.reason \
                             END, \
                             detected_at = NOW(), \
                             reconciled_at = NULL",
                    )
                    .bind(gap_start_ms)
                    .execute(&mut *tx)
                    .await?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    tx.commit().await?;
    Ok(u64::try_from(deleted_count.max(0)).unwrap_or(0))
}

/// Env-override poll interval with a default, clamped to at least one second
/// (NAN-3405). The marketplace sync keeps its 12-hour default.
fn poll_interval_secs(raw: Option<&str>, default_secs: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default_secs)
        .max(1)
}

/// Completed execution record for one claimed `nano/spool` Tier-1 scheduled rule, ready for
/// circuit-breaker accounting and PostgreSQL claim release.
type CompletedNanoRule = (
    nanosiem_core::models::DetectionRule,
    chrono::DateTime<chrono::Utc>,
    Result<usize, String>,
    Option<nanosiem_core::db::repository::detection_rules::DetectionCoverageGap>,
    Option<String>,
    // `NanoRuleWindowPlan::behind`
    bool,
);

/// Default phase jitter cap (seconds) for `nano/spool` Tier-1 scheduled rules (`0` = cohort
/// alignment on `:00`). Legacy ClickHouse uses `NRT_PHASE_MAX_SECS=300` to avoid stampeding
/// ClickHouse with independent SQL queries, whereas `nano/spool` evaluates all co-due rules in
/// ONE shared columnar stripe scan — keeping co-due rules aligned cuts scan work by 7.5x-15x and
/// removes up to 5m of artificial phase-offset latency. Override with
/// `NANO_OCSF_DETECTION_PHASE_MAX_SECS` if staggering is desired.
const DEFAULT_NANOSTORE_DETECTION_PHASE_MAX_SECS: u64 = 0;

/// Resolve the `nano/spool` Tier-1 phase cap independently from ClickHouse's `NRT_PHASE_MAX_SECS`.
pub(crate) fn resolve_nanostore_phase_cap_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_NANOSTORE_DETECTION_PHASE_MAX_SECS)
        .min(300)
}

/// Default Tier-1 scheduled detection poll cadence for `nano/spool` (`5s`, matching sub-5s cron
/// precision so `*/1`..`*/5` rules fire promptly without 15s polling jitter).
const DEFAULT_NANOSTORE_DETECTION_POLL_SECS: u64 = 5;

/// Baseline shared-scan claim batch size for `nano/spool` Tier-1 scheduled rules when healthy.
const DEFAULT_NANOSTORE_DETECTION_BATCH_SIZE: i64 = 50;

/// Upper bound on a single `SKIP LOCKED` claim batch so multi-replica jobs nodes still share work
/// evenly and individual batches finish well inside `stale_claim_timeout_secs`.
const MAX_NANOSTORE_DETECTION_BATCH_SIZE: i64 = 200;

/// Minimum cadence for the leader-fenced 72h late-arrival back-check & RealTime fallback pass so
/// lowering the scheduled poll cadence to 5s does not triple `list_active()` back-check scans.
const DEFAULT_NANOSTORE_BACKCHECK_INTERVAL_SECS: u64 = 15;

/// Upper bound on non-log dataset scheduled rules (`dataset=risk|spans|metrics`, `Fable R1 P1-5`).
const NANOSTORE_DATASET_RULE_CONCURRENCY: usize = 4;

/// Bounded concurrency for off-loop retro-hunt rules (`kind=retro_hunt`, Wave 2 #8).
const NANOSTORE_RETRO_HUNT_CONCURRENCY: usize = 2;

/// Upper bound on fallback/gap PG claim releases (`<= 8`, pool-proportioned, `Fable R1 P1-5`).
const NANOSTORE_CLAIM_RELEASE_CONCURRENCY: usize = 8;

/// Upper bound on combined `nano/spool` metric-monitor + SLO evaluations (`<= 4`, shared semaphore,
/// `Fable R1 P1-5`).
const NANOSTORE_OBS_EVAL_CONCURRENCY: usize = 4;

/// Resolve PG-pool-safe concurrency for non-log dataset scheduled rules (`(pool_max / 5).clamp(1, 4)`,
/// `Fable R1 P1-5`).
pub(crate) fn resolve_nanostore_dataset_rule_concurrency(pool_max_connections: u32) -> usize {
    ((pool_max_connections / 5) as usize).clamp(1, NANOSTORE_DATASET_RULE_CONCURRENCY)
}

/// Resolve PG-pool-safe concurrency for fallback/gap claim releases (`(pool_max / 4).clamp(1, 8)`,
/// `Fable R1 P1-5`).
pub(crate) fn resolve_nanostore_claim_release_concurrency(pool_max_connections: u32) -> usize {
    ((pool_max_connections / 4) as usize).clamp(1, NANOSTORE_CLAIM_RELEASE_CONCURRENCY)
}

/// Resolve PG-pool-safe combined concurrency for `nano/spool` metric-monitor + SLO evaluators
/// (`(pool_max / 5).clamp(1, 4)`, shared via `AppState::nanostore_obs_eval_sem`, `Fable R1 P1-5`).
pub(crate) fn resolve_nanostore_obs_concurrency(pool_max_connections: u32) -> usize {
    ((pool_max_connections / 5) as usize).clamp(1, NANOSTORE_OBS_EVAL_CONCURRENCY)
}

/// Resolve the periodic `claimed_at` heartbeat cadence (seconds) for an in-flight
/// off-loop retro-hunt task (`Fable R1 P1-3`). Defaults to 120s for a 360s stale timeout.
pub(crate) fn resolve_retro_claim_heartbeat_secs(stale_claim_timeout_secs: i64) -> u64 {
    let third = stale_claim_timeout_secs.max(1) as u64 / 3;
    third.clamp(15, 120)
}

/// RAII guard removing a retro-hunt rule ID from `in_flight` on normal completion,
/// cancellation, or panic (`Fable R1 P1-3`).
pub(crate) struct RetroHuntInFlightGuard {
    rule_id: uuid::Uuid,
    in_flight: Arc<std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>>,
}

impl Drop for RetroHuntInFlightGuard {
    fn drop(&mut self) {
        let mut set = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        set.remove(&self.rule_id);
    }
}

/// Admission decision for a claimed retro-hunt rule (`Fable R1 P1-3`).
pub(crate) enum RetroHuntClaimDecision {
    /// Already queued or running on this node: skip without spawning a duplicate
    /// copy and without calling overflow `release_claims_batch` (which would clear
    /// `claimed_by` on the still-running hunt).
    AlreadyInFlight,
    /// Admitted to the off-loop `JoinSet` with an RAII drop guard.
    Admitted(RetroHuntInFlightGuard),
    /// Queue is at capacity for a NOT-in-flight rule: release with short defer.
    Overflow,
}

/// Atomically decide whether a claimed retro-hunt should be skipped (already in-flight),
/// admitted into `retro_tasks` with an RAII guard, or deferred via overflow release.
pub(crate) fn admit_retro_hunt_claim(
    in_flight: &Arc<std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>>,
    rule_id: uuid::Uuid,
    active_task_count: usize,
    max_queued_retro: usize,
) -> RetroHuntClaimDecision {
    let mut set = in_flight
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if set.contains(&rule_id) {
        return RetroHuntClaimDecision::AlreadyInFlight;
    }
    if active_task_count >= max_queued_retro {
        return RetroHuntClaimDecision::Overflow;
    }
    set.insert(rule_id);
    RetroHuntClaimDecision::Admitted(RetroHuntInFlightGuard {
        rule_id,
        in_flight: Arc::clone(in_flight),
    })
}

/// Max pending `detection_rule_runtime_sync_jobs` claimed and reconciled in ONE atomic Tier-0
/// ruleset broadcast when `nano/spool` is active (Wave 2 #9).
pub(crate) const NANOSTORE_RUNTIME_SYNC_BATCH_LIMIT: i64 = 500;

/// Bounded concurrency for `start_nano_ingest_watchdog` endpoint probes (Wave 2 #21b).
const NANO_WATCHDOG_PROBE_CONCURRENCY: usize = 16;

/// Maximum consecutive full batches drained in one tick before yielding to Step 2 / next tick.
const MAX_NANOSTORE_DRAIN_BATCHES_PER_TICK: usize = 8;

/// Soft wall-clock budget for consecutive full-batch draining inside a single tick.
const MAX_NANOSTORE_DRAIN_SECS: u64 = 30;

/// Resolve the `nano/spool` Tier-1 scheduled detection claim batch size dynamically from live
/// container RAM/CPU, memory pressure (`WorkloadMonitor`), and interactive query occupancy.
///
/// Precedence:
/// 1. Explicit positive `NANO_OCSF_DETECTION_BATCH_SIZE` (clamped `1..=200`)
/// 2. Explicit positive `NRT_CLAIM_BATCH_SIZE` (clamped `1..=200`)
/// 3. Dynamic sizing:
///    - `PressureState::Hot` -> `15` (small protective chunks under memory pressure)
///    - `PressureState::Warm` -> `30`
///    - `PressureState::Normal` + interactive busy -> `max(max_concurrent_rules, 50).clamp(25, 100)`
///    - `PressureState::Normal` + interactive idle -> scales up with container RAM/CPU (`50..=150`,
///      honoring higher `max_concurrent_rules` up to `200`) so lightweight rules coalesce maximally.
pub(crate) fn resolve_dynamic_nanostore_batch_size(
    explicit_nano_batch: Option<&str>,
    explicit_nrt_batch: Option<&str>,
    max_concurrent_rules: usize,
    mem_mib: u64,
    cpus: usize,
    pressure: nanosiem_search::nano_ocsf::PressureState,
    interactive_idle: bool,
) -> i64 {
    use nanosiem_search::nano_ocsf::PressureState;

    for raw in [explicit_nano_batch, explicit_nrt_batch] {
        if let Some(v) = raw
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&n| n >= 1)
        {
            return v.clamp(1, MAX_NANOSTORE_DETECTION_BATCH_SIZE);
        }
    }

    match pressure {
        PressureState::Hot => 15,
        PressureState::Warm => 30,
        PressureState::Normal => {
            let configured = i64::try_from(max_concurrent_rules)
                .unwrap_or(DEFAULT_NANOSTORE_DETECTION_BATCH_SIZE);
            if !interactive_idle {
                return configured
                    .max(DEFAULT_NANOSTORE_DETECTION_BATCH_SIZE)
                    .clamp(25, 100);
            }
            let idle_ram_target: i64 = if mem_mib <= 2_560 {
                50
            } else if mem_mib <= 5_120 {
                75
            } else if mem_mib <= 12_288 {
                120
            } else {
                150
            };
            let cpu_floor: i64 = if cpus >= 4 { idle_ram_target } else { 50 };
            configured
                .max(cpu_floor)
                .clamp(DEFAULT_NANOSTORE_DETECTION_BATCH_SIZE, MAX_NANOSTORE_DETECTION_BATCH_SIZE)
        }
    }
}

/// Resolve the dynamic progressive chunk size for complex (`Heavy`) scheduled rules (DuckDB,
/// subsearches, `unmapped.*`, cold Parquet, wide catch-up). Keeps heavy rules bounded under
/// pressure while opening up when the container is healthy and interactive search is idle,
/// releasing PostgreSQL claims progressively after each chunk.
pub(crate) fn resolve_dynamic_heavy_chunk_size(
    mem_mib: u64,
    cpus: usize,
    pressure: nanosiem_search::nano_ocsf::PressureState,
    interactive_idle: bool,
) -> usize {
    use nanosiem_search::nano_ocsf::PressureState;

    let eff_cpus = cpus.max(1);
    match pressure {
        PressureState::Hot => 2,
        PressureState::Warm => 4,
        PressureState::Normal => {
            if !interactive_idle {
                return if mem_mib <= 2_560 { 4 } else { 6 }.min(eff_cpus.max(2));
            }
            let ram_target = if mem_mib <= 2_560 {
                4
            } else if mem_mib <= 5_120 {
                8
            } else if mem_mib <= 12_288 {
                12
            } else {
                16
            };
            ram_target.min(eff_cpus.saturating_mul(2).max(4))
        }
    }
}

/// Evaluate one group of claimed `Dataset::Logs` rules via shared-scan execution, persist alerts
/// through [`NanoSignalProcessor::process_tier1_alerts`], and map every rule to a
/// [`CompletedNanoRule`] ready for immediate claim release.
async fn evaluate_log_rule_group_and_collect(
    nano_ocsf: &Arc<nanosiem_search::NanoOcsfBackend>,
    signal_processor: &Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor>,
    log_rules: Vec<(
        nanosiem_core::models::DetectionRule,
        nanosiem_search::nano_ocsf::NanoOcsfRuleSpec,
        NanoRuleWindowPlan,
    )>,
    batch_window_end: chrono::DateTime<chrono::Utc>,
    max_catchup_secs: u64,
) -> Vec<CompletedNanoRule> {
    use std::collections::{HashMap, HashSet};

    if log_rules.is_empty() {
        return Vec::new();
    }

    let batch_specs: Vec<nanosiem_search::nano_ocsf::NanoOcsfRuleSpec> = log_rules
        .iter()
        .map(|(_, spec, _)| spec.clone())
        .collect();
    let last_run_ms_by_rule: HashMap<String, i64> = log_rules
        .iter()
        .filter_map(|(r, _, _)| {
            r.last_run_at
                .map(|ts| (r.id.to_string(), ts.timestamp_millis()))
        })
        .collect();
    let planned_windows_by_rule: HashMap<String, (i64, i64)> = log_rules
        .iter()
        .map(|(r, _, plan)| {
            (
                r.id.to_string(),
                (
                    plan.window_start.timestamp_millis(),
                    plan.window_end.timestamp_millis(),
                ),
            )
        })
        .collect();
    let nano_batch = Arc::clone(nano_ocsf);
    let batch_end_ms = batch_window_end.timestamp_millis();

    let mut out: Vec<CompletedNanoRule> = Vec::with_capacity(log_rules.len());
    match tokio::task::spawn_blocking(move || {
        evaluate_scheduled_log_rules_shared_with_windows(
            &nano_batch,
            &batch_specs,
            batch_end_ms,
            &planned_windows_by_rule,
            &last_run_ms_by_rule,
            max_catchup_secs,
        )
    })
    .await
    {
        Ok(Ok(mut batch_report)) => {
            batch_report.alerts = filter_out_replay_alerts(batch_report.alerts);
            let rules_by_id: HashMap<String, &nanosiem_core::models::DetectionRule> = log_rules
                .iter()
                .map(|(r, _, _)| (r.id.to_string(), r))
                .collect();
            // Always invoke `process_tier1_alerts` even when `alerts.is_empty()`
            // so pending `2004` findings retry buffer / PG outbox drains on quiet ticks!
            let tier1_rep = signal_processor
                .process_tier1_alerts(&rules_by_id, &batch_report.alerts)
                .await;
            if batch_report.truncated {
                tracing::warn!(
                    truncated_alerts = batch_report.truncated_alerts,
                    truncated_rules = ?batch_report.truncated_rules,
                    scan_cap_truncated_rules = ?batch_report.scan_cap_truncated_rules,
                    "Nanostore scheduled detection batch reported alert or scan-cap truncation"
                );
            }
            let mut err_by_rule: HashMap<String, String> = HashMap::new();
            for err in batch_report.errors {
                err_by_rule.entry(err.rule_id).or_insert(err.error);
            }
            let mut alert_counts: HashMap<String, usize> = HashMap::new();
            for alert in &batch_report.alerts {
                *alert_counts.entry(alert.rule_id.clone()).or_insert(0) += 1;
            }
            let storm_truncated_set: HashSet<String> =
                batch_report.truncated_rules.into_iter().collect();
            let scan_truncated_set: HashSet<String> =
                batch_report.scan_cap_truncated_rules.into_iter().collect();
            let alert_cap_resume_ms = batch_report.alert_cap_resume_ms;
            for (rule, _, batch_plan) in log_rules {
                let rid = rule.id.to_string();
                let eval_err = err_by_rule.remove(&rid);
                let alert_cnt = alert_counts.get(&rid).copied().unwrap_or(0);
                let res = evaluate_tier1_batch_rule_outcome(&rid, eval_err, alert_cnt, &tier1_rep);
                let mut partial_note = build_partial_truncation_warning(
                    storm_truncated_set.contains(&rid),
                    scan_truncated_set.contains(&rid),
                    batch_report.truncated_alerts,
                );
                if batch_report.rules_without_event_id.contains(&rid) {
                    partial_note.get_or_insert_with(|| {
                        "[partial] some matches carry no event id, so one event may alert twice"
                            .to_string()
                    });
                }
                // R2 G2 (A4.1, A4.3, A4.5): a capped run must not advance the
                // watermark past what it covered.
                let more_alerts = batch_report.rules_with_more_alerts.contains(&rid);
                let (advance_to, behind) = progress_after_run(
                    &batch_plan,
                    storm_truncated_set.contains(&rid),
                    alert_cap_resume_ms.get(&rid).copied(),
                    scan_truncated_set.contains(&rid),
                    more_alerts,
                );
                out.push((rule, advance_to, res, batch_plan.coverage_gap, partial_note, behind));
            }
        }
        Ok(Err(err)) => {
            let err_msg = err.to_string();
            for (rule, _, batch_plan) in log_rules {
                out.push((rule, batch_plan.window_end, Err(err_msg.clone()), None, None, false));
            }
        }
        Err(err) => {
            let err_msg = format!("detection batch worker panicked: {err}");
            for (rule, _, batch_plan) in log_rules {
                out.push((rule, batch_plan.window_end, Err(err_msg.clone()), None, None, false));
            }
        }
    }
    out
}

struct BreakerSkippedNanoRule {
    rule: nanosiem_core::models::DetectionRule,
    until: chrono::DateTime<chrono::Utc>,
    reason: nanosiem_rules::detection::service::circuit_breaker::BreakerTripReason,
    consecutive_failures: u32,
    consecutive_storms: u32,
}

/// Batch-fetch current `schedule_cron` values and concurrently release PG claims for rules skipped
/// by the per-rule circuit breaker (Wave 2 #8).
async fn release_nanostore_breaker_skipped_rules(
    rule_repo: &nanosiem_core::db::repository::DetectionRuleRepository,
    node_id: &str,
    phase_cap_secs: u64,
    default_lookback_minutes: i64,
    max_catchup_minutes: i64,
    pool_max_connections: u32,
    skipped_rules: Vec<BreakerSkippedNanoRule>,
) {
    use futures::{stream, StreamExt};
    use nanosiem_core::db::repository::detection_rules::{BatchClaimReleaseItem, ClaimRelease};
    use nanosiem_rules::detection::scheduler::calculate_next_run_phased;

    if skipped_rules.is_empty() {
        return;
    }
    let release_concurrency = resolve_nanostore_claim_release_concurrency(pool_max_connections);

    let ids: Vec<uuid::Uuid> = skipped_rules.iter().map(|s| s.rule.id).collect();
    let cron_map = rule_repo.get_schedule_crons(&ids).await.unwrap_or_default();

    let mut batch_without_gap: Vec<BatchClaimReleaseItem> = Vec::new();
    let mut with_gap = Vec::new();
    let release_now = chrono::Utc::now();

    for skipped in skipped_rules {
        let current_cron = cron_map
            .get(&skipped.rule.id)
            .cloned()
            .flatten()
            .or_else(|| skipped.rule.schedule_cron.clone());
        let phased_next = match current_cron.as_deref() {
            Some(cron) => {
                calculate_next_run_phased(cron, release_now, skipped.rule.id, phase_cap_secs)
            }
            None => release_now + chrono::Duration::minutes(5),
        };
        let breaker_gap = build_breaker_skip_coverage_gap(
            &skipped.rule,
            release_now,
            skipped.until,
            skipped.reason,
            skipped.consecutive_failures,
            skipped.consecutive_storms,
            default_lookback_minutes,
        );
        let next_run_at = next_run_after_skip(
            &skipped.rule,
            phased_next,
            skipped.until,
            release_now,
            default_lookback_minutes,
            max_catchup_minutes,
        );
        if let Some(gap) = breaker_gap {
            metrics::counter!(
                "nanosiem_detection_coverage_gaps_total",
                "class" => "circuit_breaker"
            )
            .increment(1);
            with_gap.push((skipped.rule, next_run_at, gap));
        } else {
            batch_without_gap.push(BatchClaimReleaseItem {
                rule_id: skipped.rule.id,
                next_run_at,
                advance_last_run_to: None,
                catchup_size_failures: 0,
                consecutive_failures: skipped.rule.consecutive_failures,
                failing_since: skipped.rule.failing_since,
                failure_class: None,
                error: None,
            });
        }
    }

    if !batch_without_gap.is_empty() {
        if let Err(err) = rule_repo.release_claims_batch(node_id, &batch_without_gap).await {
            tracing::warn!(
                count = batch_without_gap.len(),
                error = %err,
                "Batched breaker-skip claim release failed; falling back to concurrent per-rule release"
            );
            stream::iter(batch_without_gap)
                .map(|item| async move {
                    let release = ClaimRelease {
                        next_run_at: item.next_run_at,
                        advance_last_run_to: item.advance_last_run_to,
                        catchup_size_failures: item.catchup_size_failures,
                        consecutive_failures: item.consecutive_failures,
                        failing_since: item.failing_since,
                        failure_class: item.failure_class.as_deref(),
                        error: item.error.as_deref(),
                        coverage_gap: None,
                    };
                    if let Err(row_err) = rule_repo.release_claim(item.rule_id, node_id, &release).await {
                        tracing::warn!(
                            rule_id = %item.rule_id,
                            error = %row_err,
                            "Failed to release claim for circuit-breaker-skipped nanostore detection rule"
                        );
                    }
                })
                .buffer_unordered(release_concurrency)
                .for_each(|()| async {})
                .await;
        }
    }

    if !with_gap.is_empty() {
        stream::iter(with_gap)
            .map(|(rule, next_run_at, gap)| async move {
                let release = ClaimRelease {
                    next_run_at,
                    advance_last_run_to: None,
                    catchup_size_failures: 0,
                    consecutive_failures: rule.consecutive_failures,
                    failing_since: rule.failing_since,
                    failure_class: None,
                    error: None,
                    coverage_gap: Some(&gap),
                };
                if let Err(err) = rule_repo.release_claim(rule.id, node_id, &release).await {
                    tracing::warn!(
                        rule_id = %rule.id,
                        error = %err,
                        "Failed to release claim for circuit-breaker-skipped nanostore detection rule"
                    );
                }
            })
            .buffer_unordered(release_concurrency)
            .for_each(|()| async {})
            .await;
    }
}

/// Record circuit-breaker outcomes and batch-release PostgreSQL `SKIP LOCKED` claims for completed
/// `nano/spool` Tier-1 scheduled rules (`Wave 2 #8`: 1 `get_schedule_crons` query + 1 `UNNEST`
/// `release_claims_batch` query instead of `2N` serial PG queries, with pool-capped
/// `buffer_unordered` fallback for rules carrying coverage gaps or on batch error).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn release_nanostore_completed_rules(
    rule_repo: &nanosiem_core::db::repository::DetectionRuleRepository,
    rule_breaker: &nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker,
    health_repo: &nanosiem_core::system_health::SystemHealthRepository,
    node_id: &str,
    phase_cap_secs: u64,
    storm_threshold: usize,
    pool_max_connections: u32,
    completed_rules: Vec<CompletedNanoRule>,
) {
    use futures::{stream, StreamExt};
    use nanosiem_core::db::repository::detection_rules::{BatchClaimReleaseItem, ClaimRelease};
    use nanosiem_rules::detection::scheduler::calculate_next_run_phased;

    if completed_rules.is_empty() {
        return;
    }
    let release_concurrency = resolve_nanostore_claim_release_concurrency(pool_max_connections);

    // Batch-fetch current `schedule_cron` values in ONE query (`WHERE id = ANY($1)`) to honor any
    // mid-execution cron edit without N serial PG round-trips.
    let rule_ids: Vec<uuid::Uuid> = completed_rules.iter().map(|(r, ..)| r.id).collect();
    let cron_map = rule_repo
        .get_schedule_crons(&rule_ids)
        .await
        .unwrap_or_default();

    let mut batch_without_gap: Vec<BatchClaimReleaseItem> =
        Vec::with_capacity(completed_rules.len());
    let mut with_gap: Vec<(
        BatchClaimReleaseItem,
        nanosiem_core::db::repository::detection_rules::DetectionCoverageGap,
    )> = Vec::new();

    for (rule, window_end, eval_result, rule_coverage_gap, partial_warning, behind) in
        completed_rules
    {
        let current_cron = cron_map
            .get(&rule.id)
            .cloned()
            .flatten()
            .or_else(|| rule.schedule_cron.clone());
        let release_now = chrono::Utc::now();
        let next_tick = current_cron
            .as_deref()
            .map(|cron| calculate_next_run_phased(cron, release_now, rule.id, phase_cap_secs));
        let breaker_transition = record_nano_rule_breaker_outcome(
            rule_breaker,
            Some(health_repo),
            &rule,
            &eval_result,
            storm_threshold,
            next_tick,
            release_now,
        )
        .await;
        let mut next_run_at =
            next_tick.unwrap_or_else(|| release_now + chrono::Duration::minutes(5));
        if eval_result.is_ok() {
            next_run_at = next_run_after(next_run_at, behind, release_now);
        }
        if let nanosiem_rules::detection::service::circuit_breaker::BreakerTransition::Tripped {
            until,
            ..
        } = breaker_transition
        {
            next_run_at = next_run_at.max(until);
        }

        match eval_result {
            Ok(_) => {
                if let Some(ref gap) = rule_coverage_gap {
                    metrics::counter!(
                        "nanosiem_detection_coverage_gaps_total",
                        "class" => "catchup_horizon"
                    )
                    .increment(1);
                    tracing::warn!(
                        rule_id = %rule.id,
                        rule_name = %rule.name,
                        gap_start = %gap.window_start,
                        gap_end = %gap.window_end,
                        reason = %gap.error_message,
                        "Nanostore scheduled rule catch-up exceeded max horizon; recorded coverage gap"
                    );
                }
                if let Some(ref warn_msg) = partial_warning {
                    metrics::counter!("nanosiem_detection_partial_runs_total").increment(1);
                    tracing::warn!(
                        rule_id = %rule.id,
                        rule_name = %rule.name,
                        partial = %warn_msg,
                        "Nanostore scheduled rule run completed with partial coverage warning"
                    );
                }
                let item = BatchClaimReleaseItem {
                    rule_id: rule.id,
                    next_run_at,
                    advance_last_run_to: Some(window_end),
                    catchup_size_failures: 0,
                    consecutive_failures: 0,
                    failing_since: None,
                    failure_class: None,
                    error: partial_warning,
                };
                if let Some(gap) = rule_coverage_gap {
                    with_gap.push((item, gap));
                } else {
                    batch_without_gap.push(item);
                }
            }
            Err(err_msg) => {
                tracing::warn!(
                    rule_id = %rule.id,
                    rule_name = %rule.name,
                    error = %err_msg,
                    "Nanostore scheduled rule evaluation failed"
                );
                batch_without_gap.push(BatchClaimReleaseItem {
                    rule_id: rule.id,
                    next_run_at,
                    advance_last_run_to: None,
                    catchup_size_failures: 0,
                    consecutive_failures: rule.consecutive_failures.saturating_add(1),
                    failing_since: rule.failing_since.or(Some(window_end)),
                    failure_class: Some("query".to_string()),
                    error: Some(err_msg),
                });
            }
        }
    }

    // 1. Batch-release all rules without coverage gaps in ONE PG `UNNEST` statement (falling back
    //    to bounded `buffer_unordered(16)` per-rule release if the batch update errors).
    if !batch_without_gap.is_empty() {
        if let Err(err) = rule_repo.release_claims_batch(node_id, &batch_without_gap).await {
            tracing::warn!(
                count = batch_without_gap.len(),
                error = %err,
                "Batched nanostore claim release failed; falling back to concurrent per-rule release"
            );
            stream::iter(batch_without_gap)
                .map(|item| async move {
                    let release = ClaimRelease {
                        next_run_at: item.next_run_at,
                        advance_last_run_to: item.advance_last_run_to,
                        catchup_size_failures: item.catchup_size_failures,
                        consecutive_failures: item.consecutive_failures,
                        failing_since: item.failing_since,
                        failure_class: item.failure_class.as_deref(),
                        error: item.error.as_deref(),
                        coverage_gap: None,
                    };
                    if let Err(row_err) =
                        rule_repo.release_claim(item.rule_id, node_id, &release).await
                    {
                        tracing::warn!(
                            rule_id = %item.rule_id,
                            error = %row_err,
                            "Failed to release nanostore detection rule claim"
                        );
                    }
                })
                .buffer_unordered(release_concurrency)
                .for_each(|()| async {})
                .await;
        }
    }

    // 2. Release rules carrying `coverage_gap` concurrently via pool-capped `buffer_unordered`
    //    (atomic `WITH released ... INSERT INTO detection_coverage_gaps`).
    if !with_gap.is_empty() {
        stream::iter(with_gap)
            .map(|(item, gap)| async move {
                let release = ClaimRelease {
                    next_run_at: item.next_run_at,
                    advance_last_run_to: item.advance_last_run_to,
                    catchup_size_failures: item.catchup_size_failures,
                    consecutive_failures: item.consecutive_failures,
                    failing_since: item.failing_since,
                    failure_class: item.failure_class.as_deref(),
                    error: item.error.as_deref(),
                    coverage_gap: Some(&gap),
                };
                if let Err(err) = rule_repo.release_claim(item.rule_id, node_id, &release).await {
                    tracing::warn!(
                        rule_id = %item.rule_id,
                        error = %err,
                        "Failed to release nanostore detection rule claim with coverage gap"
                    );
                }
            })
            .buffer_unordered(release_concurrency)
            .for_each(|()| async {})
            .await;
    }
}

/// Leader-fenced commit helper for RealTime gap reconciliation (`Wave 2 P0 #2`).
///
/// Fails closed if leadership is lost BEFORE or AFTER `process_tier1_alerts`, guaranteeing we
/// NEVER compute or apply `GapReconcileDecision` / clear `pending_gap_snapshot` unless alerts
/// were actually committed while holding leadership.
///
/// Returns the number of alerts that could not be stored, or `None` when leadership was lost.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_realtime_gap_sweep_as_leader(
    fence: &nanosiem_core::leader::LeaderFence,
    pool: &sqlx::PgPool,
    signal_processor: &nanosiem_search::nano_ocsf::signals::NanoSignalProcessor,
    rules_by_id: &std::collections::HashMap<String, &nanosiem_core::models::DetectionRule>,
    report: &nanosiem_search::nano_ocsf::detections::DetectionTickReport,
    pending_gap_snapshot: Option<&nanosiem_search::nano_ocsf::signals::PendingTier0Gap>,
    reason: &str,
    gap_start_ms: i64,
    sweep_end_ms: i64,
    now_ms: i64,
    rt_rule_count: usize,
    last_tier0_safety_reconcile_ms: &mut i64,
) -> Option<usize> {
    if !fence.still_leader(pool).await {
        return None;
    }
    let sweep_truncated =
        !report.truncated_rules.is_empty() || !report.scan_cap_truncated_rules.is_empty();
    let rep = signal_processor
        .process_tier1_alerts(rules_by_id, &report.alerts)
        .await;
    let alerts_created = rep.alerts_created;
    let failed_alerts = rep.failed_alerts;

    if !fence.still_leader(pool).await {
        return None;
    }
    let decision =
        decide_realtime_gap_reconciliation(gap_start_ms, sweep_end_ms, report, failed_alerts);
    match decision {
        GapReconcileDecision::FullClear {
            scanned_from_ms,
            scanned_to_ms,
        } => {
            if sweep_end_ms >= now_ms {
                *last_tier0_safety_reconcile_ms = now_ms;
            }
            let cleared_all = if let Some(gap_snap) = pending_gap_snapshot {
                signal_processor
                    .mark_tier0_gap_interval_reconciled(gap_snap, scanned_from_ms, scanned_to_ms)
                    .await
            } else {
                true
            };
            tracing::info!(
                reason = %reason,
                gap_start_ms,
                window_end_ms = sweep_end_ms,
                realtime_rules = rt_rule_count,
                alerts_recovered = alerts_created,
                gap_fully_cleared = cleared_all,
                "Completed Tier-1 RealTime gap catch-up reconciliation sweep"
            );
        }
        GapReconcileDecision::NarrowUncoveredPrefix {
            scanned_from_ms,
            scanned_to_ms,
        } => {
            if let Some(gap_snap) = pending_gap_snapshot {
                let _ = signal_processor
                    .mark_tier0_gap_interval_reconciled(gap_snap, scanned_from_ms, scanned_to_ms)
                    .await;
            }
            tracing::warn!(
                reason = %reason,
                gap_start_ms,
                scanned_from_ms,
                window_end_ms = scanned_to_ms,
                coverage_gaps = report.coverage_gaps.len(),
                alerts_recovered = alerts_created,
                "Tier-1 RealTime gap catch-up hit max_catchup_secs horizon; reconciled newer suffix and retained uncovered earlier prefix for next bounded pass"
            );
        }
        GapReconcileDecision::RetainUnchanged => {
            tracing::warn!(
                reason = %reason,
                gap_start_ms,
                window_end_ms = sweep_end_ms,
                eval_errors = report.errors.len(),
                coverage_gaps = report.coverage_gaps.len(),
                failed_alerts,
                sweep_truncated,
                "Tier-1 RealTime gap catch-up reconciliation had errors, non-horizon coverage gaps, or truncation; retaining gap for retry"
            );
        }
    }
    Some(failed_alerts)
}

/// Leader-fenced commit helper for 72h late-arrival backchecks (`Wave 2 P0 #2`).
///
/// Fails closed immediately if `fence.still_leader(pool)` is `false` BEFORE or AFTER
/// `process_tier1_alerts`, guaranteeing `leader_backcheck_state` and `backcheck_watermark_dirty`
/// are NEVER mutated unless alerts actually ran and succeeded while still leader!
#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_late_arrival_backcheck_as_leader(
    fence: &nanosiem_core::leader::LeaderFence,
    pool: &sqlx::PgPool,
    signal_processor: &nanosiem_search::nano_ocsf::signals::NanoSignalProcessor,
    scheduled_log_rules: &[nanosiem_core::models::DetectionRule],
    updated_state: ScheduledBackcheckState,
    bc_alerts: &[nanosiem_search::nano_ocsf::detections::NanoDetectionAlert],
    bc_windows: usize,
    leader_backcheck_state: &mut ScheduledBackcheckState,
    backcheck_watermark_dirty: &mut bool,
    last_persisted_backcheck_tick_ms: &mut Option<i64>,
) -> bool {
    if !fence.still_leader(pool).await {
        return false;
    }
    let rules_by_id: std::collections::HashMap<String, &nanosiem_core::models::DetectionRule> =
        scheduled_log_rules
            .iter()
            .map(|r| (r.id.to_string(), r))
            .collect();
    let rep = signal_processor
        .process_tier1_alerts(&rules_by_id, bc_alerts)
        .await;
    if rep.failed_alerts > 0 {
        tracing::warn!(
            backcheck_windows = bc_windows,
            failed_alerts = rep.failed_alerts,
            transient_errors = rep.transient_errors,
            "Nanostore 72h late-arrival back-check had PG alert commit failures; holding back-check watermarks for retry"
        );
        return true;
    }
    if !bc_alerts.is_empty() {
        tracing::info!(
            backcheck_windows = bc_windows,
            pending_segments = updated_state.pending_segment_evaluated.len(),
            alerts_persisted = rep.alerts_created,
            live_matches = rep.live_matches_recorded,
            findings_2004 = rep.findings_emitted,
            "Nanostore 72h late-arrival back-check pass completed"
        );
    }

    if !fence.still_leader(pool).await {
        return false;
    }
    let watermarks_changed = !updated_state.watermarks_equal(leader_backcheck_state);
    *leader_backcheck_state = updated_state;
    if watermarks_changed {
        *backcheck_watermark_dirty = true;
    }

    if *backcheck_watermark_dirty {
        match persist_tier1_backcheck_state(pool, leader_backcheck_state).await {
            Ok(()) => {
                *backcheck_watermark_dirty = false;
                *last_persisted_backcheck_tick_ms = leader_backcheck_state.last_tick_ms;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    seen_segments = leader_backcheck_state.seen_segment_ids.len(),
                    pending_segments = leader_backcheck_state.pending_segment_evaluated.len(),
                    "Failed to persist nanostore Tier-1 back-check watermarks; will retry next tick"
                );
            }
        }
    } else if let Some(tick_ms) = leader_backcheck_state.last_tick_ms {
        if should_persist_tier1_backcheck_heartbeat(*last_persisted_backcheck_tick_ms, tick_ms) {
            match persist_tier1_backcheck_heartbeat(pool, tick_ms).await {
                Ok(()) => {
                    *last_persisted_backcheck_tick_ms = Some(tick_ms);
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "Failed to persist Tier-1 back-check heartbeat; will retry later"
                    );
                }
            }
        }
    }
    true
}

/// Decoupled leader-fenced 72h late-arrival back-check & 15m RealTime safety-net task
/// (`nano/spool` Wave 2 #7). Runs independently of the 5s Tier-1 scheduled rule loop so heavy
/// multi-window backchecks or RT catch-up sweeps NEVER freeze Tier-1 scheduled claims.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_nano_ocsf_backcheck_scheduler(
    pool: sqlx::PgPool,
    nano_ocsf: Arc<nanosiem_search::NanoOcsfBackend>,
    signal_processor: Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor>,
    node_id: String,
    fence: nanosiem_core::leader::LeaderFence,
    shutdown: nanosiem_core::shutdown::ShutdownToken,
    backcheck_config: nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig,
    backcheck_interval: std::time::Duration,
    default_lookback_minutes: i64,
    max_catchup_secs: u64,
    tier0_safety_reconcile_secs: u64,
) -> tokio::task::JoinHandle<()> {
    use nanosiem_core::db::repository::DetectionRuleRepository;
    use nanosiem_core::settings::DeveloperSettingsRepository;
    use nanosiem_search::nano_ocsf::detections::{NanoOcsfDetectionRunner, NanoOcsfRuleSpec};
    use nanosiem_search::nano_ocsf::signals::is_tier0_realtime_eligible;
    use std::collections::{HashMap, HashSet};

    count_only_new_alerts(&nano_ocsf, &pool);
    let runner = Arc::new(NanoOcsfDetectionRunner::with_config(
        Arc::clone(&nano_ocsf),
        backcheck_config.clone(),
    ));
    let effective_interval =
        backcheck_interval.max(std::time::Duration::from_secs(DEFAULT_NANOSTORE_BACKCHECK_INTERVAL_SECS));

    tokio::spawn(async move {
        let rule_repo = DetectionRuleRepository::new(pool.clone());
        let dev_settings = DeveloperSettingsRepository::new(pool.clone());

        // P1-10 / NEW-P0-4 / W10-P1-5: Seed `runner`'s internal seen segments on startup inside
        // this decoupled task so seeding never delays Tier-1 scheduled claims either.
        if !shutdown.is_cancelled() {
            let runner_seed = Arc::clone(&runner);
            match tokio::task::spawn_blocking(move || runner_seed.seed_seen_segments()).await {
                Ok(Ok(count)) => {
                    tracing::info!(
                        node_id = %node_id,
                        seeded_segments = count,
                        "Seeded nanostore decoupled backcheck runner seen segments on startup"
                    );
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "Failed to seed nanostore backcheck runner seen segments on startup");
                }
                Err(error) => {
                    tracing::warn!(%error, "Seed seen segments blocking worker failed");
                }
            }
        }

        let mut leader_backcheck_state = ScheduledBackcheckState::default();
        let mut late_health = super::late_arrivals::LateArrivalHealth::default();
        let mut late_sweeper = super::late_arrivals::LateSweeper::default();
        let late_settings = super::late_arrivals::LateEventSettings::from_env();
        let mut was_backcheck_leader = false;
        let mut backcheck_watermark_dirty = false;
        let mut last_persisted_backcheck_tick_ms: Option<i64> = None;
        let mut last_tier0_safety_reconcile_ms: i64 = chrono::Utc::now().timestamp_millis();

        let mut interval = tokio::time::interval(effective_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        tracing::info!(
            node_id = %node_id,
            backcheck_interval_secs = effective_interval.as_secs(),
            tier0_safety_reconcile_secs,
            max_late_arrival_hours = backcheck_config.max_late_arrival_hours,
            max_backcheck_windows_per_tick = backcheck_config.max_backcheck_windows_per_tick,
            realtime_late_events = late_settings.enabled,
            realtime_late_alert_limit = late_settings.alert_limit,
            "Decoupled nanostore leader late-arrival backcheck & RT safety-net loop running"
        );

        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => {}
            }

            match dev_settings.is_detection_scheduler_enabled().await {
                Ok(false) => {
                    tracing::debug!(
                        "Detection scheduler disabled via developer settings; skipping nanostore backcheck pass"
                    );
                    continue;
                }
                Ok(true) => {}
                Err(error) => {
                    tracing::debug!(%error, "Could not read detection scheduler toggle in backcheck loop; proceeding");
                }
            }

            if !fence.still_leader(&pool).await {
                was_backcheck_leader = false;
                continue;
            }

            let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();

            // NAN-6063 / W10-P1-5: Reload durable Tier-1 back-check watermarks from PostgreSQL
            // whenever this replica acquires leadership (initial boot OR failover).
            if !was_backcheck_leader {
                let nano_seed = Arc::clone(&nano_ocsf);
                let horizon_cutoff_ms = chrono::Utc::now().timestamp_millis().saturating_sub(
                    (backcheck_config.max_late_arrival_hours as i64).saturating_mul(3_600_000),
                );
                let live_segment_ids = match tokio::task::spawn_blocking(move || {
                    collect_live_segment_ids_for_backcheck_within_horizon(
                        &nano_seed,
                        horizon_cutoff_ms,
                    )
                })
                .await
                {
                    Ok(ids) => ids,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "Collect live segments blocking worker failed on leadership acquisition"
                        );
                        HashSet::new()
                    }
                };
                match load_or_seed_tier1_backcheck_state(&pool, &live_segment_ids).await {
                    Ok((state, bootstrapped)) => {
                        tracing::info!(
                            node_id = %node_id,
                            bootstrapped,
                            seen_segments = state.seen_segment_ids.len(),
                            pending_segments = state.pending_segment_evaluated.len(),
                            "Hydrated nanostore Tier-1 back-check watermarks on leadership acquisition"
                        );
                        last_persisted_backcheck_tick_ms = state.last_tick_ms;
                        let now_ms = chrono::Utc::now().timestamp_millis();
                        if late_settings.enabled {
                            last_tier0_safety_reconcile_ms = resume_safety_reconcile_ms(
                                state.last_tick_ms,
                                tier0_safety_reconcile_secs,
                                max_catchup_secs,
                                now_ms,
                            );
                        }
                        late_health = super::late_arrivals::LateArrivalHealth::resume(
                            state.last_tick_ms,
                            now_ms,
                        );
                        late_sweeper = super::late_arrivals::LateSweeper::default();
                        leader_backcheck_state = state;
                        was_backcheck_leader = true;
                        backcheck_watermark_dirty = false;
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "Failed to hydrate nanostore Tier-1 back-check watermarks from PostgreSQL; will retry next tick before running backchecks"
                        );
                        continue;
                    }
                }
            }

            if shutdown.is_cancelled() {
                break;
            }

            let tier0_active = !crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&pool)
                .await
                .is_empty()
                || nanosiem_core::nanostore_control_plane::has_active_pg_ingest_nodes(&pool).await;
            let active_rules = match rule_repo.list_active().await {
                Ok(rules) => rules,
                Err(error) => {
                    tracing::debug!(%error, "Failed to load active rules for leader back-check pass");
                    continue;
                }
            };

            // (a) RealTime fallback when no Tier-0 ingest endpoint is configured, OR Tier-1 gap
            //     reconciliation / 15m safety-net sweep when Tier-0 is active (`A4.2`).
            let rt_rules: Vec<nanosiem_core::models::DetectionRule> = active_rules
                .iter()
                .filter(|rule| is_tier0_realtime_eligible(rule))
                .cloned()
                .collect();
            if !rt_rules.is_empty() {
                let default_suppression_secs =
                    signal_processor.config().default_suppression_window_secs;
                if !tier0_active {
                    let specs: Vec<NanoOcsfRuleSpec> = rt_rules
                        .iter()
                        .map(|r| {
                            let mut spec = detection_rule_to_nano_spec_with_suppression(
                                r,
                                default_lookback_minutes,
                                &tenant_id,
                                default_suppression_secs,
                            );
                            spec.npl_query = append_exclude_nano_replay_filter(&spec.npl_query);
                            spec
                        })
                        .collect();
                    let rules_by_id: HashMap<String, &nanosiem_core::models::DetectionRule> =
                        rt_rules.iter().map(|r| (r.id.to_string(), r)).collect();
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let runner_clone = Arc::clone(&runner);
                    if let Ok(Ok(mut report)) =
                        tokio::task::spawn_blocking(move || runner_clone.tick(&specs, now_ms)).await
                    {
                        report.alerts = filter_out_replay_alerts(report.alerts);
                        if fence.still_leader(&pool).await {
                            let rep = signal_processor
                                .process_tier1_alerts(&rules_by_id, &report.alerts)
                                .await;
                            if rep.failed_alerts > 0 {
                                let forgotten = runner.forget_dedup_hashes(
                                    report
                                        .alerts
                                        .iter()
                                        .filter(|a| rep.failed_rule_ids.contains(&a.rule_id))
                                        .map(|a| a.dedup_hash.as_str()),
                                );
                                tracing::warn!(
                                    failed_alerts = rep.failed_alerts,
                                    transient_errors = rep.transient_errors,
                                    requeued_alerts = forgotten,
                                    "Tier-1 RealTime fallback had transient PG alert persistence failures; failed alerts will be emitted again next tick"
                                );
                            }
                        }
                    }
                } else {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let pending_gap = signal_processor.load_pending_tier0_gap_state().await;
                    let safety_due = tier0_safety_reconcile_secs > 0
                        && now_ms.saturating_sub(last_tier0_safety_reconcile_ms)
                            >= (tier0_safety_reconcile_secs as i64).saturating_mul(1_000);
                    let catchup_window: Option<(
                        i64,
                        i64,
                        String,
                        Option<nanosiem_search::nano_ocsf::signals::PendingTier0Gap>,
                    )> = if let Some(gap) = pending_gap {
                        let sweep_end_ms = gap
                            .gap_end_ms
                            .map_or(now_ms, |e| e.min(now_ms))
                            .max(gap.gap_start_ms);
                        Some((gap.gap_start_ms, sweep_end_ms, gap.reason.clone(), Some(gap)))
                    } else if safety_due {
                        Some((
                            last_tier0_safety_reconcile_ms.saturating_sub(
                                nanosiem_search::nano_ocsf::detections::WATERMARK_OVERLAP_BUFFER_MS,
                            ),
                            now_ms,
                            "periodic_safety_net".to_string(),
                            None,
                        ))
                    } else {
                        None
                    };

                    if let Some((gap_start_ms, sweep_end_ms, reason, pending_gap_snapshot)) =
                        catchup_window
                    {
                        let specs: Vec<NanoOcsfRuleSpec> = rt_rules
                            .iter()
                            .map(|r| {
                                let mut spec = detection_rule_to_nano_spec_with_suppression(
                                    r,
                                    default_lookback_minutes,
                                    &tenant_id,
                                    default_suppression_secs,
                                );
                                spec.npl_query =
                                    append_exclude_nano_replay_filter(&spec.npl_query);
                                spec
                            })
                            .collect();
                        let rules_by_id: HashMap<String, &nanosiem_core::models::DetectionRule> =
                            rt_rules.iter().map(|r| (r.id.to_string(), r)).collect();
                        let nano_rt = Arc::clone(&nano_ocsf);
                        let max_late_hours = backcheck_config.max_late_arrival_hours;
                        if pending_gap_snapshot.is_some() && late_settings.enabled {
                            late_health.note_realtime_gap();
                        }
                        let gap = super::late_arrivals::RealtimeGap {
                            start_ms: gap_start_ms,
                            end_ms: pending_gap_snapshot.as_ref().and_then(|g| g.gap_end_ms),
                            sweep_end_ms,
                            now_ms,
                        };
                        let mut sweeper = std::mem::take(&mut late_sweeper);
                        let catchup_res = tokio::task::spawn_blocking(move || {
                            let res = evaluate_realtime_gap_with_late_arrivals(
                                &nano_rt,
                                &specs,
                                &mut sweeper,
                                late_settings.enabled,
                                gap,
                                max_late_hours,
                                max_catchup_secs,
                            );
                            (sweeper, res)
                        })
                        .await
                        .map(|(sweeper, res)| {
                            late_sweeper = sweeper;
                            res
                        });
                        match catchup_res {
                            Ok(Ok(GapSweep {
                                mut report,
                                mut late_segments,
                                late_hashes,
                                late_capped,
                                late_unfinished,
                            })) => {
                                report.alerts = filter_out_replay_alerts(report.alerts);
                                report.alerts = filter_already_matched_realtime_catchup_alerts(
                                    &pool,
                                    gap_start_ms,
                                    report.alerts,
                                )
                                .await;
                                if let Err(error) = super::late_arrivals::take_out_alerted(
                                    &pool,
                                    &mut report.alerts,
                                    &late_hashes,
                                    &rules_by_id,
                                )
                                .await
                                {
                                    // Not known which late alerts are new: try them all again.
                                    tracing::warn!(%error, "Looking up existing alerts failed; late events wait for the next run");
                                    report.alerts.retain(|a| !late_hashes.contains(&a.dedup_hash));
                                    report.coverage_gaps.push(
                                        nanosiem_search::nano_ocsf::detections::RuleCoverageGap {
                                            rule_id: String::new(),
                                            rule_name: "real-time rules".to_string(),
                                            window_start_ms: gap.start_ms,
                                            window_end_ms: gap.sweep_end_ms,
                                            reason: format!("alert_lookup_failed: {error}"),
                                        },
                                    );
                                    late_segments.clear();
                                    late_sweeper.keep_missed();
                                }
                                let limited = late_sweeper.limit(
                                    &mut report.alerts,
                                    &late_hashes,
                                    &late_capped,
                                    late_settings.alert_limit,
                                    &gap,
                                );
                                let committed = commit_realtime_gap_sweep_as_leader(
                                    &fence,
                                    &pool,
                                    &signal_processor,
                                    &rules_by_id,
                                    &report,
                                    pending_gap_snapshot.as_ref(),
                                    &reason,
                                    gap_start_ms,
                                    sweep_end_ms,
                                    now_ms,
                                    rt_rules.len(),
                                    &mut last_tier0_safety_reconcile_ms,
                                )
                                .await;
                                let Some(failed_alerts) = committed else {
                                    was_backcheck_leader = false;
                                    continue;
                                };
                                if failed_alerts == 0 {
                                    if let Some(over) =
                                        late_sweeper.commit(late_segments, limited, now_ms)
                                    {
                                        let names = rules_by_id
                                            .iter()
                                            .map(|(id, rule)| (id.clone(), rule.name.clone()))
                                            .collect();
                                        super::late_arrivals::report_over_limit(
                                            &pool,
                                            over,
                                            &names,
                                            late_settings.alert_limit,
                                        )
                                        .await;
                                    }
                                }
                                let capped: std::collections::BTreeSet<String> = report
                                    .truncated_rules
                                    .iter()
                                    .chain(&report.scan_cap_truncated_rules)
                                    .map(|id| {
                                        rules_by_id.get(id).map_or(id.clone(), |r| r.name.clone())
                                    })
                                    .collect();
                                // With late segments left, the regular sweep runs again later.
                                if !late_unfinished {
                                    super::late_arrivals::report_realtime_catchup_limit(
                                        &pool,
                                        &capped.into_iter().collect::<Vec<_>>(),
                                    )
                                    .await;
                                }
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    reason = %reason,
                                    gap_start_ms,
                                    error = %err,
                                    "Tier-1 RealTime gap catch-up reconciliation failed; retaining gap for retry"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    reason = %reason,
                                    error = %err,
                                    "Tier-1 RealTime gap catch-up worker panicked; retaining gap for retry"
                                );
                            }
                        }
                    }
                }
            }

            if shutdown.is_cancelled() {
                break;
            }

            // (b) 72h late-arrival back-checks for newly arrived late segments on scheduled log
            //     AND behavioral deviation (`dataset=deviations`, `class_uid=2099`) rules (`NAN-6223`).
            let scheduled_log_rules: Vec<nanosiem_core::models::DetectionRule> = active_rules
                .into_iter()
                .filter(|rule| {
                    if rule.is_retro_hunt() || rule.detection_mode != DetectionMode::Scheduled {
                        return false;
                    }
                    let resolved_ds =
                        nanosiem_core::search::query_processing::resolve_dataset_selector(
                            rule.query.trim(),
                            rule.dataset.as_deref(),
                        )
                        .ok()
                        .and_then(|(_, ds)| ds)
                        .or_else(|| rule.dataset.clone());
                    resolved_ds.as_deref().is_none_or(|d| {
                        d.is_empty()
                            || d.eq_ignore_ascii_case("logs")
                            || d.eq_ignore_ascii_case("deviations")
                            || d.eq_ignore_ascii_case("deviation")
                    })
                })
                .collect();

            let now_ms = chrono::Utc::now().timestamp_millis();
            let default_suppression_secs =
                signal_processor.config().default_suppression_window_secs;
            let specs_for_backcheck: Vec<NanoOcsfRuleSpec> = scheduled_log_rules
                .iter()
                .map(|r| {
                    let mut spec = detection_rule_to_nano_spec_with_suppression(
                        r,
                        default_lookback_minutes,
                        &tenant_id,
                        default_suppression_secs,
                    );
                    spec.npl_query = append_exclude_nano_replay_filter(&spec.npl_query);
                    spec
                })
                .collect();
            let state_snapshot = leader_backcheck_state.clone();
            let state_before = leader_backcheck_state.clone();
            let runner_bc = Arc::clone(&runner);
            let nano_bc = Arc::clone(&nano_ocsf);
            let bc_cfg = backcheck_config.clone();

            match tokio::task::spawn_blocking(move || {
                run_late_arrival_backchecks_for_scheduled_rules(
                    &nano_bc,
                    &runner_bc,
                    &specs_for_backcheck,
                    &state_snapshot,
                    &bc_cfg,
                    now_ms,
                )
            })
            .await
            {
                Ok(Ok((updated_state, bc_alerts, bc_windows))) => {
                    let bc_alerts = filter_out_replay_alerts(bc_alerts);
                    if !commit_late_arrival_backcheck_as_leader(
                        &fence,
                        &pool,
                        &signal_processor,
                        &scheduled_log_rules,
                        updated_state,
                        &bc_alerts,
                        bc_windows,
                        &mut leader_backcheck_state,
                        &mut backcheck_watermark_dirty,
                        &mut last_persisted_backcheck_tick_ms,
                    )
                    .await
                    {
                        was_backcheck_leader = false;
                        continue;
                    }
                    if !scheduled_log_rules.is_empty() {
                        let nano_meta = Arc::clone(&nano_ocsf);
                        let segments = tokio::task::spawn_blocking(move || {
                            collect_backcheck_segment_meta(&nano_meta)
                        })
                        .await
                        .unwrap_or_default();
                        let found = late_health.observe(
                            &segments,
                            &state_before,
                            &leader_backcheck_state,
                            bc_windows,
                            backcheck_config.max_backcheck_windows_per_tick,
                            backcheck_config.max_late_arrival_hours,
                            now_ms,
                        );
                        late_health
                            .report(&pool, found, backcheck_config.max_late_arrival_hours, now_ms)
                            .await;
                    }
                    let nano_health = Arc::clone(&nano_ocsf);
                    let max_late_hours = backcheck_config.max_late_arrival_hours;
                    let has_scheduled = !scheduled_log_rules.is_empty();
                    let mut health = std::mem::take(&mut late_health);
                    let check_tenant = tenant_id.clone();
                    let checked = tokio::task::spawn_blocking(move || {
                        let res = health.check_too_old(
                            &nano_health,
                            &check_tenant,
                            has_scheduled,
                            max_late_hours,
                            now_ms,
                        );
                        (health, res)
                    })
                    .await;
                    match checked {
                        Ok((health, res)) => {
                            late_health = health;
                            match res {
                                Ok(Some(too_old)) => {
                                    super::late_arrivals::report_too_old(
                                        &pool,
                                        too_old,
                                        has_scheduled,
                                        !rt_rules.is_empty(),
                                        max_late_hours,
                                    )
                                    .await;
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    tracing::warn!(%error, "Counting events older than the late-arrival limit failed; will retry");
                                }
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "Late-arrival health worker panicked");
                        }
                    }
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "Nanostore late-arrival back-check scan failed");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Nanostore late-arrival back-check worker panicked");
                }
            }
        }
    })
}

/// Outcome of one batched `nano/spool` `rule_runtime_sync` reconciliation pass (`Wave 2 #9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NanoRuntimeSyncBatchOutcome {
    Idle,
    Synced {
        claimed: usize,
        completed: usize,
        released_for_recheck: usize,
    },
    Failed {
        claimed: usize,
        error: String,
    },
}

/// Batch-claim up to `limit` pending `detection_rule_runtime_sync_jobs` rows atomically using
/// `FOR UPDATE SKIP LOCKED` (`nano/spool` Wave 2 #9).
pub(crate) async fn claim_pending_runtime_sync_batch(
    pool: &sqlx::PgPool,
    owner: &str,
    limit: i64,
) -> Result<Vec<PendingRuntimeSync>, String> {
    use nanosiem_rules::tuning::versions::MAX_RUNTIME_SYNC_ATTEMPTS;

    let rows = sqlx::query_as::<_, (uuid::Uuid, i32)>(
        r#"
        WITH to_claim AS (
            SELECT rule_id, desired_version_id
            FROM detection_rule_runtime_sync_jobs
            WHERE NOT (attempts >= $1 AND COALESCE(last_error, '') LIKE '[poison]%')
              AND (status = 'pending'
                   OR updated_at <= NOW() - (
                       CASE
                           WHEN attempts >= $1 THEN INTERVAL '15 minutes'
                           ELSE INTERVAL '5 seconds' * LEAST(attempts, 60)
                       END
                   ))
              AND (claimed_by IS NULL OR claimed_at < NOW() - INTERVAL '5 minutes')
            ORDER BY updated_at
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        UPDATE detection_rule_runtime_sync_jobs job
        SET claimed_by = $3, claimed_at = NOW(), updated_at = NOW()
        FROM to_claim c
        WHERE job.rule_id = c.rule_id
          AND job.desired_version_id = c.desired_version_id
        RETURNING job.rule_id, job.desired_version_id
        "#,
    )
    .bind(MAX_RUNTIME_SYNC_ATTEMPTS)
    .bind(limit.max(1))
    .bind(owner)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|(rule_id, desired_version_id)| PendingRuntimeSync {
            rule_id,
            desired_version_id,
        })
        .collect())
}

/// Execute ONE batched `nano/spool` runtime-sync pass (`Wave 2 #9` / `P1 #4`):
/// 1. Batch-claims up to `limit` pending rows (`LIMIT 500`, `FOR UPDATE SKIP LOCKED`) and sorts
///    them deterministically by `rule_id`.
/// 2. Snapshots a deterministic content fingerprint over rule-definition columns (`query`, `mode`,
///    `detection_mode`, `archived`, `severity`, `alert_mode`, `tags`, `dataset`) in 1 query BEFORE
///    sync — immune to `updated_at` trigger noise from `match_count` / `last_run_at` / claim writes!
/// 3. Invokes `sync_fn` ONCE (broadcasting one atomic Tier-0 snapshot to all ingest nodes).
/// 4. On `Ok(())`: bulk-deletes all claimed rows whose definition fingerprint still matches (or
///    whose rule was hard-deleted), immediately releases mid-sync-edited rows back to `status =
///    'pending'` (zero 15m stranding!), releases leases on bulk-DELETE error, and resolves any
///    active dead-letter system-health alerts.
/// 5. On `Err(msg)`: bulk-fails all claimed rows in 1 sorted `UNNEST` update (only classifying as
///    `[poison]` when `claimed_count == 1`, never poisoning a multi-rule snapshot batch, and
///    handling update errors cleanly without stranding leases).
pub(crate) async fn reconcile_nanostore_runtime_sync_batch_with<F, Fut>(
    pool: &sqlx::PgPool,
    owner: &str,
    limit: i64,
    sync_fn: F,
) -> Result<NanoRuntimeSyncBatchOutcome, String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    use nanosiem_rules::tuning::versions::{
        is_deterministic_runtime_sync_poison, is_runtime_sync_dead_letter,
        MAX_RUNTIME_SYNC_ATTEMPTS, RUNTIME_SYNC_POISON_PREFIX,
    };
    use std::collections::HashMap;

    let mut claimed = claim_pending_runtime_sync_batch(pool, owner, limit).await?;
    if claimed.is_empty() {
        return Ok(NanoRuntimeSyncBatchOutcome::Idle);
    }
    // Sort deterministically by `rule_id` for deadlock-free lock ordering on bulk DELETE / UPDATE.
    claimed.sort_by_key(|p| p.rule_id);
    let claimed_count = claimed.len();
    let claimed_rule_ids: Vec<uuid::Uuid> = claimed.iter().map(|p| p.rule_id).collect();
    let claimed_versions: Vec<i32> = claimed.iter().map(|p| p.desired_version_id).collect();

    // Snapshot pre-sync rule-definition fingerprints in ONE query (immune to `updated_at` trigger
    // mutations from stats/claim updates, while catching every concurrent definition edit!).
    let pre_sync_fps: HashMap<uuid::Uuid, String> = match sqlx::query_as::<_, (uuid::Uuid, String)>(
        r#"
        SELECT r.id,
               md5(concat_ws(
                   E'\x1f',
                   COALESCE(r.query, ''),
                   COALESCE(r.mode::text, ''),
                   COALESCE(r.detection_mode::text, ''),
                   r.archived::text,
                   COALESCE(r.severity::text, ''),
                   COALESCE(r.alert_mode::text, ''),
                   COALESCE(array_to_string(r.tags, E'\x1e'), ''),
                   COALESCE(r.dataset, '')
               )) AS def_fp
        FROM detection_rules r
        WHERE r.id = ANY($1)
        "#,
    )
    .bind(&claimed_rule_ids)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows.into_iter().collect(),
        Err(err) => {
            // Release our leases immediately so rows are never stranded for 5 minutes.
            let _ = sqlx::query(
                "UPDATE detection_rule_runtime_sync_jobs \
                 SET claimed_by = NULL, claimed_at = NULL \
                 WHERE rule_id = ANY($1) AND claimed_by = $2",
            )
            .bind(&claimed_rule_ids)
            .bind(owner)
            .execute(pool)
            .await;
            return Err(format!(
                "snapshot rule definition fingerprints before Tier-0 batch sync: {err}"
            ));
        }
    };

    match sync_fn().await {
        Ok(()) => {
            let mut has_rule_flags: Vec<bool> = Vec::with_capacity(claimed_count);
            let mut expected_fps: Vec<Option<String>> = Vec::with_capacity(claimed_count);
            for rid in &claimed_rule_ids {
                match pre_sync_fps.get(rid) {
                    Some(fp) => {
                        has_rule_flags.push(true);
                        expected_fps.push(Some(fp.clone()));
                    }
                    None => {
                        has_rule_flags.push(false);
                        expected_fps.push(None);
                    }
                }
            }

            let completed_ids: Vec<uuid::Uuid> = match sqlx::query_scalar(
                r#"
                WITH locked AS MATERIALIZED (
                    SELECT rule_id FROM detection_rule_runtime_sync_jobs
                    WHERE rule_id = ANY($1::uuid[])
                    ORDER BY rule_id
                    FOR UPDATE
                ),
                expected AS (
                    SELECT rule_id, desired_version_id, has_rule, expected_def_fp
                    FROM UNNEST($1::uuid[], $2::int[], $3::bool[], $4::text[])
                         AS v(rule_id, desired_version_id, has_rule, expected_def_fp)
                ),
                eligible AS (
                    SELECT e.rule_id, e.desired_version_id
                    FROM expected e
                    LEFT JOIN detection_rules r ON r.id = e.rule_id
                    WHERE (
                        e.has_rule
                        AND r.id IS NOT NULL
                        AND md5(concat_ws(
                            E'\x1f',
                            COALESCE(r.query, ''),
                            COALESCE(r.mode::text, ''),
                            COALESCE(r.detection_mode::text, ''),
                            r.archived::text,
                            COALESCE(r.severity::text, ''),
                            COALESCE(r.alert_mode::text, ''),
                            COALESCE(array_to_string(r.tags, E'\x1e'), ''),
                            COALESCE(r.dataset, '')
                        )) = e.expected_def_fp
                    ) OR (NOT e.has_rule AND r.id IS NULL)
                )
                DELETE FROM detection_rule_runtime_sync_jobs job
                USING locked, eligible el
                WHERE job.rule_id = locked.rule_id
                  AND job.rule_id = el.rule_id
                  AND job.desired_version_id = el.desired_version_id
                  AND job.claimed_by = $5
                RETURNING job.rule_id
                "#,
            )
            .bind(&claimed_rule_ids)
            .bind(&claimed_versions)
            .bind(&has_rule_flags)
            .bind(&expected_fps)
            .bind(owner)
            .fetch_all(pool)
            .await
            {
                Ok(ids) => ids,
                Err(e) => {
                    // Release our leases immediately so rows are never stranded for 5 minutes.
                    let _ = sqlx::query(
                        "UPDATE detection_rule_runtime_sync_jobs \
                         SET claimed_by = NULL, claimed_at = NULL \
                         WHERE rule_id = ANY($1) AND claimed_by = $2",
                    )
                    .bind(&claimed_rule_ids)
                    .bind(owner)
                    .execute(pool)
                    .await;
                    return Err(format!("bulk-complete nanostore runtime sync batch: {e}"));
                }
            };

            let completed_count = completed_ids.len();
            let mut released_for_recheck = 0usize;
            if completed_count < claimed_count {
                // Immediately release any row still owned by us whose definition changed mid-sync
                // and reset `status = 'pending'` so previously-failed rows are re-synced on the
                // next pass instead of waiting 15 minutes (`Wave 2 P1 #4`)!
                match sqlx::query(
                    "UPDATE detection_rule_runtime_sync_jobs \
                     SET status = 'pending', claimed_by = NULL, claimed_at = NULL, updated_at = NOW() \
                     WHERE rule_id = ANY($1) AND claimed_by = $2",
                )
                .bind(&claimed_rule_ids)
                .bind(owner)
                .execute(pool)
                .await
                {
                    Ok(res) => {
                        released_for_recheck = usize::try_from(res.rows_affected()).unwrap_or(0);
                    }
                    Err(err) => {
                        tracing::warn!(
                            claimed = claimed_count,
                            completed = completed_count,
                            error = %err,
                            "Failed releasing mid-sync-edited nanostore runtime sync rows"
                        );
                    }
                }
            }

            // Resolve any active dead-letter system health alerts for completed rules in 1 indexed
            // check (0 follow-up writes in the common healthy case).
            if !completed_ids.is_empty() {
                let dedup_keys: Vec<String> = completed_ids
                    .iter()
                    .map(|rid| format!("detection:runtime_sync:dead_letter:{rid}"))
                    .collect();
                if let Ok(active_keys) = sqlx::query_scalar::<_, String>(
                    "SELECT dedup_key FROM system_health_events \
                     WHERE tenant_id = 'default' AND status = 'active' AND dedup_key = ANY($1)",
                )
                .bind(&dedup_keys)
                .fetch_all(pool)
                .await
                {
                    if !active_keys.is_empty() {
                        let health =
                            nanosiem_core::system_health::SystemHealthRepository::new(pool.clone());
                        for key in active_keys {
                            let _ = health.resolve_by_dedup_key(&key).await;
                        }
                    }
                }
            }

            Ok(NanoRuntimeSyncBatchOutcome::Synced {
                claimed: claimed_count,
                completed: completed_count,
                released_for_recheck,
            })
        }
        Err(message) => {
            // Wave 2 P1 #4: NEVER stamp `[poison]` across a multi-rule snapshot batch — only
            // quarantine deterministic poison errors when a single rule was claimed!
            let is_poison = claimed_count == 1 && is_deterministic_runtime_sync_poison(&message);
            let stored_error = if is_poison && !message.starts_with(RUNTIME_SYNC_POISON_PREFIX) {
                format!("{RUNTIME_SYNC_POISON_PREFIX}{message}")
            } else {
                message.clone()
            };

            let failed_rows: Vec<(uuid::Uuid, i32, i32)> = match sqlx::query_as(
                r#"
                WITH locked AS MATERIALIZED (
                    SELECT rule_id FROM detection_rule_runtime_sync_jobs
                    WHERE rule_id = ANY($1::uuid[])
                    ORDER BY rule_id
                    FOR UPDATE
                )
                UPDATE detection_rule_runtime_sync_jobs job
                SET status = 'failed',
                    attempts = job.attempts + 1,
                    claimed_by = NULL,
                    claimed_at = NULL,
                    last_error = LEFT($4, 2000),
                    updated_at = NOW()
                FROM locked,
                     UNNEST($1::uuid[], $2::int[]) AS v(rule_id, desired_version_id)
                WHERE job.rule_id = locked.rule_id
                  AND job.rule_id = v.rule_id
                  AND job.desired_version_id = v.desired_version_id
                  AND job.claimed_by = $3
                RETURNING job.rule_id, job.desired_version_id, job.attempts
                "#,
            )
            .bind(&claimed_rule_ids)
            .bind(&claimed_versions)
            .bind(owner)
            .bind(&stored_error)
            .fetch_all(pool)
            .await
            {
                Ok(rows) => rows,
                Err(update_err) => {
                    tracing::warn!(
                        claimed = claimed_count,
                        sync_error = %message,
                        update_error = %update_err,
                        "Failed marking nanostore runtime sync batch failed; releasing claim leases"
                    );
                    let _ = sqlx::query(
                        "UPDATE detection_rule_runtime_sync_jobs \
                         SET claimed_by = NULL, claimed_at = NULL \
                         WHERE rule_id = ANY($1) AND claimed_by = $2",
                    )
                    .bind(&claimed_rule_ids)
                    .bind(owner)
                    .execute(pool)
                    .await;
                    return Err(format!(
                        "mark nanostore runtime sync batch failed ({message}): {update_err}"
                    ));
                }
            };

            let health = nanosiem_core::system_health::SystemHealthRepository::new(pool.clone());
            for (rule_id, desired_version_id, attempts) in failed_rows {
                if is_runtime_sync_dead_letter(attempts) {
                    if is_poison {
                        tracing::error!(
                            rule_id = %rule_id,
                            desired_version_id,
                            attempts,
                            max_attempts = MAX_RUNTIME_SYNC_ATTEMPTS,
                            "Detection rule runtime sync job quarantined after deterministic poison error; update or revert rule to re-trigger"
                        );
                        metrics::counter!(
                            "nano_poison_batch_dead_letter_total",
                            "queue" => "rule_runtime_sync",
                        )
                        .increment(1);
                    } else {
                        tracing::error!(
                            rule_id = %rule_id,
                            desired_version_id,
                            attempts,
                            "Detection rule runtime sync failing repeatedly on transient error; continuing at 15m capped backoff until storage recovers"
                        );
                    }
                    let (title, summary) = if is_poison {
                        (
                            "Detection rule runtime sync quarantined after repeated poison failures",
                            format!(
                                "Real-time detection rule {} (version {}) hit a deterministic runtime error {} time(s) \
                                 and was quarantined at the {} attempt cap. Last error: {}",
                                rule_id,
                                desired_version_id,
                                attempts,
                                MAX_RUNTIME_SYNC_ATTEMPTS,
                                nanosiem_core::db::pg_text::pg_safe_error_text(&stored_error),
                            ),
                        )
                    } else {
                        (
                            "Detection rule runtime sync stalled on repeated transient failures",
                            format!(
                                "Real-time detection rule {} (version {}) has failed runtime reconciliation {} time(s) \
                                 and is retrying at 15-minute capped backoff until storage recovers. Last error: {}",
                                rule_id,
                                desired_version_id,
                                attempts,
                                nanosiem_core::db::pg_text::pg_safe_error_text(&stored_error),
                            ),
                        )
                    };
                    let mut event = nanosiem_core::system_health::PublishHealthEvent::new(
                        format!("detection:runtime_sync:dead_letter:{rule_id}"),
                        nanosiem_core::system_health::HealthCategory::Integration,
                        nanosiem_core::system_health::HealthSeverity::Critical,
                        title,
                        summary,
                        "rule_runtime_sync",
                        "rule_version_manager",
                    );
                    event.resource_type = "detection_rule".to_string();
                    event.resource_id = Some(rule_id.to_string());
                    let _ = health.publish(&event).await;
                }
            }

            Ok(NanoRuntimeSyncBatchOutcome::Failed {
                claimed: claimed_count,
                error: message,
            })
        }
    }
}

/// Concurrently probe `/health` and `/metrics` across all configured `nanostore` ingest endpoints
/// (`Wave 2 #21b`) using bounded `buffer_unordered` + per-endpoint `tokio::join!` so one hung
/// ingest pod never stalls watchdog checks for sibling nodes. Returns deterministically ordered
/// degraded reasons.
pub(crate) async fn probe_nanostore_ingest_endpoints(
    client: &reqwest::Client,
    endpoints: &[String],
    internal_token: Option<&str>,
) -> Vec<String> {
    use futures::{stream, StreamExt};

    if endpoints.is_empty() {
        return Vec::new();
    }

    let owned_endpoints: Vec<(usize, String)> = endpoints.iter().cloned().enumerate().collect();
    let mut per_endpoint: Vec<(usize, Vec<String>)> = stream::iter(owned_endpoints)
        .map(|(idx, base)| async move {
            let trimmed = base.trim_end_matches('/');
            let health_url = format!("{trimmed}/health");
            let metrics_url = format!("{trimmed}/metrics");

            let health_fut = async {
                match client.get(&health_url).send().await {
                    Ok(resp) if resp.status().is_success() => None,
                    Ok(resp) => Some(format!("{health_url} -> HTTP {}", resp.status())),
                    Err(e) => Some(format!("{health_url} -> {e}")),
                }
            };
            let metrics_fut = async {
                let mut metrics_req = client.get(&metrics_url);
                if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
                    // Carbon-08 P1-3: `/metrics` authenticates via `X-Nano-Internal-Token`.
                    metrics_req = metrics_req.header(
                        crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
                        tok,
                    );
                }
                match metrics_req.send().await {
                    Ok(resp) if resp.status().is_success() => None,
                    Ok(resp) => Some(format!("{metrics_url} -> HTTP {}", resp.status())),
                    Err(e) => Some(format!("{metrics_url} -> {e}")),
                }
            };

            let (health_err, metrics_err) = tokio::join!(health_fut, metrics_fut);
            let mut reasons = Vec::new();
            if let Some(reason) = health_err {
                reasons.push(reason);
            }
            if let Some(reason) = metrics_err {
                reasons.push(reason);
            }
            (idx, reasons)
        })
        .buffer_unordered(NANO_WATCHDOG_PROBE_CONCURRENCY)
        .collect()
        .await;

    per_endpoint.sort_by_key(|(idx, _)| *idx);
    per_endpoint
        .into_iter()
        .flat_map(|(_, reasons)| reasons)
        .collect()
}

/// Returns `true` when the `nano/spool` Tier-1 loop just processed a full batch of due rules and
/// still has both batch-count and wall-clock headroom to immediately drain the next backlog batch.
pub(crate) fn should_continue_nanostore_drain(
    claimed_count: usize,
    batch_size: i64,
    batches_run: usize,
    max_drain_batches: usize,
    elapsed: std::time::Duration,
    max_drain_duration: std::time::Duration,
) -> bool {
    let target = usize::try_from(batch_size.max(1)).unwrap_or(1);
    claimed_count >= target
        && batches_run < max_drain_batches
        && elapsed < max_drain_duration
}


/// Per-node timeout for one physical erasure (it rewrites segments).
const NANOSTORE_GDPR_ERASE_TIMEOUT_SECS: u64 = 900;

/// One pass of the nano/spool GDPR erasure queue (round 3 #7): claim due jobs, post each to every
/// node, mark it done when all nodes report `complete: true`, else schedule a retry (bounded at
/// [`nanosiem_core::gdpr::nanostore_jobs::MAX_GDPR_ERASE_ATTEMPTS`]). Returns how many jobs finished.
pub(crate) async fn run_nanostore_gdpr_jobs_once(
    pool: &sqlx::PgPool,
    client: &reqwest::Client,
    endpoints: &[String],
    internal_token: Option<&str>,
    admin_token: Option<&str>,
) -> usize {
    use nanosiem_core::gdpr::nanostore_jobs;
    use nanosiem_core::system_health::{
        auth_circuit::{global_auth_circuit_registry, is_auth_status_code, AuthCircuitDecision},
        HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
    };
    use sha2::{Digest, Sha256};

    const GDPR_CIRCUIT_KEY: &str = "nano_spool:gdpr_erase";
    let cred_fp = {
        let mut h = Sha256::new();
        h.update(internal_token.unwrap_or("").trim().as_bytes());
        h.update(b"\x00");
        h.update(admin_token.unwrap_or("").trim().as_bytes());
        hex::encode(h.finalize())
    };
    let circuits = global_auth_circuit_registry();
    if let AuthCircuitDecision::Blocked { retry_after_secs, .. } =
        circuits.allow_request(GDPR_CIRCUIT_KEY, chrono::Utc::now(), Some(&cred_fp))
    {
        tracing::warn!(
            retry_after_secs,
            "nano/spool GDPR erasure circuit breaker is open after repeated 401/403 responses; skipping claim pass"
        );
        return 0;
    }

    if let Err(err) = nanostore_jobs::ensure_jobs_table(pool).await {
        tracing::warn!(error = %err, "nano/spool GDPR erasure queue unavailable");
        circuits.record_non_auth_error(GDPR_CIRCUIT_KEY, chrono::Utc::now());
        return 0;
    }
    let jobs = match nanostore_jobs::claim_due(pool, 10, (NANOSTORE_GDPR_ERASE_TIMEOUT_SECS + 60) as i64).await {
        Ok(j) => j,
        Err(err) => {
            tracing::warn!(error = %err, "could not claim nano/spool GDPR erasure jobs");
            circuits.record_non_auth_error(GDPR_CIRCUIT_KEY, chrono::Utc::now());
            return 0;
        }
    };
    if jobs.is_empty() {
        circuits.record_non_auth_error(GDPR_CIRCUIT_KEY, chrono::Utc::now());
    } else {
        // Wake all active HPA ingest pods immediately via LISTEN/NOTIFY to scrub RAM/WAL.
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_GDPR,
        )
        .await;
    }
    let mut finished = 0usize;
    let health = SystemHealthRepository::new(pool.clone());
    for job in jobs {
        let body = serde_json::json!({
            "tenant_id": job.tenant_id,
            "subject_hashes": [job.subject_sha256],
            "subject_lengths": [job.subject_len],
            "request_id": job.request_id.to_string(),
            "mode": job.mode,
        });
        let mut per_node = Vec::new();
        let mut errors = Vec::new();
        let mut auth_status: Option<u16> = None;
        let mut any_auth_ok = false;
        let mut completed_stores: Vec<&'static str> = Vec::new();
        let mut store_checks = serde_json::Map::new();

        // P0-09 Part C: Advance the tenant's monotonic GDPR erasure generation so any in-flight
        // `NanoSignalProcessor` drain re-fetches active GDPR rules and fences before materializing
        // alert evidence, review rows, or class 2004 findings.
        let tenant_erasure_gen = match nanostore_jobs::bump_tenant_gdpr_generation(pool, &job.tenant_id).await {
            Ok(g) => g,
            Err(err) => {
                errors.push(format!("bump_tenant_gdpr_generation: {err}"));
                0
            }
        };
        // Load plaintext subject while the erasure job is still pending (before `mark_done` scrubs
        // `gdpr_erasure_tombstones.subject_identifier`) so queued signal payloads & pending finding
        // outbox rows can be scrubbed against BOTH exact/substring plaintext and SHA-256 hash.
        let plaintext_subject = match nanostore_jobs::load_plaintext_subject_for_job(
            pool,
            job.request_id,
            &job.tenant_id,
        )
        .await
        {
            Ok(p) => p,
            Err(err) => {
                errors.push(format!("load_plaintext_subject_for_job: {err}"));
                None
            }
        };

        // Multi-VM HPA safety: check ALL non-stopped PG-registered ingest nodes (including
        // `starting` and `draining` pods whose heartbeat was at/after job creation) and require
        // verified local RAM/WAL acks in `nanostore_gdpr_erase_node_acks` BEFORE running the
        // single-coordinator catalog/object-store purge and marking the job `done`.
        let mut pg_check_failed = false;
        let required_pg_nodes =
            match nanosiem_core::nanostore_control_plane::list_gdpr_required_ingest_nodes(
                pool,
                job.created_at,
            )
            .await
            {
                Ok(n) => n,
                Err(err) => {
                    pg_check_failed = true;
                    errors.push(format!("list_gdpr_required_ingest_nodes: {err}"));
                    Vec::new()
                }
            };
        let check_now = chrono::Utc::now();
        let lease_cutoff = check_now
            - chrono::Duration::seconds(
                nanosiem_core::nanostore_control_plane::INGEST_NODE_LEASE_TTL_SECS,
            );
        let job_age = check_now.signed_duration_since(job.created_at);
        let mut missing_live_acks: Vec<String> = Vec::new();
        let mut missing_lapsed_acks: Vec<String> = Vec::new();
        let mut pg_node_urls: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut coordinator_url: Option<String> = None;
        if !pg_check_failed && !required_pg_nodes.is_empty() {
            match nanosiem_core::nanostore_control_plane::list_gdpr_acked_nodes(pool, job.id).await
            {
                Ok(acked) => {
                    for node in &required_pg_nodes {
                        let is_live = node.last_heartbeat_at >= lease_cutoff;
                        let norm = node.base_url.trim().trim_end_matches('/').to_string();
                        if !norm.is_empty() {
                            if coordinator_url.is_none()
                                && is_live
                                && (node.state == "ready" || node.state == "starting")
                                && nanosiem_core::nanostore_control_plane::is_routable_ingest_base_url(&norm)
                            {
                                coordinator_url = Some(norm.clone());
                            }
                            pg_node_urls.insert(norm);
                        }
                        if !acked.contains(&node.node_id) {
                            let label = format!("{} (state={})", node.node_id, node.state);
                            if is_live {
                                missing_live_acks.push(label);
                            } else {
                                missing_lapsed_acks.push(label);
                            }
                        }
                    }
                }
                Err(err) => {
                    pg_check_failed = true;
                    errors.push(format!("list_gdpr_acked_nodes: {err}"));
                }
            }
        }
        // Surface a Critical health alert if a GDPR job has waited >15m on dead/lapsed-lease
        // node(s), then drop those lapsed-lease node(s) from the ack barrier so live pods and
        // shared object storage still complete physical erasure (if a lapsed node later recovers
        // its PVC or reconnects after a partition, boot `load_pg_gdpr_rules_for_boot` and live
        // `scrub_done_gdpr_jobs_since` -> `gdpr_erase` guarantee it scrubs before exposing data).
        if !missing_lapsed_acks.is_empty() && job_age >= chrono::Duration::minutes(15) {
            let mut event = PublishHealthEvent::new(
                format!("gdpr:erasure:lapsed_node_ack:{}", job.id),
                HealthCategory::Storage,
                HealthSeverity::Critical,
                "GDPR erasure bypassed dead/lapsed ingest replica after 15m wait",
                format!(
                    "nano/spool GDPR erasure job {} (request {}) waited >15m for lapsed-lease \
                     ingest node(s): {}. Proceeding with live-node & shared object-store erasure; \
                     any returning replica will scrub its retained PVC on boot or reconnect.",
                    job.id,
                    job.request_id,
                    missing_lapsed_acks.join(", "),
                ),
                "gdpr_erasure",
                "gdpr_erasure_worker",
            );
            event.resource_type = "gdpr_erasure_job".to_string();
            event.resource_id = Some(job.id.to_string());
            event.remediation = Some(
                "Verify whether the lapsed ingest pod/PVC was permanently lost or recover it so its retained WAL is scrubbed."
                    .to_string(),
            );
            let _ = health.publish(&event).await;
            missing_lapsed_acks.clear();
        }
        let mut missing_pg_acks = missing_live_acks;
        missing_pg_acks.extend(missing_lapsed_acks);
        let only_awaiting_acks =
            !pg_check_failed && errors.is_empty() && !missing_pg_acks.is_empty();
        if !missing_pg_acks.is_empty() {
            if job_age >= chrono::Duration::minutes(15) {
                let mut event = PublishHealthEvent::new(
                    format!("gdpr:erasure:stalled_ack:{}", job.id),
                    HealthCategory::Storage,
                    HealthSeverity::Critical,
                    "GDPR erasure awaiting ingest node local scrub ack for >15m",
                    format!(
                        "nano/spool GDPR erasure job {} (request {}) is still waiting >15m for \
                         local RAM/WAL scrub acknowledgement from: {}.",
                        job.id,
                        job.request_id,
                        missing_pg_acks.join(", "),
                    ),
                    "gdpr_erasure",
                    "gdpr_erasure_worker",
                );
                event.resource_type = "gdpr_erasure_job".to_string();
                event.resource_id = Some(job.id.to_string());
                let _ = health.publish(&event).await;
            }
            errors.push(format!(
                "awaiting local RAM/WAL GDPR erasure ack from active/draining ingest node(s): {}",
                missing_pg_acks.join(", ")
            ));
        }

        // Target ONE coordinator active PG replica for shared object-store/catalog rewrite (only
        // once PG ack verification succeeded AND all PG nodes have acked local RAM/WAL scrub so
        // no concurrent rule-file race or PII resurrection can occur), plus any legacy N-1 static
        // endpoints not registered in PG.
        let mut target_endpoints: Vec<String> = Vec::new();
        if !pg_check_failed && errors.is_empty() && missing_pg_acks.is_empty() {
            if let Some(coord) = coordinator_url {
                target_endpoints.push(coord);
                for base in endpoints {
                    let norm = base.trim().trim_end_matches('/').to_string();
                    if norm.is_empty() || pg_node_urls.contains(&norm) {
                        continue;
                    }
                    if !target_endpoints.iter().any(|u| u == &norm) {
                        target_endpoints.push(norm);
                    }
                }
            } else if !required_pg_nodes.is_empty() {
                // Compose / non-routable advertise URL fallback: every PG node already acked local
                // scrub, so invoke ONLY the first static endpoint as the single shared-store
                // coordinator (never fan out concurrently to every static replica).
                if let Some(first_static) = endpoints
                    .iter()
                    .map(|b| b.trim().trim_end_matches('/').to_string())
                    .find(|u| !u.is_empty())
                {
                    target_endpoints.push(first_static);
                }
            } else {
                // Pure legacy / Single-VM path (no PG-registered ingest nodes): run across all
                // configured static endpoints.
                for base in endpoints {
                    let norm = base.trim().trim_end_matches('/').to_string();
                    if !norm.is_empty() && !target_endpoints.iter().any(|u| u == &norm) {
                        target_endpoints.push(norm);
                    }
                }
            }
            if target_endpoints.is_empty() {
                errors.push(
                    "no active coordinator ingest endpoint available for shared GDPR erasure"
                        .to_string(),
                );
            }
        }

        for base in &target_endpoints {
            let url = format!("{}/internal/storage/gdpr/erase", base.trim_end_matches('/'));
            let mut req = client.post(&url).json(&body);
            if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
                req = req.header(nanosiem_core::enrichment::nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
            }
            if let Some(tok) = admin_token.map(str::trim).filter(|t| !t.is_empty()) {
                req = req.header(NANO_INTERNAL_ADMIN_TOKEN_HEADER, tok);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if is_auth_status_code(status.as_u16()) {
                        auth_status = Some(status.as_u16());
                    } else if status.is_success() {
                        any_auth_ok = true;
                    }
                    let v: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
                    let complete = v.get("complete").and_then(serde_json::Value::as_bool) == Some(true);
                    let otel_verified = v
                        .get("otel_native_verified_clean")
                        .and_then(serde_json::Value::as_bool);
                    // P0-09: Require explicit positive native OTel verification (`true`) from every
                    // contacted node; reject both `false` and omission fail-closed!
                    if status.is_success() && complete && otel_verified != Some(true) {
                        errors.push(format!(
                            "{url}: native OTel GDPR verification missing or false (otel_native_verified_clean={otel_verified:?})"
                        ));
                    }
                    if !(status.is_success() && complete) {
                        let scope = v.get("error").and_then(serde_json::Value::as_str).unwrap_or("");
                        if scope.is_empty() {
                            errors.push(format!("{url}: HTTP {status}, complete={complete}"));
                        } else {
                            errors.push(format!("{url}: HTTP {status}, {scope}"));
                        }
                    }
                    // One node reports its own telemetry store, shared storage a local and a remote one.
                    let otel = &v["otel_native"];
                    let otel_rows_unclear: u64 = [otel, &otel["local"], &otel["remote"]]
                        .iter()
                        .filter_map(|report| report["rows_unclear"].as_u64())
                        .sum();
                    per_node.push(serde_json::json!({
                        "endpoint": base,
                        "http_status": status.as_u16(),
                        "complete": complete,
                        "rule_id": v.get("rule_id"),
                        "rule_deleted": v.get("rule_deleted"),
                        "rows_dropped": v.get("rows_dropped"),
                        "rows_redacted": v.get("rows_redacted"),
                        "segments_rewritten": v.get("segments_rewritten"),
                        "rows_unclear": v.get("rows_unclear"),
                        "values_unclear": v.get("values_unclear"),
                        "otel_rows_unclear": otel_rows_unclear,
                        "unclear_segment_ids": v.get("unclear_segment_ids"),
                        "otel_native_verified_clean": otel_verified,
                        "local_forged_parsers_scrubbed": v.get("local_forged_parsers_scrubbed"),
                    }));
                }
                Err(err) => {
                    errors.push(format!("{url}: {err}"));
                    per_node.push(serde_json::json!({ "endpoint": base, "complete": false }));
                }
            }
        }
        let now = chrono::Utc::now();
        if let Some(code) = auth_status {
            let outcome = circuits.record_auth_failure(
                GDPR_CIRCUIT_KEY,
                "nano/spool GDPR erasure admin token",
                code,
                errors.first().map(String::as_str).unwrap_or("HTTP 401/403"),
                now,
                Some(&cred_fp),
            );
            nanosiem_core::system_health::publish_auth_circuit_if_opened(
                pool,
                circuits,
                GDPR_CIRCUIT_KEY,
                &outcome,
                "gdpr_erasure_worker",
            )
            .await;
        } else if any_auth_ok {
            let was_open = circuits.record_success(GDPR_CIRCUIT_KEY, now, Some(&cred_fp));
            nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                pool,
                GDPR_CIRCUIT_KEY,
                was_open,
            )
            .await;
        } else {
            circuits.record_non_auth_error(GDPR_CIRCUIT_KEY, now);
        }
        if !pg_check_failed
            && missing_pg_acks.is_empty()
            && !target_endpoints.is_empty()
            && errors.is_empty()
        {
            completed_stores.push("nanostore_segments_and_wal");
            store_checks.insert(
                "nanostore_segments_and_wal".to_string(),
                serde_json::json!({
                    "verified_clean": true,
                    "required_nodes": required_pg_nodes.len(),
                    "endpoints_verified": target_endpoints.len(),
                }),
            );
        }

        // P0-09 Part C: Scrub matching queued Tier-0 signals (`nanostore_tier0_signals`) AND
        // pending class 2004 findings (`nanostore_findings_outbox`) BEFORE finalizing the GDPR job
        // as `done`! Any failure or unverified residue keeps the job pending for retry.
        if errors.is_empty() {
            match nanostore_jobs::scrub_pg_tier0_signals_for_gdpr_job(
                pool,
                &job,
                plaintext_subject.as_deref(),
            )
            .await
            {
                Ok(rep) => {
                    store_checks.insert(
                        "pg_tier0_signals".to_string(),
                        serde_json::json!({
                            "table_present": rep.table_present,
                            "scanned": rep.scanned,
                            "deleted": rep.deleted,
                            "redacted": rep.redacted,
                            "unclear_matches": rep.unclear,
                            "verified_clean": rep.verified_clean,
                        }),
                    );
                    if rep.verified_clean {
                        completed_stores.push("pg_tier0_signals");
                    } else {
                        errors.push(
                            "pg_tier0_signals scrub verification failed: matching rows remain"
                                .to_string(),
                        );
                    }
                }
                Err(err) => {
                    errors.push(format!("scrub_pg_tier0_signals_for_gdpr_job: {err}"));
                }
            }

            match nanostore_jobs::scrub_findings_outbox_for_gdpr_job(
                pool,
                &job,
                plaintext_subject.as_deref(),
            )
            .await
            {
                Ok(rep) => {
                    store_checks.insert(
                        "pg_findings_outbox".to_string(),
                        serde_json::json!({
                            "table_present": rep.table_present,
                            "scanned": rep.scanned,
                            "deleted": rep.deleted,
                            "redacted": rep.redacted,
                            "unclear_matches": rep.unclear,
                            "verified_clean": rep.verified_clean,
                        }),
                    );
                    if rep.verified_clean {
                        completed_stores.push("pg_findings_outbox");
                    } else {
                        errors.push(
                            "pg_findings_outbox scrub verification failed: matching rows remain"
                                .to_string(),
                        );
                    }
                }
                Err(err) => {
                    errors.push(format!("scrub_findings_outbox_for_gdpr_job: {err}"));
                }
            }

            // P0-09 Part A: Scrub active & historical PostgreSQL forged parser artifacts
            // (`forged_parsers` + `forged_parser_revisions`) BEFORE finalizing the GDPR job.
            let parser_rule =
                nanostore_jobs::GdprJobSubjectRule::from_job(&job, plaintext_subject.clone());
            let parser_tenant = nanostore_jobs::normalize_gdpr_tenant(&job.tenant_id);
            let parser_scrub = crate::handlers::parsers_forge::scrub_forged_parser_artifacts_for_gdpr(
                pool,
                &parser_tenant,
                &|s| {
                    if let Some(redacted) =
                        nanostore_jobs::redact_string_for_gdpr_rule(s, &parser_rule)
                    {
                        *s = redacted;
                        true
                    } else {
                        false
                    }
                },
            )
            .await;
            let parser_scrub = match parser_scrub {
                Ok(scrubbed) => crate::handlers::parsers_forge::forged_parsers_with_unclear_gdpr_match(
                    pool,
                    &parser_tenant,
                    &|s| nanostore_jobs::has_unclear_gdpr_match(s, &parser_rule),
                )
                .await
                .map(|unclear| (scrubbed, unclear)),
                Err(err) => Err(err),
            };
            match parser_scrub {
                Ok((scrubbed_count, unclear)) => {
                    if !unclear.is_empty() {
                        tracing::warn!(
                            request_id = %job.request_id,
                            parsers = ?unclear,
                            "GDPR: these stored parsers may name the erased person or someone else; left as they are"
                        );
                    }
                    store_checks.insert(
                        "pg_forged_parsers".to_string(),
                        serde_json::json!({
                            "scrubbed_artifacts": scrubbed_count,
                            "unclear_matches": unclear.len(),
                            "verified_clean": true,
                        }),
                    );
                    completed_stores.push("pg_forged_parsers");
                }
                Err(err) => {
                    errors.push(format!("scrub_forged_parser_artifacts_for_gdpr: {err}"));
                }
            }

            // P0-09: Record positive native OTel verification ONLY when every contacted node
            // explicitly reported `otel_native_verified_clean == true`.
            if !per_node.is_empty()
                && per_node.iter().all(|n| {
                    n.get("otel_native_verified_clean")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                })
            {
                store_checks.insert(
                    "otel_native".to_string(),
                    serde_json::json!({
                        "verified_clean": true,
                        "nodes_verified": per_node.len(),
                    }),
                );
                completed_stores.push("otel_native");
            } else {
                errors.push(
                    "native OTel GDPR verification incomplete: every contacted node must report otel_native_verified_clean=true"
                        .to_string(),
                );
            }
        }

        let result = serde_json::json!({
            "nodes": per_node,
            "completed_stores": completed_stores,
            "store_checks": store_checks,
            "tenant_erasure_generation": tenant_erasure_gen,
        });
        if errors.is_empty() && !nanostore_jobs::receipt_covers_required_stores(&result) {
            errors.push(format!(
                "GDPR erasure receipt missing one or more required stores ({:?})",
                nanostore_jobs::REQUIRED_GDPR_ERASE_STORES
            ));
        }
        if errors.is_empty() {
            if let Err(err) = nanostore_jobs::mark_done(pool, job.id, &result).await {
                tracing::warn!(job_id = %job.id, error = %err, "could not mark nano/spool GDPR erasure done; it will run again");
            } else {
                finished += 1;
                let _ = health
                    .resolve_by_dedup_key(&format!("gdpr:erasure:dead_letter:{}", job.id))
                    .await;
                let _ = health
                    .resolve_by_dedup_key(&format!("gdpr:erasure:stalled_ack:{}", job.id))
                    .await;
                tracing::info!(request_id = %job.request_id, tenant_id = %job.tenant_id, nodes = target_endpoints.len(), "nano/spool GDPR erasure verified on every node");
            }
        } else if only_awaiting_acks {
            let msg = errors.join("; ");
            tracing::info!(
                request_id = %job.request_id,
                error = %msg,
                "nano/spool GDPR erasure awaiting HPA pod local scrub acks; re-checking in 5s without consuming retry attempts"
            );
            if let Err(err) = nanostore_jobs::defer_awaiting_acks(pool, job.id, 5, &msg, &result).await {
                tracing::warn!(job_id = %job.id, error = %err, "could not defer nano/spool GDPR erasure ack check");
            }
        } else {
            let msg = errors.join("; ");
            let attempts_after = job.attempts.saturating_add(1);
            tracing::warn!(request_id = %job.request_id, attempts = attempts_after, error = %msg, "nano/spool GDPR erasure incomplete; retrying with backoff");
            if let Err(err) = nanostore_jobs::mark_retry(pool, job.id, job.attempts, &msg, &result).await {
                tracing::warn!(job_id = %job.id, error = %err, "could not schedule the nano/spool GDPR erasure retry");
            }
            if nanostore_jobs::is_dead_letter_attempt(attempts_after) {
                let mut event = PublishHealthEvent::new(
                    format!("gdpr:erasure:dead_letter:{}", job.id),
                    HealthCategory::Storage,
                    HealthSeverity::Critical,
                    "GDPR physical erasure job stalled after repeated failures",
                    format!(
                        "nano/spool GDPR erasure job {} (request {}) has failed {} attempts and \
                         continues retrying hourly until storage recovers. Read-time tombstone \
                         redaction remains active until physical erasure completes. Last error: {}",
                        job.id,
                        job.request_id,
                        attempts_after,
                        nanosiem_core::db::pg_text::pg_safe_error_text(&msg),
                    ),
                    "gdpr_erasure",
                    "gdpr_erasure_worker",
                );
                event.resource_type = "gdpr_erasure_job".to_string();
                event.resource_id = Some(job.id.to_string());
                event.remediation = Some(
                    "Verify nano/spool node health and NANO_INTERNAL_ADMIN_TOKEN configuration, then reset attempts on the pending job to resume physical erasure."
                        .to_string(),
                );
                if let Err(err) = health.publish(&event).await {
                    tracing::warn!(job_id = %job.id, error = %err, "Failed to publish GDPR dead-letter system health event");
                }
            }
        }
    }
    // Wave 6C: a verified physical erasure no longer needs the plaintext subject in the
    // read-time tombstone; blank it (hash kept). Also drains rows finished by older releases.
    match nanostore_jobs::scrub_erased_tombstone_subjects(pool, 500).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(tombstones = n, "GDPR tombstone subjects scrubbed after verified nanostore erasure"),
        Err(err) => tracing::warn!(error = %err, "could not scrub GDPR tombstone subjects; will retry next pass"),
    }
    finished
}

/// Admin-scope token for nanostore's GDPR erase route (Wave 6B, R3-a3-10). Same value as the
/// nanostore nodes' `NANO_INTERNAL_ADMIN_TOKEN`.
const NANO_INTERNAL_ADMIN_TOKEN_ENV: &str = "NANO_INTERNAL_ADMIN_TOKEN";
const NANO_INTERNAL_ADMIN_TOKEN_HEADER: &str = "X-Nano-Internal-Admin-Token";

#[cfg(all(test, feature = "enterprise"))]
#[path = "licensed_case_grouping_tests.rs"]
mod licensed_case_grouping_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::{repo_sync_interval_secs, slo_alert_within_rearm};
    use chrono::{Duration, Utc};

    #[test]
    fn repo_sync_interval_defaults_and_never_reaches_zero() {
        assert_eq!(repo_sync_interval_secs(None), 900);
        assert_eq!(repo_sync_interval_secs(Some("not-a-number")), 900);
        assert_eq!(repo_sync_interval_secs(Some("900")), 900);
        assert_eq!(repo_sync_interval_secs(Some(" 900 ")), 900);
        // NAN-3405: zero would panic tokio::time::interval inside a
        // supervised leader loop (exit 70).
        assert_eq!(repo_sync_interval_secs(Some("0")), 1);
    }

    #[tokio::test]
    async fn repo_sync_interval_is_always_a_valid_tokio_interval() {
        for raw in [None, Some("0"), Some(""), Some("1")] {
            let secs = repo_sync_interval_secs(raw);
            // Panics on a zero period; must not for any accepted input.
            let _ = tokio::time::interval(std::time::Duration::from_secs(secs));
        }
    }

    #[test]
    fn within_window_skips() {
        let now = Utc::now();
        // Alerted 10 minutes ago, 1h re-arm → still armed, must skip.
        let last = now - Duration::minutes(10);
        assert!(
            slo_alert_within_rearm(last, now, 3600),
            "a 10-min-old alert under a 1h re-arm window must suppress (skip)"
        );
    }

    #[test]
    fn outside_window_alerts() {
        let now = Utc::now();
        // Alerted 2 hours ago, 1h re-arm → window elapsed, may alert.
        let last = now - Duration::hours(2);
        assert!(
            !slo_alert_within_rearm(last, now, 3600),
            "a 2h-old alert under a 1h re-arm window must allow a new alert"
        );
    }

    #[test]
    fn boundary_at_window_alerts() {
        let now = Utc::now();
        // Exactly at the boundary (elapsed == rearm_secs) is OUTSIDE the window.
        let last = now - Duration::seconds(3600);
        assert!(
            !slo_alert_within_rearm(last, now, 3600),
            "elapsed == rearm_secs is outside the window (>= window allows alert)"
        );
    }

    #[test]
    fn future_timestamp_skips() {
        let now = Utc::now();
        // Clock skew: last alert appears to be in the future → err toward dedup.
        let last = now + Duration::minutes(5);
        assert!(
            slo_alert_within_rearm(last, now, 3600),
            "a future-dated alert (clock skew) must suppress rather than storm"
        );
    }

    #[test]
    fn flap_does_not_reset_window() {
        // Models the storm scenario: an SLI oscillating across target each tick.
        // Re-arm is time-based off the durable row, so an intervening recovery
        // tick does NOT move `last_created`; the within-window decision is
        // unchanged across ticks until the full window elapses.
        let last_created = Utc::now() - Duration::minutes(30);
        // Tick A (breaching), tick B (recovered, no row written), tick C
        // (breaching again 60s later) — all still reference the same row.
        let tick_c = last_created + Duration::minutes(31);
        assert!(
            slo_alert_within_rearm(last_created, tick_c, 3600),
            "a re-breach 31 min after the last durable alert must stay suppressed"
        );
    }

    #[test]
    fn detection_rule_to_nano_spec_maps_lookback_and_severity() {
        use super::detection_rule_to_nano_spec;
        use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};

        let mut rule = DetectionRule {
            id: uuid::Uuid::new_v4(),
            name: "Auth Brute Force".to_string(),
            description: None,
            query: "class_uid=3002 status_id=2 | stats count by src_endpoint.ip | where count >= 5"
                .to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: None,
            dataset: None,
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let spec_default = detection_rule_to_nano_spec(&rule, 15, "default");
        assert_eq!(spec_default.id, rule.id.to_string());
        assert_eq!(spec_default.tenant_id.as_deref(), Some("default"));
        assert_eq!(spec_default.lookback_secs, 900);
        assert_eq!(spec_default.severity, "high");
        assert!(spec_default.enabled);

        // NAN-6308: only the runs of a rule that belongs to one tenant leave findings out.
        assert!(!spec_default.findings_denied);
        rule.tags = vec!["tenant:acme".to_string()];
        assert!(detection_rule_to_nano_spec(&rule, 15, "default").findings_denied);
        rule.tags.clear();

        rule.lookback_minutes = Some(60);
        rule.severity = Severity::Critical;
        let spec_custom = detection_rule_to_nano_spec(&rule, 15, "acme-prod");
        assert_eq!(spec_custom.tenant_id.as_deref(), Some("acme-prod"));
        assert_eq!(spec_custom.lookback_secs, 3600);
        assert_eq!(spec_custom.severity, "critical");

        // Blank tenant normalizes safely to `"default"`, never `None`.
        let spec_blank = detection_rule_to_nano_spec(&rule, 15, "   ");
        assert_eq!(spec_blank.tenant_id.as_deref(), Some("default"));
    }

    #[tokio::test]
    async fn multi_vm_tier0_fanout_sync_and_drain_enforce_internal_token_and_watermark_holdback_on_pg_error() {
        use super::{build_internal_tier0_http_client, fanout_tier0_rule_sync};
        use axum::{
            extract::{Query, State},
            http::{HeaderMap, StatusCode},
            routing::{get, put},
            Json, Router,
        };
        use nano_spool::detection::{Tier0IngestClient, Tier0RuleSpec};
        use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};
        use nanosiem_search::nano_ocsf::signals::{
            NanoSignalProcessor, NanoSignalProcessorConfig,
        };
        use serde_json::{json, Value};
        use std::collections::HashMap;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        };

        #[derive(Clone)]
        struct MockIngest {
            expected_token: String,
            boot_id: String,
            rule_uid: String,
            sync_hits: Arc<AtomicUsize>,
            seen_since_seqs: Arc<Mutex<Vec<u64>>>,
        }

        async fn handle_sync(
            State(st): State<MockIngest>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> (StatusCode, Json<Value>) {
            let tok = headers
                .get(crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok());
            if tok != Some(st.expected_token.as_str()) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "missing token"})));
            }
            let count = body
                .get("rules")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            st.sync_hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({
                    "loaded": count,
                    "disabled": 0,
                    "skipped_tier1": 0,
                    "errors": [],
                    "generation": 1,
                    "swap_duration_us": 42
                })),
            )
        }

        async fn handle_drain(
            State(st): State<MockIngest>,
            headers: HeaderMap,
            Query(params): Query<HashMap<String, String>>,
        ) -> (StatusCode, Json<Value>) {
            let tok = headers
                .get(crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok());
            if tok != Some(st.expected_token.as_str()) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "missing token"})));
            }
            let since = params
                .get("since_seq")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            st.seen_since_seqs.lock().unwrap().push(since);
            let mut signals = Vec::new();
            if since < 1 {
                signals.push(json!({
                    "seq": 1,
                    "event_id": "evt-1",
                    "tenant_id": "acme",
                    "source_type": "windows_sysmon",
                    "class_uid": 1007,
                    "ocsf_version": "1.10.0",
                    "event_time_ms": 1_700_000_000_000i64,
                    "ingest_time_ms": 1_700_000_000_050i64,
                    "rule_id": 99,
                    "rule_uid": st.rule_uid,
                    "rule_name": "Suspicious PowerShell",
                    "severity": "high",
                    "matched_event": {"class_uid": 1007, "device": {"hostname": "wkstn-01"}}
                }));
            }
            if since < 2 {
                signals.push(json!({
                    "seq": 2,
                    "event_id": "evt-2",
                    "tenant_id": "acme",
                    "source_type": "windows_sysmon",
                    "class_uid": 1007,
                    "ocsf_version": "1.10.0",
                    "event_time_ms": 1_700_000_001_000i64,
                    "ingest_time_ms": 1_700_000_001_050i64,
                    "rule_id": 99,
                    "rule_uid": st.rule_uid,
                    "rule_name": "Suspicious PowerShell",
                    "severity": "high",
                    "matched_event": {"class_uid": 1007, "device": {"hostname": "wkstn-02"}}
                }));
            }
            let buffered = signals.len();
            (
                StatusCode::OK,
                Json(json!({
                    "signals": signals,
                    "next_seq": 2,
                    "latest_seq": 2,
                    "oldest_seq": 1,
                    "dropped_total": 0,
                    "buffered": buffered,
                    "capacity": 1000,
                    "boot_id": st.boot_id
                })),
            )
        }

        async fn spawn_mock(
            token: &str,
            boot_id: &str,
            rule_uid: &str,
        ) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<u64>>>) {
            let hits = Arc::new(AtomicUsize::new(0));
            let since_seqs = Arc::new(Mutex::new(Vec::new()));
            let st = MockIngest {
                expected_token: token.to_string(),
                boot_id: boot_id.to_string(),
                rule_uid: rule_uid.to_string(),
                sync_hits: Arc::clone(&hits),
                seen_since_seqs: Arc::clone(&since_seqs),
            };
            let app = Router::new()
                .route("/internal/detections/tier0/rules", put(handle_sync))
                .route("/internal/detections/tier0/signals", get(handle_drain))
                .with_state(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), hits, since_seqs)
        }

        let rule_id = uuid::Uuid::new_v4();
        let rule_uid = rule_id.to_string();
        let token = "secret-internal-control-token";
        let (ep1, hits1, seqs1) = spawn_mock(token, "boot-node-1", &rule_uid).await;
        let (ep2, hits2, seqs2) = spawn_mock(token, "boot-node-2", &rule_uid).await;
        let client = build_internal_tier0_http_client().unwrap();
        let specs = vec![Tier0RuleSpec {
            rule_id: 1,
            rule_uid: rule_uid.clone(),
            name: "PS Rule".to_string(),
            tenant_id: None,
            npl_query: r#"process.name="powershell.exe""#.to_string(),
            class_uid_hint: Some(1007),
            severity: "high".to_string(),
            enabled: true,
        }];

        // Missing token must be rejected by both nodes.
        let unauth = fanout_tier0_rule_sync(&client, &[ep1.clone(), ep2.clone()], &specs, None).await;
        assert!(unauth.iter().all(|(_, r)| r.is_err()));
        assert_eq!(hits1.load(Ordering::SeqCst), 0);
        assert_eq!(hits2.load(Ordering::SeqCst), 0);

        // Valid token fans out to BOTH ingest nodes.
        let ok_res =
            fanout_tier0_rule_sync(&client, &[ep1.clone(), ep2.clone()], &specs, Some(token)).await;
        assert_eq!(ok_res.len(), 2);
        for (_, r) in ok_res {
            let rep = r.expect("sync must succeed with valid internal token");
            assert_eq!(rep.loaded, 1);
        }
        assert_eq!(hits1.load(Ordering::SeqCst), 1);
        assert_eq!(hits2.load(Ordering::SeqCst), 1);

        // NEW-P1-6: Delegate drain through `NanoSignalProcessor::drain_and_process_once` against a
        // simulated unreachable PostgreSQL pool (port 1 -> immediate connection refused).
        // Watermarks across BOTH Multi-VM ingest endpoints MUST hold at 0 (NEVER advance to 2!)
        // and suppression cache MUST remain uncommitted!
        let unreachable_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/nanosiem")
            .expect("lazy unreachable pg pool");
        let clients = vec![
            Tier0IngestClient::from_ingest_url(&ep1)
                .unwrap()
                .with_internal_control_token(Some(token.to_string())),
            Tier0IngestClient::from_ingest_url(&ep2)
                .unwrap()
                .with_internal_control_token(Some(token.to_string())),
        ];
        let processor = NanoSignalProcessor::new(
            unreachable_pg,
            NanoSignalProcessorConfig {
                ingest_url: Some(ep1.clone()),
                ingest_urls: vec![ep1.clone(), ep2.clone()],
                ..NanoSignalProcessorConfig::default()
            },
        )
        .with_ingest_clients(clients);

        let now = Utc::now();
        let rt_rule = DetectionRule {
            id: rule_id,
            name: "Suspicious PowerShell".to_string(),
            description: None,
            query: r#"process.name="powershell.exe""#.to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: None,
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec!["tenant:acme".to_string()],
            ai_generated: false,
            realtime_enabled: true,
            detection_mode: DetectionMode::RealTime,
            materialized_view_name: None,
            risk_score: Some(50),
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: now,
            updated_at: now,
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: None,
            dataset: None,
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let rep1 = processor
            .drain_and_process_once(std::slice::from_ref(&rt_rule))
            .await
            .expect("drain HTTP succeeds while PG write fails transiently");
        assert_eq!(rep1.signals_drained, 4, "2 signals drained from each of 2 ingest nodes");
        assert_eq!(rep1.alerts_created, 0);
        assert_eq!(
            rep1.pg_transient_errors, 2,
            "each endpoint aborts its page immediately on TransientPgError"
        );
        assert_eq!(
            processor.endpoint_last_seq(&ep1),
            Some(0),
            "ep1 watermark MUST stay at 0 on PG error (never advance to next_seq=2)"
        );
        assert_eq!(
            processor.endpoint_last_seq(&ep2),
            Some(0),
            "ep2 watermark MUST stay at 0 on PG error (never advance to next_seq=2)"
        );
        assert_eq!(
            processor.suppression_cache_len(),
            0,
            "suppression cache must NOT commit when PG alert persistence fails"
        );

        // Second drain pass MUST re-request `since_seq = 0` on both endpoints (zero signal loss).
        let _ = processor
            .drain_and_process_once(std::slice::from_ref(&rt_rule))
            .await
            .unwrap();
        assert_eq!(*seqs1.lock().unwrap(), vec![0, 0]);
        assert_eq!(*seqs2.lock().unwrap(), vec![0, 0]);
    }

    #[tokio::test]
    async fn evaluate_nano_dataset_risk_rule_matches_2004_findings_with_tenant() {
        use chrono::Duration;
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};
        use serde_json::json;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_risk_sched_test_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let event_ms = (now - Duration::minutes(5)).timestamp_millis();
        let mut payload = nanosiem_search::nano_ocsf::risk_audit::build_ocsf_detection_finding_2004(
            &nanosiem_search::nano_ocsf::risk_audit::DetectionFinding2004Input {
                finding_uid: "finding-1",
                rule_id: "rule-src-1",
                rule_name: "Credential Dump",
                severity: "high",
                risk_score: 85,
                risk_entity: "alice@corp.local",
                risk_entity_type: "user",
                risk_entity_field: Some("actor.user.name"),
                detection_path: "nanostore_scheduled",
                signal_type: "alert",
                rule_mode: "alerting",
                is_late_arrival_backcheck: false,
                dedup_hash: "dedup-risk-sched-1",
                match_count: 1,
                event_time_ms: event_ms,
                matched_rows: &[json!({"source_type": "windows_sysmon"})],
                origin_source_types: &["windows_sysmon".to_string()],
                mitre_tactics: &[],
                mitre_techniques: &[],
                tenant_id: Some("acme"),
            },
        );
        payload["actor"] = json!({ "user": { "name": "alice@corp.local" } });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: mint_uuidv8(event_ms, 2004, 1, 42),
            event_time_ms: event_ms,
            ingest_time_ms: event_ms + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("risk_2004.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "risk_2004".to_string(),
                tenant_id: "acme".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "risk_2004.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let rule = DetectionRule {
            id: uuid::Uuid::new_v4(),
            name: "High Risk Entity Notable".to_string(),
            description: None,
            query: "score_24h >= 50".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: Some("entity".to_string()),
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: now,
            updated_at: now,
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(60),
            dataset: Some("risk".to_string()),
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let alerts = crate::handlers::evaluate_nano_dataset_rule(
            &nano,
            &rule,
            "score_24h >= 50",
            Some("risk"),
            now - Duration::hours(1),
            now,
            &ScopeSet::unrestricted(),
            "acme",
        )
        .await
        .unwrap();
        assert_eq!(alerts.len(), 1, "dataset=risk rule must fire over 2004 findings");
        assert_eq!(alerts[0].tenant_id.as_deref(), Some("acme"));
        assert!(alerts[0].entity_key.contains("alice@corp.local"));
        // NAN-6320 f057: the alert carries the sources of the findings behind the entity, so a
        // person who may not read `windows_sysmon` does not see it.
        assert_eq!(
            alerts[0].matched_rows[0]["_nano_source_types"],
            json!(["windows_sysmon"])
        );
        // A subsearch can pull in anything, so the row is hidden from restricted people.
        let joined = crate::handlers::evaluate_nano_dataset_rule(
            &nano,
            &rule,
            "score_24h >= 50 | append [ search class_uid=1007 ]",
            Some("risk"),
            now - Duration::hours(1),
            now,
            &ScopeSet::unrestricted(),
            "acme",
        )
        .await
        .unwrap();
        assert!(!joined.is_empty());
        for row in joined.iter().flat_map(|a| &a.matched_rows) {
            assert_eq!(
                row["_nano_source_types"],
                json!([nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL])
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_rule_with_soar_playbook_threads_alert_case_permissions() {
        let playbook_id = uuid::Uuid::now_v7();
        let perms = super::resolve_alert_case_permissions_for_rule(
            "public",
            None,
            "specific",
            Some(playbook_id),
        )
        .expect("public rule with specific playbook must still emit AlertCasePermissions");
        assert_eq!(perms.visibility, "public");
        assert_eq!(perms.assigned_group, None);
        assert_eq!(perms.playbook_selector_mode, "specific");
        assert_eq!(perms.playbook_id, Some(playbook_id));

        // Adaptive playbook selector on public rule must also thread permissions.
        let adaptive = super::resolve_alert_case_permissions_for_rule(
            "public",
            None,
            "adaptive",
            None,
        )
        .expect("adaptive playbook selector must emit AlertCasePermissions");
        assert_eq!(adaptive.playbook_selector_mode, "adaptive");
        assert_eq!(adaptive.playbook_id, None);

        // Plain public rule without playbook or group assignment stays None.
        assert!(
            super::resolve_alert_case_permissions_for_rule("public", None, "none", None).is_none()
        );

        // Restricted visibility without playbook still threads permissions.
        let group_id = uuid::Uuid::now_v7();
        let restricted = super::resolve_alert_case_permissions_for_rule(
            "group",
            Some(group_id),
            "none",
            None,
        )
        .expect("group-scoped rule must emit AlertCasePermissions");
        assert_eq!(restricted.visibility, "group");
        assert_eq!(restricted.assigned_group, Some(group_id));
        assert_eq!(restricted.group_ids, Some(vec![group_id]));
    }

    #[test]
    fn aggregate_nano_daily_usage_sums_hot_segments_within_window() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = tempfile::tempdir().expect("tempdir");
        let now = chrono::Utc::now();
        let today = now.date_naive();
        let now_ms = now.timestamp_millis();
        let ev1 = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 1,
            "time": now_ms,
            "metadata": { "version": "1.10.0" },
            "user": { "name": "alice" }
        });
        let ev2 = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 2,
            "time": now_ms,
            "metadata": { "version": "1.10.0" },
            "user": { "name": "bob" }
        });
        let stid = deterministic_source_type_id("okta");
        let rec1 = OcsfRecord {
            id: mint_uuidv8(now_ms, 3002, stid, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev1).unwrap().len(),
            payload: ev1,
            matched_rule_ids: Vec::new(),
        };
        let rec2 = OcsfRecord {
            id: mint_uuidv8(now_ms, 3002, stid, 2),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev2).unwrap().len(),
            payload: ev2,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("meter_3002.seg"),
            vec![rec1, rec2],
            WriterConfig {
                segment_id: "meter_3002".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "meter_3002.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend =
            std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).expect("open"));
        let totals = super::aggregate_nano_daily_usage(
            &backend,
            today - chrono::Duration::days(5),
            today,
        );
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].day, today);
        assert_eq!(totals[0].events, 2);
        assert!(totals[0].bytes > 0);

        // Window excluding today returns empty.
        let past_only = super::aggregate_nano_daily_usage(
            &backend,
            today - chrono::Duration::days(10),
            today - chrono::Duration::days(2),
        );
        assert!(past_only.is_empty());
    }

    #[test]
    fn aggregate_nano_daily_usage_splits_multiday_and_historical_cold_segments_accurately() {
        use chrono::NaiveDate;

        let d1 = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let d2 = NaiveDate::from_ymd_opt(2026, 6, 2).unwrap();
        let d3 = NaiveDate::from_ymd_opt(2026, 6, 3).unwrap();
        let d4 = NaiveDate::from_ymd_opt(2026, 6, 4).unwrap();

        let ms = |date: NaiveDate, h: u32, m: u32, s: u32, millis: i64| -> i64 {
            date.and_hms_opt(h, m, s)
                .unwrap()
                .and_utc()
                .timestamp_millis()
                + millis
        };

        // 1. A 3-day cold segment spanning exactly June 1 00:00:00.000Z .. June 3 23:59:59.999Z
        //    must split evenly (1/3 each day) with exact total conservation!
        let min_3d = ms(d1, 0, 0, 0, 0);
        let max_3d = ms(d3, 23, 59, 59, 999);
        let totals = super::aggregate_nano_daily_usage_entries(
            vec![(min_3d, max_3d, 30_000, 9_000_000)],
            d1,
            d4,
        );
        assert_eq!(totals.len(), 3);
        assert_eq!(totals[0].day, d1);
        assert_eq!(totals[1].day, d2);
        assert_eq!(totals[2].day, d3);
        assert_eq!(totals[0].events, 10_000);
        assert_eq!(totals[1].events, 10_000);
        assert_eq!(totals[2].events, 10_000);
        assert_eq!(
            totals.iter().map(|t| t.bytes).sum::<u64>(),
            9_000_000,
            "exact byte conservation across UTC days"
        );

        // 2. Historical cold segment spanning June 1..3 + 1 minute into June 4:
        //    Metering ONLY `[d4..=d4]` must NOT attribute 100% of the 3-day segment to June 4!
        let spill_max = ms(d4, 0, 0, 59, 999);
        let d4_only = super::aggregate_nano_daily_usage_entries(
            vec![(min_3d, spill_max, 100_000, 50_000_000)],
            d4,
            d4,
        );
        assert_eq!(d4_only.len(), 1);
        assert_eq!(d4_only[0].day, d4);
        assert!(
            d4_only[0].events < 100,
            "1 minute of a 3-day cold segment must be ~0.023% (~23 rows), got {}",
            d4_only[0].events
        );
        // Summing across the full span [d1..=d4] must conserve 100% of rows & bytes!
        let full = super::aggregate_nano_daily_usage_entries(
            vec![(min_3d, spill_max, 100_000, 50_000_000)],
            d1,
            d4,
        );
        assert_eq!(full.iter().map(|t| t.events).sum::<u64>(), 100_000);
        assert_eq!(full.iter().map(|t| t.bytes).sum::<u64>(), 50_000_000);
    }

    #[test]
    fn late_arrival_backchecks_with_100_windows_do_not_drop_overflow_and_hold_on_error() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner, NanoOcsfRuleSpec,
        };
        use serde_json::json;
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        // Align `now_ms` cleanly on a 5-minute boundary (300_000 ms).
        let bucket_ms: i64 = 300_000;
        let now_ms: i64 = 1_780_000_200_000 - (1_780_000_200_000 % bucket_ms);

        // Create 1 late segment spanning 100 distinct 5-minute buckets before `now_ms - 5m`,
        // placing matching events in BOTH bucket #0 (early) AND bucket #99 (overflow > cap 64)!
        let first_bucket_start = now_ms - 101 * bucket_ms;
        let last_bucket_start = now_ms - 2 * bucket_ms; // 100 buckets total: [first..=last]
        let stid = deterministic_source_type_id("okta");

        let make_rec = |ts: i64, seq: u64, user: &str, status_id: u32| {
            let payload = json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "type_uid": 300201,
                "severity_id": 1,
                "status_id": status_id,
                "time": ts,
                "metadata": { "version": "1.10.0" },
                "user": { "name": user }
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, stid, seq),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "okta".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        // Only windows that hold events are read, so every bucket in between gets one that does
        // not match.
        let mut records = vec![
            make_rec(first_bucket_start + 1_000, 1, "early_attacker", 2),
            make_rec(last_bucket_start + 1_000, 2, "overflow_attacker", 2),
        ];
        records.extend((1..99).map(|bucket| {
            make_rec(first_bucket_start + bucket * bucket_ms + 1_000, 2 + bucket as u64, "ok", 1)
        }));

        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("late_100.seg"),
            records,
            WriterConfig {
                segment_id: "late_100".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "late_100.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());
        let cfg = LateArrivalBackcheckConfig::default()
            .with_max_late_arrival_hours(72)
            .with_max_backcheck_windows_per_tick(64);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());

        let spec = NanoOcsfRuleSpec {
            id: "rule-100-buckets".to_string(),
            name: "Auth Failure".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["user.name".to_string()],
            enabled: true,
            ..Default::default()
        };

        // Tick 1: evaluates exactly 64 windows, finds the early alert, and MUST NOT mark `late_100` seen!
        let state0 = super::ScheduledBackcheckState::default();
        let (state1, alerts1, wins1) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            std::slice::from_ref(&spec),
            &state0,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert_eq!(wins1, 64, "tick 1 must cap at 64 backcheck windows");
        assert!(
            !state1.seen_segment_ids.contains("late_100"),
            "capped segment MUST NOT be promoted into seen_segment_ids on tick 1"
        );
        assert_eq!(
            state1
                .pending_segment_evaluated
                .get("late_100")
                .and_then(|m| m.get("rule-100-buckets"))
                .map_or(0, |s| s.len()),
            64
        );
        assert_eq!(alerts1.len(), 1);
        assert!(alerts1[0].is_late_arrival_backcheck);

        // Tick 2: evaluates the remaining 36 overflow windows cleanly (zero re-eval of first 64),
        // catches the overflow alert in bucket #99, and ONLY NOW marks `late_100` seen!
        let (state2, alerts2, wins2) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            std::slice::from_ref(&spec),
            &state1,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert_eq!(wins2, 36, "tick 2 must drain exactly the 36 overflow windows");
        assert_eq!(alerts2.len(), 1, "overflow window #100 alert MUST fire on tick 2");
        assert!(alerts2[0].is_late_arrival_backcheck);
        assert!(
            state2.seen_segment_ids.contains("late_100"),
            "segment is promoted to seen_segment_ids ONLY after all 100 windows succeed"
        );
        assert!(state2.pending_segment_evaluated.is_empty());

        // Tick 3: fully drained -> 0 windows evaluated.
        let (state3, alerts3, wins3) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            std::slice::from_ref(&spec),
            &state2,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert_eq!(wins3, 0);
        assert!(alerts3.is_empty());
        assert!(state3.seen_segment_ids.contains("late_100"));

        // Error holdback test: if a rule fails evaluation (`Err`), `late_100` MUST stay pending!
        let bad_spec = NanoOcsfRuleSpec {
            id: "rule-broken-npl".to_string(),
            name: "Broken Rule".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=3002 | invalid_unknown_pipe_cmd !!!".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };
        let (err_state, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &[bad_spec],
            &state0,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert!(
            !err_state.seen_segment_ids.contains("late_100"),
            "segment whose backcheck returned Err MUST NOT be added to seen_segment_ids"
        );

        // Shared-scan Tier-1 scheduled batch test across 2 co-due rules on the same class/lookback.
        let co_rules = vec![
            NanoOcsfRuleSpec {
                id: "co-rule-1".to_string(),
                name: "Co-Due Rule 1".to_string(),
                tenant_id: Some("default".to_string()),
                npl_query: r#"class_uid=3002 user.name="overflow_attacker""#.to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 900,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            },
            NanoOcsfRuleSpec {
                id: "co-rule-2".to_string(),
                name: "Co-Due Rule 2".to_string(),
                tenant_id: Some("default".to_string()),
                npl_query: r#"class_uid=3002 status_id=2"#.to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 900,
                threshold: 1,
                severity: "medium".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            },
        ];
        let batch_report =
            super::evaluate_scheduled_log_rules_shared(&nano, &co_rules, now_ms).unwrap();
        assert_eq!(batch_report.errors.len(), 0);
        assert_eq!(batch_report.alerts.len(), 2);
        assert_eq!(batch_report.backcheck_evaluations, 0);
    }

    #[tokio::test]
    async fn audit_emitter_sends_ingest_token_against_loopback_axum_endpoint() {
        use axum::{
            extract::State,
            http::{HeaderMap, StatusCode},
            routing::post,
            Json, Router,
        };
        use nanosiem_core::audit::{AuditEmitter, AuditEvent, AuditSource};
        use serde_json::{json, Value};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        #[derive(Clone)]
        struct AxumIngestState {
            expected_token: String,
            accepted_batches: Arc<AtomicUsize>,
        }

        async fn ingest_handler(
            State(st): State<AxumIngestState>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> (StatusCode, Json<Value>) {
            let tok = headers
                .get(AuditEmitter::NANO_INGEST_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok());
            if tok != Some(st.expected_token.as_str()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "unauthorized" })),
                );
            }
            let count = body.as_array().map_or(0, Vec::len);
            st.accepted_batches.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({ "text": "Success", "code": 0, "accepted": count })),
            )
        }

        let expected = "axum-loopback-ingest-token";
        let accepted = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/ingest", post(ingest_handler))
            .with_state(AxumIngestState {
                expected_token: expected.to_string(),
                accepted_batches: Arc::clone(&accepted),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dual = nanosiem_core::DualPool::new_lazy_standalone(
            "postgres://postgres:postgres@127.0.0.1:1/nanosiem",
        )
        .unwrap();
        let emitter = AuditEmitter::with_nano_ingest_url(dual, format!("http://{addr}/ingest"))
            .with_nano_ingest_token(Some(expected.to_string()));
        let ev = AuditEvent::builder(AuditSource::Auth, "login_success")
            .actor(Some(uuid::Uuid::now_v7()), Some("admin@nano.rs".to_string()))
            .success(true)
            .build();

        emitter
            .emit_batch_checked(&[ev], true, std::time::Duration::from_secs(2))
            .await
            .expect("AuditEmitter must authenticate with X-Nano-Ingest-Token and succeed 200 OK");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        server.abort();
    }

    /// R2 bug 4: AuditEmitter -> a real NanoStore HTTP ingest. With the internal token the
    /// audit OCSF is stored as sent (class_uid 3002 / 6003, metadata.log_source "audit", nothing
    /// pushed into unmapped.*). The same body with only the ingest token is NOT trusted as direct
    /// OCSF (C1 stays fail-closed): it is re-parsed and its fields end up in unmapped.*.
    #[tokio::test]
    async fn r2_bug4_audit_emitter_events_are_stored_as_ocsf_only_with_internal_token() {
        use nano_spool::ingest::server::{serve_with_config, IngestServerConfig, IngestSink};
        use nano_spool::ingest::ParserRegistry;
        use nano_spool::types::OcsfRecord;
        use nanosiem_core::audit::{AuditEmitter, AuditEvent, AuditSource};
        use std::sync::{Arc, Mutex};

        let ingest_tok = "r2-bug4-ingest-token".to_string();
        let internal_tok = "r2-bug4-internal-token".to_string();
        let stored: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&stored);
        let sink: IngestSink = Arc::new(move |recs| cap.lock().unwrap().extend(recs));
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec![ingest_tok.clone()],
                internal_control_token: Some(internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let url = format!("{}/ingest", handle.base_url());

        let events = vec![
            AuditEvent::builder(AuditSource::Auth, "login_success")
                .actor(Some(uuid::Uuid::now_v7()), Some("analyst@nano.rs".to_string()))
                .success(true)
                .build(),
            AuditEvent::builder(AuditSource::Detection, "rule_updated")
                .actor(Some(uuid::Uuid::now_v7()), Some("analyst@nano.rs".to_string()))
                .success(true)
                .build(),
        ];
        let dual = || {
            nanosiem_core::DualPool::new_lazy_standalone(
                "postgres://postgres:postgres@127.0.0.1:1/nanosiem",
            )
            .unwrap()
        };

        // 1. Trusted: ingest token + internal token.
        let trusted = AuditEmitter::with_nano_ingest_url(dual(), url.clone())
            .with_nano_ingest_token(Some(ingest_tok.clone()))
            .with_nano_internal_token(Some(internal_tok.clone()));
        trusted
            .emit_batch_checked(&events, true, std::time::Duration::from_secs(5))
            .await
            .expect("trusted audit batch must be accepted");
        let recs: Vec<OcsfRecord> = std::mem::take(&mut *stored.lock().unwrap());
        assert_eq!(recs.len(), 2, "{recs:?}");
        let mut classes: Vec<u32> = recs.iter().map(|r| r.class_uid).collect();
        classes.sort_unstable();
        assert_eq!(classes, vec![3002, 6003]);
        for r in &recs {
            assert_eq!(r.source_type, "audit");
            assert_eq!(r.payload["metadata"]["log_source"], "audit", "{}", r.payload);
            let unmapped = r.payload.get("unmapped");
            assert!(
                unmapped.and_then(|u| u.get("activity_id")).is_none(),
                "activity_id must not be in unmapped: {}",
                r.payload
            );
            assert!(
                unmapped
                    .and_then(|u| u.get("api"))
                    .and_then(|a| a.get("operation"))
                    .is_none()
                    && unmapped.and_then(|u| u.get("api.operation")).is_none(),
                "api.operation must not be in unmapped: {}",
                r.payload
            );
        }

        // 2. Untrusted: the same body with only the ingest token is not direct OCSF.
        let untrusted = AuditEmitter::with_nano_ingest_url(dual(), url.clone())
            .with_nano_ingest_token(Some(ingest_tok.clone()))
            .with_nano_internal_token(None);
        untrusted
            .emit_batch_checked(&events, true, std::time::Duration::from_secs(5))
            .await
            .expect("ingest-token-only batch is still accepted (as untrusted input)");
        let recs: Vec<OcsfRecord> = std::mem::take(&mut *stored.lock().unwrap());
        assert_eq!(recs.len(), 2, "{recs:?}");
        for r in &recs {
            assert!(
                r.class_uid != 3002 && r.class_uid != 6003,
                "an ingest-token-only caller must not get its OCSF trusted: class_uid {} {}",
                r.class_uid,
                r.payload
            );
        }

        // 3. A wrong internal token is not trusted either.
        let forged = AuditEmitter::with_nano_ingest_url(dual(), url)
            .with_nano_ingest_token(Some(ingest_tok))
            .with_nano_internal_token(Some("not-the-internal-token".to_string()));
        forged
            .emit_batch_checked(&events, true, std::time::Duration::from_secs(5))
            .await
            .expect("accepted as untrusted input");
        let recs: Vec<OcsfRecord> = std::mem::take(&mut *stored.lock().unwrap());
        assert_eq!(recs.len(), 2);
        assert!(recs.iter().all(|r| r.class_uid != 3002 && r.class_uid != 6003));

        handle.shutdown().await;
    }

    #[test]
    fn tier1_backcheck_watermark_hydration_and_persistence_roundtrip() {
        use std::collections::{HashMap, HashSet};

        // 1. Fresh install (empty PG table): seeds all live segments as seen.
        let live_fresh: HashSet<String> = ["seg-old-1", "seg-old-2"]
            .into_iter()
            .map(String::from)
            .collect();
        let (boot_state, bootstrapped) =
            super::hydrate_backcheck_state_from_rows(&[], &live_fresh);
        assert!(bootstrapped);
        assert_eq!(boot_state.seen_segment_ids, live_fresh);
        assert!(boot_state.pending_segment_evaluated.is_empty());

        // 2. Partial-drain state mid-backcheck before a jobs restart:
        //    - seg-done is fully completed
        //    - seg-partial has 2 evaluated windows on rule-a
        //    - seg-vanished was compacted away during downtime
        let mut before_restart = super::ScheduledBackcheckState::default();
        before_restart.seen_segment_ids.insert("seg-done".to_string());
        before_restart
            .seen_segment_ids
            .insert("seg-vanished".to_string());
        let mut partial_rules: HashMap<String, HashSet<i64>> = HashMap::new();
        partial_rules.insert(
            "rule-a".to_string(),
            [1_000_000_i64, 1_060_000_i64].into_iter().collect(),
        );
        before_restart
            .pending_segment_evaluated
            .insert("seg-partial".to_string(), partial_rules);

        let rows = super::serialize_backcheck_watermark_rows(&before_restart);
        assert!(
            rows.iter()
                .any(|r| r.segment_id == super::TIER1_BACKCHECK_BOOTSTRAP_SENTINEL),
            "serialized rows must include bootstrap sentinel"
        );

        // 3. Restart hydration with a new downtime-arrived segment (`seg-new-downtime`):
        let live_after_restart: HashSet<String> = ["seg-done", "seg-partial", "seg-new-downtime"]
            .into_iter()
            .map(String::from)
            .collect();
        let (restored, bootstrapped_again) =
            super::hydrate_backcheck_state_from_rows(&rows, &live_after_restart);
        assert!(!bootstrapped_again);
        assert!(restored.seen_segment_ids.contains("seg-done"));
        assert!(!restored.seen_segment_ids.contains("seg-vanished"));
        assert!(
            !restored.seen_segment_ids.contains("seg-partial"),
            "partially-drained segment must remain un-seen so remaining windows finish"
        );
        assert!(
            !restored.seen_segment_ids.contains("seg-new-downtime"),
            "segment arriving during downtime must NOT be seeded as seen"
        );
        assert_eq!(
            restored
                .pending_segment_evaluated
                .get("seg-partial")
                .and_then(|m| m.get("rule-a")),
            Some(&[1_000_000_i64, 1_060_000_i64].into_iter().collect()),
            "previously evaluated windows must be preserved to prevent duplicate backchecks"
        );

        // 4. Even if ALL historical segments rolled off during compaction, the bootstrap
        //    sentinel prevents treating a downtime-arrived segment as a fresh install.
        let empty_rows =
            super::serialize_backcheck_watermark_rows(&super::ScheduledBackcheckState::default());
        let after_compaction_live: HashSet<String> = ["seg-late-after-gc".to_string()]
            .into_iter()
            .collect();
        let (post_gc, post_gc_bootstrapped) =
            super::hydrate_backcheck_state_from_rows(&empty_rows, &after_compaction_live);
        assert!(!post_gc_bootstrapped);
        assert!(!post_gc.seen_segment_ids.contains("seg-late-after-gc"));
    }

    #[test]
    fn tier1_detections_skip_nano_replay_events_in_scheduled_and_backcheck_scans() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner, NanoOcsfRuleSpec,
        };
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("nano_tier1_replay_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = 1_760_000_000_000_i64;
        let recent_ts = now_ms - 10_000;
        let late_ts = now_ms - 3_600_000; // 1 hour old (inside 72h backcheck window)

        let mk_rec = |ts_ms: i64, user: &str, replay: bool, rand: u64| {
            let payload = if replay {
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "activity_id": 1,
                    "status_id": 2,
                    "time": ts_ms,
                    "user": { "name": user },
                    "unmapped": { "_nano_replay": true }
                })
            } else {
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "activity_id": 1,
                    "status_id": 2,
                    "time": ts_ms,
                    "user": { "name": user }
                })
            };
            OcsfRecord {
                id: mint_uuidv8(ts_ms, 3002, 1, rand),
                event_time_ms: ts_ms,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id("auth_replay_test"),
                source_type: "auth_replay_test".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta_recent, _) = write_segment_atomic_with_sidecar(
            &dir.join("recent_replay.seg"),
            vec![
                mk_rec(recent_ts, "migrated_replay_user", true, 1),
                mk_rec(recent_ts, "live_attacker", false, 2),
            ],
            WriterConfig {
                segment_id: "recent_replay".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_recent, "recent_replay.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let (meta_late, _) = write_segment_atomic_with_sidecar(
            &dir.join("late_replay_only.seg"),
            vec![mk_rec(late_ts, "migrated_replay_user", true, 3)],
            WriterConfig {
                segment_id: "late_replay_only".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_late, "late_replay_only.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let replay_rule = NanoOcsfRuleSpec {
            id: "replay-check-rule".to_string(),
            name: "Replay Check Rule".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: r#"class_uid=3002 user.name="migrated_replay_user""#.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };
        let live_rule = NanoOcsfRuleSpec {
            id: "live-check-rule".to_string(),
            name: "Live Check Rule".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: r#"class_uid=3002 user.name="live_attacker""#.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        // 1. Scheduled shared scan: replay-only rule fires 0 alerts; live rule fires 1 alert.
        let sched_report = super::evaluate_scheduled_log_rules_shared(
            &nano,
            &[replay_rule.clone(), live_rule.clone()],
            now_ms,
        )
        .unwrap();
        assert!(sched_report.errors.is_empty(), "{:?}", sched_report.errors);
        assert_eq!(sched_report.alerts.len(), 1);
        assert_eq!(sched_report.alerts[0].rule_id, "live-check-rule");

        // 2. Late-arrival 72h back-check: replay-only historical segment fires 0 alerts.
        let cfg = LateArrivalBackcheckConfig::default();
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());
        let prev_state =
            super::ScheduledBackcheckState::from_seen(["recent_replay".to_string()].into());
        let (next_state, bc_alerts, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &[replay_rule],
            &prev_state,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert!(
            bc_alerts.is_empty(),
            "replay-tagged late segment must produce 0 backcheck alerts, got {:?}",
            bc_alerts
        );
        assert!(next_state.seen_segment_ids.contains("late_replay_only"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backcheck_bucket_shared_strict_half_open_no_1ms_boundary_overlap() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec;
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("nano_half_open_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        // Two adjacent 60-second buckets:
        //   Bucket 0: [b0_start, b1_start) = [1_760_000_040_000 ..= 1_760_000_099_999]
        //   Bucket 1: [b1_start, b2_start) = [1_760_000_100_000 ..= 1_760_000_159_999]
        let lookback_ms = 60_000_i64;
        let b0_start = 1_760_000_040_000_i64;
        let b0_end = b0_start + lookback_ms - 1; // 1_760_000_099_999 (exact boundary!)
        let b1_start = b0_start + lookback_ms;   // 1_760_000_100_000 (exact boundary!)
        let b1_end = b1_start + lookback_ms - 1; // 1_760_000_159_999
        let b2_start = b1_start + lookback_ms;   // 1_760_000_160_000 (outside both!)

        let mk_rec = |ts_ms: i64, tag: &str, rand: u64| {
            let payload = json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "status_id": 2,
                "time": ts_ms,
                "user": { "name": tag }
            });
            OcsfRecord {
                id: mint_uuidv8(ts_ms, 3002, 1, rand),
                event_time_ms: ts_ms,
                ingest_time_ms: b2_start + 1_000,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id("boundary_test"),
                source_type: "boundary_test".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        // Place 1 event at EVERY exact millisecond boundary:
        // - `at_b0_end` (b1_start - 1): MUST match ONLY Bucket 0 (previously leaked into Bucket 1!)
        // - `at_b1_start` (b1_start):   MUST match ONLY Bucket 1
        // - `at_b1_end` (b2_start - 1): MUST match ONLY Bucket 1
        // - `at_b2_start` (b2_start):   MUST match NEITHER Bucket 0 nor Bucket 1
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("boundary.seg"),
            vec![
                mk_rec(b0_end, "at_b0_end", 1),
                mk_rec(b1_start, "at_b1_start", 2),
                mk_rec(b1_end, "at_b1_end", 3),
                mk_rec(b2_start, "at_b2_start", 4),
            ],
            WriterConfig {
                segment_id: "boundary".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "boundary.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let mk_rule = |id: &str, user: &str| NanoOcsfRuleSpec {
            id: id.to_string(),
            name: id.to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: format!(r#"class_uid=3002 user.name="{user}""#),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };
        let specs = vec![
            mk_rule("r-b0-end", "at_b0_end"),
            mk_rule("r-b1-start", "at_b1_start"),
            mk_rule("r-b1-end", "at_b1_end"),
            mk_rule("r-b2-start", "at_b2_start"),
        ];
        let indices = [0usize, 1, 2, 3];

        let bucket = |start, end| {
            let config = nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig::default();
            super::evaluate_backcheck_bucket_shared(&nano, &specs, &indices, start, end, &config)
                .unwrap()
        };
        let out_b0 = bucket(b0_start, b0_end);
        let out_b1 = bucket(b1_start, b1_end);

        // Bucket 0 [b0_start, b1_start): ONLY `at_b0_end` matches.
        assert_eq!(out_b0[&0].as_ref().unwrap().0.len(), 1);
        assert_eq!(out_b0[&1].as_ref().unwrap().0.len(), 0);
        assert_eq!(out_b0[&2].as_ref().unwrap().0.len(), 0);
        assert_eq!(out_b0[&3].as_ref().unwrap().0.len(), 0);

        // Bucket 1 [b1_start, b2_start): `at_b0_end` (b1_start - 1) MUST NOT overlap!
        // `at_b1_start` and `at_b1_end` match; `at_b2_start` is excluded.
        assert_eq!(
            out_b1[&0].as_ref().unwrap().0.len(),
            0,
            "event at b1_start - 1 MUST NOT bleed into Bucket 1 (W10-P2-2 off-by-1ms overlap)"
        );
        assert_eq!(out_b1[&1].as_ref().unwrap().0.len(), 1);
        assert_eq!(out_b1[&2].as_ref().unwrap().0.len(), 1);
        assert_eq!(out_b1[&3].as_ref().unwrap().0.len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn metric_monitor_scheduler_enforces_tenant_isolation_on_nanostore() {
        use nano_spool::storage::otel_store::OtelMetricPoint;
        use nanosiem_core::observability::{MetricMonitor, MonitorComparator};
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("nano_sched_otel_tenant_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts_ms = (now - Duration::seconds(15)).timestamp_millis();

        let mk_pt = |tenant: &str, host: &str, val: f64| OtelMetricPoint {
            metric_name: "http.server.error_rate".to_string(),
            metric_type: "gauge".to_string(),
            service_name: "api".to_string(),
            host_name: Some(host.to_string()),
            timestamp_ms: ts_ms,
            value_f64: val,
            count: 1,
            sum: val,
            unit: "1".to_string(),
            attributes: serde_json::Map::new(),
            resource_attributes: json!({ "host.name": host }).as_object().cloned().unwrap(),
            aggregation_temporality: 0,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: tenant.to_string(),
        };

        let otel = nano_spool::storage::otel_store::OtelStore::open_under_data_dir(&dir).unwrap();
        otel.append_metrics(vec![
            mk_pt("tenant-1", "api-t1", 0.42),
            mk_pt("tenant-2", "api-t2", 0.01),
        ])
        .unwrap();
        drop(otel);
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());

        let monitor = MetricMonitor {
            id: Uuid::now_v7(),
            name: "API error rate".to_string(),
            metric_name: "http.server.error_rate".to_string(),
            agg: "avg".to_string(),
            service_name: Some("api".to_string()),
            group_by: Some("host.name".to_string()),
            filters: Vec::new(),
            comparator: MonitorComparator::Gt,
            threshold: 0.1,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        let t1 = super::evaluate_metric_monitor_nano_for_tenant(&nano, &monitor, now, "tenant-1")
            .await
            .unwrap();
        assert_eq!(t1.len(), 1);
        assert_eq!(t1[0].0, "api-t1");
        assert!((t1[0].1.unwrap() - 0.42).abs() < 1e-6);

        let t2 = super::evaluate_metric_monitor_nano_for_tenant(&nano, &monitor, now, "tenant-2")
            .await
            .unwrap();
        assert_eq!(t2.len(), 1);
        assert_eq!(t2[0].0, "api-t2");
        assert!((t2[0].1.unwrap() - 0.01).abs() < 1e-6);

        let t3 = super::evaluate_metric_monitor_nano_for_tenant(&nano, &monitor, now, "tenant-3")
            .await
            .unwrap();
        assert!(t3.is_empty(), "unrelated tenant must see no data");

        let _ = std::fs::remove_dir_all(&dir);
    }

    pub(crate) fn test_detection_rule(
        id: uuid::Uuid,
        name: &str,
        updated_at: chrono::DateTime<Utc>,
    ) -> nanosiem_core::models::DetectionRule {
        nanosiem_core::models::DetectionRule {
            id,
            name: name.to_string(),
            description: None,
            query: "class_uid=3002".to_string(),
            severity: nanosiem_core::models::Severity::Medium,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: nanosiem_core::models::RuleMode::Live,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: nanosiem_core::models::DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: updated_at,
            updated_at,
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(15),
            dataset: Some("logs".to_string()),
            auto_tuning_enabled: true,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "private".to_string(),
            case_assigned_group: None,
            alert_mode: nanosiem_core::models::AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        }
    }

    #[tokio::test]
    async fn nan_6099_nano_rule_breaker_trips_only_spiraling_rule_and_recovers_after_cooldown() {
        use nanosiem_rules::detection::service::circuit_breaker::{
            BreakerAdmission, BreakerTransition, BreakerTripReason, RuleCircuitBreaker,
            RuleCircuitBreakerConfig,
        };

        let breaker = RuleCircuitBreaker::new(
            RuleCircuitBreakerConfig::default()
                .with_max_consecutive_failures(2)
                .with_max_consecutive_storms(2)
                .with_cooldown_secs(600),
        );
        let t0 = Utc::now();
        let bad_rule = test_detection_rule(uuid::Uuid::now_v7(), "spiraling_rule", t0);
        let healthy_rule = test_detection_rule(uuid::Uuid::now_v7(), "healthy_sibling", t0);

        // First failure does not trip yet.
        let tr1 = super::record_nano_rule_breaker_outcome(
            &breaker,
            None,
            &bad_rule,
            &Err("query timeout".to_string()),
            100,
            None,
            t0,
        )
        .await;
        assert_eq!(tr1, BreakerTransition::Unchanged);
        assert_eq!(
            super::nano_rule_breaker_check_and_sync(&breaker, &bad_rule, t0),
            BreakerAdmission::Admit
        );

        // Second consecutive failure trips ONLY bad_rule into SoftPaused.
        let tr2 = super::record_nano_rule_breaker_outcome(
            &breaker,
            None,
            &bad_rule,
            &Err("query timeout".to_string()),
            100,
            None,
            t0 + Duration::seconds(15),
        )
        .await;
        assert!(matches!(
            tr2,
            BreakerTransition::Tripped {
                reason: BreakerTripReason::ConsecutiveFailures,
                ..
            }
        ));

        // Bad rule is skipped during cooldown while sibling rule continues normally.
        assert!(matches!(
            super::nano_rule_breaker_check_and_sync(&breaker, &bad_rule, t0 + Duration::seconds(60)),
            BreakerAdmission::Skipped {
                reason: BreakerTripReason::ConsecutiveFailures,
                ..
            }
        ));
        assert_eq!(
            super::nano_rule_breaker_check_and_sync(&breaker, &healthy_rule, t0 + Duration::seconds(60)),
            BreakerAdmission::Admit
        );

        // After cooldown elapses, bad rule enters single-flight HalfOpenProbe and auto-recovers on clean run.
        let t_probe = t0 + Duration::seconds(616);
        assert_eq!(
            super::nano_rule_breaker_check_and_sync(&breaker, &bad_rule, t_probe),
            BreakerAdmission::HalfOpenProbe {
                previous_reason: BreakerTripReason::ConsecutiveFailures,
            }
        );
        let tr_rec = super::record_nano_rule_breaker_outcome(
            &breaker,
            None,
            &bad_rule,
            &Ok(0),
            100,
            None,
            t_probe + Duration::seconds(1),
        )
        .await;
        assert_eq!(
            tr_rec,
            BreakerTransition::AutoRecovered {
                previous_reason: BreakerTripReason::ConsecutiveFailures,
            }
        );
        assert_eq!(breaker.tracked_len(), 0);
    }

    #[tokio::test]
    async fn nan_6099_nano_rule_breaker_trips_on_consecutive_storms_and_clears_on_external_reset() {
        use nanosiem_rules::detection::service::circuit_breaker::{
            BreakerAdmission, BreakerTransition, BreakerTripReason, RuleCircuitBreaker,
            RuleCircuitBreakerConfig,
        };

        let breaker = RuleCircuitBreaker::new(
            RuleCircuitBreakerConfig::default()
                .with_max_consecutive_failures(5)
                .with_max_consecutive_storms(2)
                .with_cooldown_secs(900),
        );
        let t0 = Utc::now();
        let mut storm_rule = test_detection_rule(uuid::Uuid::now_v7(), "noisy_rule", t0);

        // Two consecutive ticks hitting storm_threshold (= 50) trip the breaker.
        assert_eq!(
            super::record_nano_rule_breaker_outcome(&breaker, None, &storm_rule, &Ok(50), 50, None, t0)
                .await,
            BreakerTransition::Unchanged
        );
        let trip = super::record_nano_rule_breaker_outcome(
            &breaker,
            None,
            &storm_rule,
            &Ok(75),
            50,
            None,
            t0 + Duration::seconds(10),
        )
        .await;
        assert!(matches!(
            trip,
            BreakerTransition::Tripped {
                reason: BreakerTripReason::ConsecutiveStorms,
                ..
            }
        ));
        assert!(matches!(
            super::nano_rule_breaker_check_and_sync(&breaker, &storm_rule, t0 + Duration::seconds(30)),
            BreakerAdmission::Skipped {
                reason: BreakerTripReason::ConsecutiveStorms,
                ..
            }
        ));

        // Simulate cross-process admin reset (`POST /api/detections/{id}/circuit-breaker/reset`),
        // which advances `detection_rules.updated_at` past `last_tripped_at`.
        storm_rule.updated_at = t0 + Duration::seconds(35);
        assert_eq!(
            super::nano_rule_breaker_check_and_sync(&breaker, &storm_rule, t0 + Duration::seconds(40)),
            BreakerAdmission::Admit,
            "external admin reset advancing updated_at must immediately clear SoftPaused state without restarting nanosiem-jobs"
        );
        assert_eq!(breaker.tracked_len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3_7_nanostore_gdpr_jobs_retry_until_every_node_is_clean_and_carry_no_plaintext() {
        use axum::{extract::State, routing::post, Json, Router};
        use std::sync::{Arc, Mutex};
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("sched").await else {
            eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs").execute(&pool).await;
        let _ = sqlx::query("DROP TABLE IF EXISTS gdpr_erasure_tombstones").execute(&pool).await;
        nanosiem_core::gdpr::nanostore_jobs::ensure_jobs_table(&pool).await.unwrap();
        let subject = "Erase.Me@Subject.Example";
        let request_id = uuid::Uuid::now_v7();
        let mut tx = pool.begin().await.unwrap();
        nanosiem_core::gdpr::nanostore_jobs::enqueue_in_tx(&mut tx, request_id, "tenant-a", subject, "redact_fields")
            .await
            .unwrap();
        // A second enqueue for the same request is a no-op.
        nanosiem_core::gdpr::nanostore_jobs::enqueue_in_tx(&mut tx, request_id, "tenant-a", subject, "redact_fields")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // Wave 6C: the request's read-time tombstone, plaintext until the erasure is verified.
        for stmt in include_str!("../../../migrations/postgres/410_gdpr_erasure_tombstones.sql")
            .split(';')
            .map(|s| s.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n"))
            .filter(|s| !s.trim().is_empty())
        {
            sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(&pool).await.unwrap();
        }
        sqlx::query(
            "INSERT INTO gdpr_erasure_tombstones \
                 (id, tenant_id, subject_identifier, subject_type, request_id, subject_hash, active) \
             VALUES ($1, 'tenant-a', $2, 'email', $3, 'salted', TRUE)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(subject)
        .bind(request_id)
        .execute(&pool)
        .await
        .unwrap();
        let tombstone_ident = |pool: sqlx::PgPool| async move {
            sqlx::query_scalar::<_, String>("SELECT subject_identifier FROM gdpr_erasure_tombstones WHERE request_id = $1")
                .bind(request_id)
                .fetch_one(&pool)
                .await
                .unwrap()
        };

        // Two nanostore nodes; node B is not clean on its first call.
        type Seen = Arc<Mutex<Vec<serde_json::Value>>>;
        async fn node(fail_first: bool) -> (String, Seen, tokio::task::JoinHandle<()>) {
            let seen: Seen = Arc::new(Mutex::new(Vec::new()));
            let app = Router::new()
                .route(
                    "/internal/storage/gdpr/erase",
                    post(|State((seen, fail_first)): State<(Seen, bool)>, headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        // Wave 6B: like nanostore, refuse without the admin-scope token.
                        if headers.get("x-nano-internal-admin-token").and_then(|v| v.to_str().ok()) != Some("admin-tok") {
                            return (axum::http::StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "admin_scope_required" })));
                        }
                        let n = {
                            let mut g = seen.lock().unwrap();
                            g.push(body);
                            g.len()
                        };
                        let complete = !(fail_first && n == 1);
                        let code = if complete { axum::http::StatusCode::OK } else { axum::http::StatusCode::INTERNAL_SERVER_ERROR };
                        (code, Json(serde_json::json!({ "complete": complete, "otel_native_verified_clean": complete, "rule_id": "gdpr-req-x", "rows_redacted": 2 })))
                    }),
                )
                .with_state((Arc::clone(&seen), fail_first));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", l.local_addr().unwrap());
            let h = tokio::spawn(async move {
                let _ = axum::serve(l, app).await;
            });
            (base, seen, h)
        }
        let (a, seen_a, ha) = node(false).await;
        let (b, seen_b, hb) = node(true).await;
        let endpoints = vec![a, b];
        let client = reqwest::Client::new();

        // Without the admin token (an API older than the node's scope rule): refused and named.
        assert_eq!(super::run_nanostore_gdpr_jobs_once(&pool, &client, &endpoints, Some("tok"), None).await, 0);
        let (attempts, err): (i32, Option<String>) = sqlx::query_as(
            "SELECT attempts, last_error FROM nanostore_gdpr_erase_jobs WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1);
        assert!(err.unwrap_or_default().contains("admin_scope_required"));
        sqlx::query("UPDATE nanostore_gdpr_erase_jobs SET next_attempt_at = NOW(), attempts = 0").execute(&pool).await.unwrap();

        assert_eq!(super::run_nanostore_gdpr_jobs_once(&pool, &client, &endpoints, Some("tok"), Some("admin-tok")).await, 0);
        let (status, attempts, err): (String, i32, Option<String>) = sqlx::query_as(
            "SELECT status, attempts, last_error FROM nanostore_gdpr_erase_jobs WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((status.as_str(), attempts), ("pending", 1), "one node not clean: retry");
        assert!(err.unwrap_or_default().contains("complete=false"));
        assert_eq!(tombstone_ident(pool.clone()).await, subject, "not verified yet: tombstone keeps its subject");
        // Not due yet (backoff); make it due and run again.
        assert_eq!(super::run_nanostore_gdpr_jobs_once(&pool, &client, &endpoints, Some("tok"), Some("admin-tok")).await, 0);
        sqlx::query("UPDATE nanostore_gdpr_erase_jobs SET next_attempt_at = NOW()").execute(&pool).await.unwrap();
        assert_eq!(super::run_nanostore_gdpr_jobs_once(&pool, &client, &endpoints, Some("tok"), Some("admin-tok")).await, 1);
        let (status, result): (String, serde_json::Value) = sqlx::query_as(
            "SELECT status, result FROM nanostore_gdpr_erase_jobs WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "done");
        assert_eq!(result["nodes"].as_array().unwrap().len(), 2);
        assert!(result.get("tombstone_subject_scrubbed_at").is_some(), "{result}");
        // Wave 6C: verified on every node, so no plaintext subject is left in the tombstone.
        assert_eq!(tombstone_ident(pool.clone()).await, "");
        let tomb_rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(t)::text FROM gdpr_erasure_tombstones t")
            .fetch_all(&pool)
            .await
            .unwrap();
        for r in &tomb_rows {
            assert!(!r.to_ascii_lowercase().contains("erase.me"), "tombstone holds plaintext: {r}");
        }

        // What the nodes got: hash + length, never the subject.
        let body = seen_b.lock().unwrap()[0].clone();
        assert_eq!(body["subject_hashes"][0], nanosiem_core::gdpr::nanostore_jobs::subject_sha256(subject));
        assert_eq!(body["subject_lengths"][0], subject.len());
        assert_eq!(body["mode"], "redact_fields");
        for v in seen_a.lock().unwrap().iter().chain(seen_b.lock().unwrap().iter()) {
            assert!(!v.to_string().to_ascii_lowercase().contains("erase.me"), "{v}");
        }
        let row: String = sqlx::query_scalar(
            "SELECT row_to_json(j)::text FROM nanostore_gdpr_erase_jobs j WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!row.to_ascii_lowercase().contains("erase.me"), "job row holds plaintext: {row}");
        ha.abort();
        hb.abort();
    }

    #[test]
    fn r2_g2_capped_runs_do_not_advance_past_what_they_covered() {
        let start = Utc::now() - Duration::minutes(20);
        let end = start + Duration::minutes(20);
        // Uncapped: full window.
        assert_eq!(super::capped_run_advance_point(start, end, false, None, false, false), end);
        // Alert cap with a known first dropped alert: resume there.
        let cut = start + Duration::minutes(7);
        assert_eq!(
            super::capped_run_advance_point(start, end, true, Some(cut.timestamp_millis()), false, false)
                .timestamp_millis(),
            cut.timestamp_millis()
        );
        // Row cap (no position): half the window.
        assert_eq!(
            super::capped_run_advance_point(start, end, false, None, true, false),
            start + Duration::minutes(10)
        );
        // A window of a minute or less always advances, so a rule cannot get stuck.
        let short_end = start + Duration::seconds(60);
        assert_eq!(super::capped_run_advance_point(start, short_end, true, None, true, false), short_end);
        // New alerts are left and the rule stores them: even a short window stays open.
        let resume = Some(start.timestamp_millis());
        assert!(super::capped_run_advance_point(start, short_end, true, resume, false, true) < short_end);
    }

    #[test]
    fn a4_1_plan_nano_rule_window_uses_watermark_and_records_coverage_gaps() {
        use nanosiem_rules::detection::service::circuit_breaker::BreakerTripReason;

        let now = Utc::now();
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "wm_rule", now);
        rule.lookback_minutes = Some(15);

        // 1. First run (no last_run_at): uses nominal 15m lookback with no gap.
        rule.last_run_at = None;
        let p_first = super::plan_nano_rule_window(&rule, now, 15, 1440);
        assert_eq!(p_first.window_end, now);
        assert_eq!((now - p_first.window_start).num_minutes(), 15);
        assert!(p_first.coverage_gap.is_none());

        // 2. Downtime of 2 hours (< 24h max_catchup): catches up from last_run_at - 30s, no gap.
        rule.last_run_at = Some(now - Duration::hours(2));
        let p_catchup = super::plan_nano_rule_window(&rule, now, 15, 1440);
        assert_eq!(
            p_catchup.window_start.timestamp_millis(),
            (now - Duration::hours(2) - Duration::seconds(30)).timestamp_millis()
        );
        assert!(p_catchup.coverage_gap.is_none());
        // R2 G2: a 2 h catch-up runs in slices of max(lookback, 15m) + 5m, not one wide window.
        assert_eq!(p_catchup.window_end - p_catchup.window_start, Duration::minutes(20));

        // 3. Downtime of 36 hours (> 24h max_catchup): clamps to 24h & emits real DetectionCoverageGap!
        rule.last_run_at = Some(now - Duration::hours(36));
        let p_clamped = super::plan_nano_rule_window(&rule, now, 15, 1440);
        assert_eq!(
            p_clamped.window_start.timestamp_millis(),
            (now - Duration::hours(24)).timestamp_millis()
        );
        let gap = p_clamped
            .coverage_gap
            .expect("exceeding max catchup horizon must produce a DetectionCoverageGap");
        assert_eq!(
            gap.window_start.timestamp_millis(),
            (now - Duration::hours(36)).timestamp_millis()
        );
        assert_eq!(
            gap.window_end.timestamp_millis(),
            (now - Duration::hours(24)).timestamp_millis()
        );
        assert!(gap.window_start < gap.window_end);
        assert!(gap.error_message.contains("catchup_horizon"));

        // 4. Circuit breaker skip also emits a real DetectionCoverageGap with window_start < window_end.
        rule.last_run_at = Some(now - Duration::minutes(10));
        let breaker_gap = super::build_breaker_skip_coverage_gap(
            &rule,
            now,
            now + Duration::minutes(15),
            BreakerTripReason::ConsecutiveStorms,
            0,
            3,
            15,
        )
        .expect("circuit breaker skip must emit a real coverage gap");
        assert_eq!(breaker_gap.window_start, now - Duration::minutes(10));
        assert_eq!(breaker_gap.window_end, now);
        assert_eq!(breaker_gap.attempts, 3);
        assert!(breaker_gap.error_message.contains("circuit_breaker"));
    }

    #[test]
    fn a4_3_tier1_batch_rule_outcome_refuses_ok_when_alert_persistence_fails() {
        use nanosiem_search::nano_ocsf::signals::NanoTier1BatchReport;
        use std::collections::BTreeSet;

        let mut failed_rule_ids = BTreeSet::new();
        failed_rule_ids.insert("rule-a".to_string());
        let rep = NanoTier1BatchReport {
            alerts_created: 1,
            live_matches_recorded: 0,
            window_deduped: 0,
            pg_deduped: 0,
            findings_emitted: 1,
            failed_alerts: 1,
            transient_errors: 1,
            failed_rule_ids,
            findings_retry_buffered: 0,
            ..Default::default()
        };

        // Rule A failed PG persistence -> MUST return Err so last_run_at does NOT advance.
        let res_a = super::evaluate_tier1_batch_rule_outcome("rule-a", None, 1, &rep);
        assert!(res_a.is_err());
        assert!(res_a.unwrap_err().contains("failed_alerts=1"));

        // Unaffected sibling Rule B in the same shared batch succeeds cleanly.
        let res_b = super::evaluate_tier1_batch_rule_outcome("rule-b", None, 1, &rep);
        assert_eq!(res_b, Ok(1));

        // Partial truncation warning surfaces storm & scan-cap truncation clearly.
        let warn = super::build_partial_truncation_warning(true, true, 12)
            .expect("expected partial warning");
        assert!(warn.starts_with("[partial]"));
        assert!(warn.contains("50,000"));
        assert!(warn.contains("12"));
        assert!(super::build_partial_truncation_warning(false, false, 0).is_none());
    }

    #[test]
    fn a4_2_realtime_gap_catchup_recovers_events_missed_during_tier0_outage() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{OcsfRecord, OcsfVersion};
        use nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "nano_a4_2_rt_gap_catchup_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let gap_event_ms = now_ms - 45 * 60 * 1_000; // 45 minutes ago (outside 5m nominal lookback)

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let seg_path = dir.join("rt_gap_seg.seg");
        let payload = serde_json::json!({
            "class_uid": 1007,
            "time": gap_event_ms,
            "process": { "name": "mimikatz.exe" },
            "src_endpoint": { "ip": "10.55.0.8" }
        });
        let rec = OcsfRecord {
            id: [7u8; 16],
            event_time_ms: gap_event_ms,
            ingest_time_ms: gap_event_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("windows_sysmon"),
            source_type: "windows_sysmon".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            vec![rec],
            WriterConfig {
                segment_id: "rt_gap_seg".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "rt_gap_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();
        drop(coord);

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let rt_spec = NanoOcsfRuleSpec {
            id: "rt-rule-gap".to_string(),
            name: "RT Mimikatz".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
            class_uid_hint: Some(1007),
            lookback_secs: 300, // 5m nominal lookback
            threshold: 1,
            severity: "critical".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };

        let gap_start_ms = now_ms - 60 * 60 * 1_000; // Tier-0 gap started 60m ago
        let report = super::evaluate_realtime_gap_catchup_shared(
            &nano,
            std::slice::from_ref(&rt_spec),
            gap_start_ms,
            now_ms,
            24 * 3_600,
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(
            report.alerts.len(),
            1,
            "Tier-1 RealTime gap catch-up must recover matches from the 45m-old Tier-0 outage window"
        );
        assert_eq!(report.alerts[0].rule_id, "rt-rule-gap");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NAN-6320 f126: events that arrive inside a real-time gap with an old time stamp.
    #[test]
    fn f126_gap_catchup_checks_back_dated_events_by_arrival_time() {
        // The two event shapes take different filter paths inside the shared scan.
        for vendor_fields in [false, true] {
            check_f126_gap_catchup(vendor_fields);
        }
    }

    fn check_f126_gap_catchup(vendor_fields: bool) {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::NanoOcsfRuleSpec;

        const MIN: i64 = 60_000;
        const HOUR: i64 = 60 * MIN;
        let dir = std::env::temp_dir().join(format!("f126_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let gap_start_ms = now_ms - 10 * MIN;
        let stid = deterministic_source_type_id("windows_security");
        // (user, event time, arrival time)
        let rows = [
            ("in_gap", now_ms - 5 * MIN, now_ms - 5 * MIN),
            ("back_dated_48h", now_ms - 48 * HOUR, now_ms - 5 * MIN),
            ("back_dated_1h", now_ms - HOUR, now_ms - 5 * MIN),
            // Arrived long before the gap: already handled, must not alert again.
            ("old_and_handled", now_ms - 48 * HOUR + 1, now_ms - 48 * HOUR + 2),
            // Past the 72 h limit: never pulls the scan further back.
            ("too_old", now_ms - 100 * HOUR, now_ms - 5 * MIN),
            // A sender's clock may run up to 15 minutes ahead.
            ("ahead_8m", now_ms + 8 * MIN, now_ms - 5 * MIN),
        ];
        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (i, (user, event_ms, ingest_ms)) in rows.iter().enumerate() {
            let mut payload = serde_json::json!({
                "class_uid": 3002, "status_id": 2, "time": event_ms,
                "user": { "name": user },
                // A sender cannot choose its own arrival time.
                "ingest_time_ms": 1,
            });
            if vendor_fields {
                payload["unmapped"] = serde_json::json!({ "vendor_flag": "x" });
            }
            let rec = OcsfRecord {
                id: mint_uuidv8(*event_ms, 3002, stid, i as u64),
                event_time_ms: *event_ms,
                ingest_time_ms: *ingest_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "windows_security".to_string(),
                wire_bytes: 128,
                payload,
                matched_rule_ids: Vec::new(),
            };
            let name = format!("f126_{i}");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(format!("{name}.seg")),
                vec![rec],
                WriterConfig { segment_id: name.clone(), ..Default::default() },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, format!("{name}.seg"), "l0"),
                    None,
                )
                .unwrap();
        }
        drop(coord);
        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());

        for alert_mode in [AlertMode::PerEvent, AlertMode::Grouped] {
            for query in [
                "class_uid=3002 status_id=2",
                "class_uid=3002 (status_id=2 OR status_id=99)",
                // Takes the per-rule scan instead of the shared one.
                r#"class_uid=3002 unmapped.vendor_flag="x""#,
            ] {
                if !vendor_fields && query.contains("vendor_flag") {
                    continue;
                }
                let spec = NanoOcsfRuleSpec {
                    id: "rt-late".to_string(),
                    name: "RT late".to_string(),
                    npl_query: super::append_exclude_nano_replay_filter(query),
                    lookback_secs: 300,
                    threshold: 1,
                    enabled: true,
                    alert_mode,
                    risk_entity_field: Some("user.name".to_string()),
                    dedup_bucket_secs: (alert_mode == AlertMode::Grouped).then_some(300),
                    ..Default::default()
                };
                let users = |report: &nanosiem_search::nano_ocsf::detections::DetectionTickReport| {
                    assert!(report.errors.is_empty(), "{:?}", report.errors);
                    let mut out: Vec<String> = report
                        .alerts
                        .iter()
                        .flat_map(|a| &a.matched_rows)
                        .map(|r| {
                            r.get("user.name")
                                .or_else(|| r.get("user").and_then(|u| u.get("name")))
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string()
                        })
                        .collect();
                    out.sort();
                    out
                };
                let specs = std::slice::from_ref(&spec);
                let mut report = super::evaluate_realtime_gap_catchup_shared(
                    &nano, specs, gap_start_ms, now_ms, 24 * 3_600,
                )
                .unwrap();
                // The old sweep, by event time only, misses both back-dated events.
                assert_eq!(users(&report), ["in_gap"], "{alert_mode:?} {query}");
                let gap = super::super::late_arrivals::RealtimeGap {
                    start_ms: gap_start_ms,
                    end_ms: Some(now_ms),
                    sweep_end_ms: now_ms,
                    now_ms,
                };
                let late = super::super::late_arrivals::LateSweeper::default()
                    .sweep(&nano, specs, gap, 72, 24 * 3_600)
                    .unwrap()
                    .report;
                assert!(late.alerts.iter().all(|a| a.is_late_arrival_backcheck));
                assert_eq!(users(&late), ["ahead_8m", "back_dated_1h", "back_dated_48h"]);
                super::super::late_arrivals::merge_sweep_reports(&mut report, late);
                assert_eq!(
                    users(&report),
                    ["ahead_8m", "back_dated_1h", "back_dated_48h", "in_gap"]
                );
                assert!(matches!(
                    super::decide_realtime_gap_reconciliation(gap_start_ms, now_ms, &report, 0),
                    super::GapReconcileDecision::FullClear { .. }
                ));
                // A late pass that failed or was cut off keeps the gap open.
                let cut = nanosiem_search::nano_ocsf::detections::DetectionTickReport {
                    truncated_rules: vec!["rt-late".to_string()],
                    ..Default::default()
                };
                super::super::late_arrivals::merge_sweep_reports(&mut report, cut);
                assert_eq!(
                    super::decide_realtime_gap_reconciliation(gap_start_ms, now_ms, &report, 0),
                    super::GapReconcileDecision::RetainUnchanged
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NAN-6320 f087: a rule paused by its breaker keeps its watermark, and the runs after the
    /// pause cover every minute of it.
    #[test]
    fn f087_windows_skipped_by_the_breaker_are_all_retried() {
        let paused_at = Utc::now() - Duration::hours(3);
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "storm_rule", paused_at);
        rule.lookback_minutes = Some(5);
        rule.last_run_at = Some(paused_at);
        // `release_nanostore_breaker_skipped_rules` leaves `last_run_at` alone for each skip.
        let resumed = Utc::now();
        let mut covered_to = paused_at;
        for _ in 0..100 {
            let plan = super::plan_nano_rule_window(&rule, resumed, 15, 1_440);
            assert!(plan.coverage_gap.is_none(), "{:?}", plan.coverage_gap);
            assert!(plan.window_start <= covered_to, "minutes were skipped");
            assert!(plan.window_end > covered_to, "the catch-up is stuck");
            covered_to = plan.window_end;
            rule.last_run_at = Some(covered_to);
            if covered_to >= resumed {
                return;
            }
        }
        panic!("the catch-up never reached the present: {covered_to}");
    }

    /// Runs a rule on a simulated clock that moves to each `next_run_at`, from `last_run` behind
    /// for `hours`. Returns `(run at, window start, window end, behind)` of each run.
    fn simulate_schedule(
        cron: &str,
        lookback: i32,
        last_run: chrono::DateTime<Utc>,
        first_run: chrono::DateTime<Utc>,
        hours: i64,
        pace: bool,
    ) -> Vec<(chrono::DateTime<Utc>, super::NanoRuleWindowPlan)> {
        use nanosiem_rules::detection::scheduler::calculate_next_run_phased;
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "clock_rule", last_run);
        rule.lookback_minutes = Some(lookback);
        rule.last_run_at = Some(last_run);
        let mut now = first_run;
        let mut runs = Vec::new();
        while now < first_run + Duration::hours(hours) {
            let plan = super::plan_nano_rule_window(&rule, now, 15, 1_440);
            rule.last_run_at = Some(plan.window_end);
            let scheduled = calculate_next_run_phased(cron, now, rule.id, 0);
            let next = super::next_run_after(scheduled, pace && plan.behind, now);
            assert!(next == scheduled || next - now >= Duration::seconds(60), "one window a minute");
            assert!(plan.behind || next == scheduled, "a rule that is not behind keeps its cron");
            runs.push((now, plan));
            now = next;
        }
        runs
    }

    /// NAN-6320 f087: a rule whose interval is longer than its slice must read every minute, in
    /// normal operation and after a pause. Without the pace (v2.7.6) it fell behind each hour and
    /// skipped time at the 24 hour horizon.
    #[test]
    fn f087_every_minute_is_read_whatever_the_schedule() {
        use chrono::TimeZone;
        let start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let hole = |runs: &[(chrono::DateTime<Utc>, super::NanoRuleWindowPlan)]| {
            runs.iter().any(|(_, p)| p.coverage_gap.is_some())
                || runs.windows(2).any(|w| w[1].1.window_start > w[0].1.window_end)
        };
        for (cron, lookback, pause_hours) in [
            ("0 * * * *", 15, 1),
            ("*/30 * * * *", 5, 1),
            ("0 * * * *", 60, 3),
            ("0 */6 * * *", 15, 6),
            ("*/5 * * * *", 15, 23),
            ("* * * * *", 5, 12),
        ] {
            let last_run = start - Duration::hours(pause_hours);
            let runs = simulate_schedule(cron, lookback, last_run, start, 96, true);
            assert!(!hole(&runs), "{cron} with {lookback}: minutes were skipped");
            assert!(runs[0].1.window_start <= last_run);
            // Never further behind than its interval, the pause, and the time to catch up.
            let last = runs.iter().rev().find(|(_, p)| !p.behind).unwrap();
            assert!(start + Duration::hours(96) - last.1.window_end <= Duration::hours(7), "{cron}");
        }
        for (cron, lookback) in [("0 * * * *", 15), ("*/30 * * * *", 5)] {
            let runs = simulate_schedule(cron, lookback, start - Duration::hours(1), start, 96, false);
            assert!(hole(&runs), "{cron} with {lookback}: v2.7.6 skipped time here");
        }
    }

    /// A rule that catches up a day puts every event in an alert. Per event the alerts are the ones
    /// of a rule that was never late, with the same keys, so nothing repeats. No run makes more
    /// alerts than its slice holds.
    #[test]
    fn f087_a_day_of_catch_up_gives_the_alerts_of_a_normal_day() {
        use nanosiem_core::models::AlertMode;
        use std::collections::{BTreeMap, HashMap};
        let start = Utc::now() - Duration::hours(30);
        let mut store = crate::state::nano_test_store::NanoTestStore::new("default");
        let mut rows = Vec::new();
        // One failed logon every 12 minutes for 23 hours.
        for i in 0..115 {
            let at = (start + Duration::minutes(5 + 12 * i)).timestamp_millis();
            rows.push(store.logon("alice", at, at));
        }
        store.put("day", "l0", rows);
        let nano = store.open();
        for alert_mode in [AlertMode::PerEvent, AlertMode::Grouped] {
            // Alerts by the event they were made for, over all runs of a schedule.
            let run_all = |first_run: chrono::DateTime<Utc>| {
                let mut alerts: BTreeMap<String, String> = BTreeMap::new();
                let mut most = 0;
                let hours = (start + Duration::hours(26) - first_run).num_hours();
                for (now, plan) in simulate_schedule("0 * * * *", 15, start, first_run, hours, true) {
                    let spec = nanosiem_search::nano_ocsf::NanoOcsfRuleSpec {
                        id: "day-rule".to_string(),
                        name: "Day rule".to_string(),
                        npl_query: "class_uid=3002 status_id=2".to_string(),
                        class_uid_hint: Some(3002),
                        lookback_secs: 900,
                        alert_mode,
                        enabled: true,
                        ..Default::default()
                    };
                    let window =
                        (plan.window_start.timestamp_millis(), plan.window_end.timestamp_millis());
                    let report = super::evaluate_scheduled_log_rules_shared_with_windows(
                        &nano,
                        &[spec],
                        now.timestamp_millis(),
                        &HashMap::from([("day-rule".to_string(), window)]),
                        &HashMap::new(),
                        86_400,
                    )
                    .unwrap();
                    assert!(report.errors.is_empty() && !report.truncated);
                    most = most.max(report.alerts.len());
                    for alert in report.alerts {
                        for row in &alert.matched_rows {
                            let at = format!("{} {} {}", row["event_time_ms"], row["timestamp"], row["time"]);
                            alerts.entry(at).or_insert_with(|| alert.dedup_hash.clone());
                        }
                    }
                }
                (alerts, most)
            };
            let (normal, _) = run_all(start + Duration::hours(1));
            let (late, most) = run_all(start + Duration::hours(24));
            assert_eq!(late.len(), 115, "{alert_mode:?}: every event is in an alert");
            assert_eq!(normal.len(), 115, "{alert_mode:?}");
            let count = |a: &BTreeMap<String, String>| {
                a.values().collect::<std::collections::BTreeSet<_>>().len()
            };
            match alert_mode {
                AlertMode::PerEvent => assert_eq!(normal, late),
                // One alert per user and slice: never more alerts than events.
                AlertMode::Grouped => assert!((60..=115).contains(&count(&late))),
            }
            assert!(most <= 3, "{alert_mode:?}: {most} alerts in one run");
        }
    }

    /// A rule that is a day behind, with a storm in several slices in a row, catches up without a
    /// pause and loses nothing. The same storm at the normal pace still trips the breaker.
    #[tokio::test]
    async fn f087_a_storm_during_the_catch_up_does_not_stop_the_rule() {
        use nanosiem_rules::detection::scheduler::calculate_next_run_phased;
        use nanosiem_rules::detection::service::circuit_breaker::{
            BreakerAdmission, BreakerTransition, RuleCircuitBreaker,
        };
        use std::collections::{BTreeSet, HashMap};
        const CRON: &str = "0 * * * *";
        let breaker = RuleCircuitBreaker::default();
        let start = Utc::now() - Duration::hours(26);
        let mut store = crate::state::nano_test_store::NanoTestStore::new("default");
        let mut rows = Vec::new();
        // Six slices in a row with 100 matches each, the storm limit.
        for slice in 0..6 {
            for i in 0..100 {
                let at = (start + Duration::minutes(70 + 20 * slice)).timestamp_millis() + i;
                rows.push(store.logon("alice", at, at));
            }
        }
        store.put("day", "l0", rows);
        let nano = store.open();
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "late_rule", start);
        rule.lookback_minutes = Some(15);
        rule.last_run_at = Some(start);
        let mut now = start + Duration::hours(24);
        rule.next_run_at = Some(calculate_next_run_phased(CRON, now, rule.id, 0));
        let mut alerts = BTreeSet::new();
        let mut storms = 0;
        loop {
            assert!(matches!(
                super::nano_rule_breaker_check_and_sync(&breaker, &rule, now),
                BreakerAdmission::Admit
            ));
            let plan = super::plan_nano_rule_window(&rule, now, 15, 1_440);
            assert!(plan.coverage_gap.is_none(), "{:?}", plan.coverage_gap);
            let spec = nanosiem_search::nano_ocsf::NanoOcsfRuleSpec {
                id: rule.id.to_string(),
                name: rule.name.clone(),
                npl_query: "class_uid=3002 status_id=2".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 900,
                alert_mode: nanosiem_core::models::AlertMode::PerEvent,
                enabled: true,
                ..Default::default()
            };
            let window = (plan.window_start.timestamp_millis(), plan.window_end.timestamp_millis());
            let report = super::evaluate_scheduled_log_rules_shared_with_windows(
                &nano,
                &[spec],
                now.timestamp_millis(),
                &HashMap::from([(rule.id.to_string(), window)]),
                &HashMap::new(),
                86_400,
            )
            .unwrap();
            let result = Ok(report.alerts.len());
            storms += usize::from(report.alerts.len() >= 100);
            alerts.extend(report.alerts.into_iter().map(|a| a.dedup_hash));
            let tick = Some(calculate_next_run_phased(CRON, now, rule.id, 0));
            super::record_nano_rule_breaker_outcome(&breaker, None, &rule, &result, 100, tick, now)
                .await;
            rule.last_run_at = Some(plan.window_end);
            if !plan.behind {
                break;
            }
            let scheduled = calculate_next_run_phased(CRON, now, rule.id, 0);
            now = super::next_run_after(scheduled, plan.behind, now);
            rule.next_run_at = Some(now);
        }
        assert_eq!(alerts.len(), 600, "every match has its alert");
        assert!(storms >= 6, "{storms}");
        assert!(now < start + Duration::hours(26), "caught up in under two hours");

        // Caught up: three storms at the normal pace, one an hour, trip it as before.
        let mut now = calculate_next_run_phased(CRON, now, rule.id, 0);
        for hour in 1..=3 {
            let tick = Some(calculate_next_run_phased(CRON, now, rule.id, 0));
            let transition = super::record_nano_rule_breaker_outcome(
                &breaker, None, &rule, &Ok(100), 100, tick, now,
            )
            .await;
            assert_eq!(matches!(transition, BreakerTransition::Tripped { .. }), hour == 3);
            now = calculate_next_run_phased(CRON, now, rule.id, 0);
        }
        // The probe after the pause counts, although no schedule asked for it.
        let probe = now - Duration::hours(1) + Duration::minutes(16);
        assert!(matches!(
            super::nano_rule_breaker_check_and_sync(&breaker, &rule, probe),
            BreakerAdmission::HalfOpenProbe { .. }
        ));
        let tick = Some(calculate_next_run_phased(CRON, probe, rule.id, 0));
        assert!(matches!(
            breaker.record_paced_storm_at(rule.id, tick, probe),
            BreakerTransition::Tripped { re_tripped: true, .. }
        ));
    }

    /// A catch-up run that steps over a scheduled time counts for that interval.
    #[test]
    fn f087_a_storm_run_that_steps_over_a_tick_counts() {
        use chrono::TimeZone;
        use nanosiem_rules::detection::service::circuit_breaker::{
            BreakerTransition, RuleCircuitBreaker,
        };
        let breaker = RuleCircuitBreaker::default();
        let id = uuid::Uuid::now_v7();
        let at = |h, m, s| Utc.with_ymd_and_hms(2026, 12, 1, h, m, s).unwrap();
        let storm = |now, hour| breaker.record_paced_storm_at(id, Some(at(hour, 0, 0)), now);
        let count = || breaker.snapshot()[0].consecutive_storms;
        storm(at(12, 58, 56), 13);
        assert_eq!(count(), 1);
        storm(at(12, 59, 56), 13);
        assert_eq!(count(), 1, "same interval");
        // Due at 12:59:57, finished after the full hour.
        storm(at(13, 0, 2), 14);
        assert_eq!(count(), 2);
        storm(at(13, 1, 2), 14);
        assert_eq!(count(), 2);
        assert!(matches!(storm(at(14, 0, 30), 15), BreakerTransition::Tripped { .. }));

        // A clean run in between clears storms and failures, also during a catch-up.
        breaker.resume_rule(id);
        storm(at(15, 0, 1), 16);
        breaker.record_failure_at(id, at(15, 1, 1));
        breaker.record_success_at(id, at(15, 2, 1));
        assert!(breaker.snapshot().is_empty());
    }

    /// A daily rule with a storm in every slice pauses after ten runs. It goes on with one slice
    /// per pause, and at full pace once the storm is over. No minute is skipped.
    #[tokio::test]
    async fn f087_a_rule_that_storms_in_every_slice_is_paused_and_loses_nothing() {
        use chrono::TimeZone;
        use nanosiem_rules::detection::scheduler::calculate_next_run_phased;
        use nanosiem_rules::detection::service::circuit_breaker::{
            BreakerAdmission, BreakerTransition, RuleCircuitBreaker,
        };
        const CRON: &str = "0 9 * * *";
        let breaker = RuleCircuitBreaker::default();
        let first = Utc.with_ymd_and_hms(2026, 12, 2, 9, 0, 0).unwrap();
        let mut covered_to = first - Duration::hours(24);
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "broken_rule", covered_to);
        rule.lookback_minutes = Some(15);
        rule.last_run_at = Some(covered_to);
        let mut now = first;
        let mut trips = Vec::new();
        for run in 1..=200 {
            let admission = super::nano_rule_breaker_check_and_sync(&breaker, &rule, now);
            assert!(!matches!(admission, BreakerAdmission::Skipped { .. }), "run {run}");
            let plan = super::plan_nano_rule_window(&rule, now, 15, 1_440);
            assert!(plan.coverage_gap.is_none(), "run {run}: {:?}", plan.coverage_gap);
            assert!(plan.window_start <= covered_to, "run {run}: minutes were skipped");
            covered_to = plan.window_end;
            rule.last_run_at = Some(covered_to);
            let tick = calculate_next_run_phased(CRON, now, rule.id, 0);
            let found = Ok(if run <= 40 { 100 } else { 0 });
            let transition = super::record_nano_rule_breaker_outcome(
                &breaker, None, &rule, &found, 100, Some(tick), now,
            )
            .await;
            if !plan.behind {
                assert_eq!(trips, (10..=40).collect::<Vec<_>>());
                return;
            }
            let mut next = super::next_run_after(tick, plan.behind, now);
            if let BreakerTransition::Tripped { until, .. } = transition {
                trips.push(run);
                next = next.max(until);
            }
            now = next;
        }
        panic!("the rule never caught up");
    }

    /// The database clock is a second ahead: the rule is claimed just before its pause ends.
    #[test]
    fn f087_the_probe_of_a_rule_that_is_behind_is_not_delayed_by_a_clock_difference() {
        use chrono::TimeZone;
        let until = Utc.with_ymd_and_hms(2026, 12, 2, 9, 30, 0).unwrap();
        let tomorrow = Utc.with_ymd_and_hms(2026, 12, 3, 9, 0, 0).unwrap();
        let mut rule = test_detection_rule(uuid::Uuid::now_v7(), "daily_rule", until);
        rule.lookback_minutes = Some(15);
        let next = |rule: &nanosiem_core::models::DetectionRule, now| {
            super::next_run_after_skip(rule, tomorrow, until, now, 15, 1_440)
        };
        let early = until - Duration::seconds(1);
        rule.last_run_at = Some(until - Duration::hours(20));
        assert_eq!(next(&rule, early), until + Duration::seconds(5));
        // Claimed late: never in the past.
        let late = until + Duration::seconds(30);
        assert_eq!(next(&rule, late), late + Duration::seconds(5));
        // A rule that is not behind keeps its schedule.
        rule.last_run_at = Some(until - Duration::minutes(10));
        assert_eq!(next(&rule, early), tomorrow);
    }

    #[tokio::test]
    async fn a8_4_parked_scheduler_specs_emit_status_and_wait_for_shutdown() {
        use super::{
            park_nanostore_scheduler, record_active_scheduler_status,
            record_parked_scheduler_status, PARKED_HUNT_RECON_SPEC, PARKED_IDENTITY_SYNC_SPEC,
            PARKED_MIGRATION_REFRESH_SPEC,
        };

        // Pre-RC1 #4 and #5 un-parked `tenant_health_exporter` and `custom_enrichment`
        // natively on `nano/spool`; only these 3 ClickHouse-only schedulers remain parked.
        let all_specs = [
            PARKED_HUNT_RECON_SPEC,
            PARKED_IDENTITY_SYNC_SPEC,
            PARKED_MIGRATION_REFRESH_SPEC,
        ];
        for spec in all_specs {
            assert!(!spec.scheduler.is_empty());
            assert!(!spec.reason.is_empty());
            assert!(!spec.nanostore_delegate.is_empty());
            assert_ne!(spec.scheduler, "tenant_health_exporter");
            assert_ne!(spec.scheduler, "custom_enrichment");
            for label in [spec.scheduler, spec.reason, spec.nanostore_delegate] {
                assert!(
                    label.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                    "metric label value '{label}' must be stable snake_case"
                );
            }
            record_parked_scheduler_status(spec, "test-node");
        }
        record_active_scheduler_status("tenant_health_exporter", "nanostore");
        record_active_scheduler_status("custom_enrichment", "nanostore");

        // Verify the 3 parked schedulers remain alive (do not trip supervisors) until shutdown.
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let handles = [
            park_nanostore_scheduler(PARKED_HUNT_RECON_SPEC, "test-node", shutdown.clone()),
            park_nanostore_scheduler(PARKED_IDENTITY_SYNC_SPEC, "test-node", shutdown.clone()),
            park_nanostore_scheduler(PARKED_MIGRATION_REFRESH_SPEC, "test-node", shutdown.clone()),
        ];

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        for h in &handles {
            assert!(
                !h.is_finished(),
                "parked scheduler handle must stay alive until shutdown cancellation"
            );
        }

        shutdown.cancel();
        for h in handles {
            tokio::time::timeout(std::time::Duration::from_secs(2), h)
                .await
                .expect("parked scheduler must exit promptly on shutdown")
                .expect("parked scheduler must exit without panic");
        }
    }
}

/// Check per-rule circuit breaker admission for `start_nano_ocsf_detection_scheduler`,
/// honoring cross-process admin resets when `detection_rules.updated_at` advances past
/// the local breaker's `last_tripped_at` (NAN-6099).
pub(crate) fn nano_rule_breaker_check_and_sync(
    rule_breaker: &nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker,
    rule: &nanosiem_core::models::DetectionRule,
    now: chrono::DateTime<chrono::Utc>,
) -> nanosiem_rules::detection::service::circuit_breaker::BreakerAdmission {
    if rule_breaker.tracked_len() > 0 {
        let should_clear = rule_breaker
            .snapshot_at(now)
            .into_iter()
            .find(|entry| entry.rule_id == rule.id)
            .is_some_and(|entry| {
                entry.is_soft_paused
                    && entry
                        .last_tripped_at
                        .is_some_and(|tripped_at| rule.updated_at > tripped_at)
            });
        if should_clear {
            tracing::info!(
                audit_event = nanosiem_rules::detection::service::circuit_breaker::AUDIT_RULE_BREAKER_RESUMED,
                rule_id = %rule.id,
                rule_name = %rule.name,
                updated_at = %rule.updated_at,
                "Clearing local nanostore rule circuit breaker after external admin reset"
            );
            let _ = rule_breaker.resume_rule(rule.id);
        }
    }
    rule_breaker.check_admission_at(rule.id, now)
}

/// Record one nanostore scheduled detection rule outcome into [`RuleCircuitBreaker`]
/// and emit matching metrics, audit logs, and deduped `SystemHealth` events (NAN-6099).
pub(crate) async fn record_nano_rule_breaker_outcome(
    rule_breaker: &nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker,
    health_repo: Option<&nanosiem_core::system_health::SystemHealthRepository>,
    rule: &nanosiem_core::models::DetectionRule,
    eval_result: &Result<usize, String>,
    storm_threshold: usize,
    next_tick: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> nanosiem_rules::detection::service::circuit_breaker::BreakerTransition {
    use nanosiem_rules::detection::service::circuit_breaker::{
        build_rule_breaker_health_event, rule_breaker_health_dedup_key, BreakerTransition,
        AUDIT_RULE_BREAKER_RECOVERED, AUDIT_RULE_BREAKER_TRIPPED,
    };

    let (transition, detail): (BreakerTransition, Option<String>) = match eval_result {
        Err(err_msg) => (
            rule_breaker.record_failure_at(rule.id, now),
            Some(err_msg.clone()),
        ),
        Ok(alert_count) if *alert_count >= storm_threshold.max(1) => (
            rule_breaker.record_paced_storm_at(rule.id, next_tick, now),
            Some(format!(
                "alert storm: {alert_count} alerts in single tick (cap {})",
                storm_threshold.max(1)
            )),
        ),
        Ok(_) => (rule_breaker.record_success_at(rule.id, now), None),
    };

    match &transition {
        BreakerTransition::Tripped {
            until,
            reason,
            consecutive_failures,
            consecutive_storms,
            re_tripped,
        } => {
            metrics::counter!(
                "nanosiem_detection_circuit_breaker_trips_total",
                "reason" => reason.as_str()
            )
            .increment(1);
            tracing::warn!(
                audit_event = AUDIT_RULE_BREAKER_TRIPPED,
                actor = "detection_circuit_breaker",
                automatic = true,
                rule_id = %rule.id,
                rule_name = %rule.name,
                reason = reason.as_str(),
                paused_until = %until,
                consecutive_failures = *consecutive_failures,
                consecutive_storms = *consecutive_storms,
                re_tripped = *re_tripped,
                detail = detail.as_deref().unwrap_or(""),
                "Nanostore detection rule circuit breaker tripped into SoftPaused"
            );
            if let Some(repo) = health_repo {
                let event = build_rule_breaker_health_event(
                    rule.id,
                    &rule.name,
                    *reason,
                    *until,
                    *consecutive_failures,
                    *consecutive_storms,
                    detail.as_deref(),
                );
                if let Err(err) = repo.publish(&event).await {
                    tracing::warn!(
                        rule_id = %rule.id,
                        error = %err,
                        "Failed to publish SystemHealth event for tripped nanostore rule breaker"
                    );
                }
            }
        }
        BreakerTransition::AutoRecovered { previous_reason } => {
            metrics::counter!(
                "nanosiem_detection_circuit_breaker_recoveries_total",
                "mode" => "auto"
            )
            .increment(1);
            tracing::info!(
                audit_event = AUDIT_RULE_BREAKER_RECOVERED,
                actor = "detection_circuit_breaker",
                automatic = true,
                rule_id = %rule.id,
                rule_name = %rule.name,
                previous_reason = previous_reason.as_str(),
                "Nanostore detection rule circuit breaker auto-recovered after clean half-open probe"
            );
            if let Some(repo) = health_repo {
                let dedup_key = rule_breaker_health_dedup_key(rule.id);
                if let Err(err) = repo.resolve_by_dedup_key(&dedup_key).await {
                    tracing::warn!(
                        rule_id = %rule.id,
                        dedup_key = %dedup_key,
                        error = %err,
                        "Failed to resolve SystemHealth event on nanostore rule breaker auto-recovery"
                    );
                }
            }
        }
        BreakerTransition::Unchanged => {}
    }

    transition
}

#[cfg(test)]
#[path = "schedulers_marketplace_tests.rs"]
mod marketplace_delay_tests;

#[cfg(test)]
mod r3_13_source_timezone_tests {
    use super::build_source_timezone_map;

    #[test]
    fn r3_13_source_timezone_map_folds_case_skips_blanks_and_drops_conflicts() {
        let rows = vec![
            ("Acme_FW".to_string(), "America/New_York".to_string()),
            ("acme_fw".to_string(), " America/New_York ".to_string()),
            ("syslog_a".to_string(), "UTC".to_string()),
            ("split".to_string(), "Europe/Paris".to_string()),
            ("split".to_string(), "Asia/Tokyo".to_string()),
            ("".to_string(), "UTC".to_string()),
            ("blank_tz".to_string(), "  ".to_string()),
        ];
        let (map, conflicts) = build_source_timezone_map(&rows);
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(map["acme_fw"], "America/New_York");
        assert_eq!(map["syslog_a"], "UTC");
        assert!(!map.contains_key("split"));
        assert_eq!(conflicts, vec!["split: Asia/Tokyo, Europe/Paris".to_string()]);
    }

    #[test]
    fn fp4_compacted_segments_are_excluded_from_late_arrival_backcheck_storms() {
        use super::is_compacted_segment_for_backcheck;
        assert!(!is_compacted_segment_for_backcheck("seg_ingest-0_01ABC", 1));
        assert!(is_compacted_segment_for_backcheck("l2_01ABC", 1));
        assert!(is_compacted_segment_for_backcheck("l3_01ABC", 1));
        assert!(is_compacted_segment_for_backcheck("seg_any_01ABC", 2));
        assert!(is_compacted_segment_for_backcheck("compacted_01ABC", 1));
    }

    #[test]
    fn d30_15_backcheck_watermarks_ignore_last_tick_ms_and_coalesce_heartbeat() {
        use super::{
            should_persist_tier1_backcheck_heartbeat, ScheduledBackcheckState,
            TIER1_BACKCHECK_HEARTBEAT_PERSIST_INTERVAL_MS,
        };

        let mut a = ScheduledBackcheckState::from_seen(["seg-1".to_string()].into_iter().collect());
        a.last_tick_ms = Some(1_000_000);
        let mut b = a.clone();
        b.last_tick_ms = Some(1_015_000);

        // `last_tick_ms` advancing on a quiet 15s tick must NOT dirty full watermark persistence.
        assert_ne!(a, b);
        assert!(a.watermarks_equal(&b));

        // Adding or removing a segment MUST mark watermarks dirty.
        b.seen_segment_ids.insert("seg-2".to_string());
        assert!(!a.watermarks_equal(&b));

        // Heartbeat coalescing: write on None, skip within 5m, write at >= 5m.
        assert!(should_persist_tier1_backcheck_heartbeat(None, 1_000_000));
        assert!(!should_persist_tier1_backcheck_heartbeat(
            Some(1_000_000),
            1_000_000 + 15_000
        ));
        assert!(!should_persist_tier1_backcheck_heartbeat(
            Some(1_000_000),
            1_000_000 + TIER1_BACKCHECK_HEARTBEAT_PERSIST_INTERVAL_MS - 1
        ));
        assert!(should_persist_tier1_backcheck_heartbeat(
            Some(1_000_000),
            1_000_000 + TIER1_BACKCHECK_HEARTBEAT_PERSIST_INTERVAL_MS
        ));
    }

    #[test]
    fn d30_15_backcheck_prunes_segments_older_than_72h_lookback_horizon() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner,
        };
        use serde_json::json;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let now_ms: i64 = 1_780_000_000_000;
        let old_90d_ts = now_ms - 90 * 24 * 3_600_000;
        let recent_2h_ts = now_ms - 2 * 3_600_000;
        let stid = deterministic_source_type_id("okta");

        let make_rec = |ts: i64, seq: u64| {
            let payload = json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "type_uid": 300201,
                "severity_id": 1,
                "status_id": 1,
                "time": ts,
                "metadata": { "version": "1.10.0" }
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, stid, seq),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "okta".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        for (seg_id, ts, seq) in [
            ("seg_old_90d", old_90d_ts, 1),
            ("seg_recent_2h", recent_2h_ts, 2),
        ] {
            let file = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.path().join(&file),
                vec![make_rec(ts, seq)],
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file, "l0"), None)
                .unwrap();
        }

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());
        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());

        // Seed state with the old 90d segment to prove it gets actively pruned out of watermarks.
        let mut prev = super::ScheduledBackcheckState::default();
        prev.seen_segment_ids.insert("seg_old_90d".to_string());

        let (next, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &[],
            &prev,
            &cfg,
            now_ms,
        )
        .unwrap();
        assert!(
            !next.seen_segment_ids.contains("seg_old_90d"),
            "segments older than 72h horizon MUST be pruned from backcheck watermarks"
        );
        assert!(
            next.seen_segment_ids.contains("seg_recent_2h"),
            "recent segment within 72h horizon must remain tracked"
        );

        let horizon_cutoff = now_ms - 72 * 3_600_000;
        let seeded_ids =
            super::collect_live_segment_ids_for_backcheck_within_horizon(&nano, horizon_cutoff);
        assert!(!seeded_ids.contains("seg_old_90d"));
        assert!(seeded_ids.contains("seg_recent_2h"));
    }

    #[test]
    fn d30_16_pg_hygiene_rules_are_bounded_and_config_clamps_safely() {
        use super::{active_pg_hygiene_rules, PgHygieneConfig, PG_HYGIENE_RULES};
        use std::collections::HashSet;

        assert_eq!(PG_HYGIENE_RULES.len(), 18);
        let rules: Vec<_> = active_pg_hygiene_rules().collect();
        #[cfg(feature = "enterprise")]
        assert_eq!(rules.len(), 21);
        #[cfg(not(feature = "enterprise"))]
        assert_eq!(rules.len(), 18);

        let mut tables = HashSet::new();
        for rule in rules {
            assert!(
                tables.insert(rule.table_name),
                "duplicate PG hygiene rule for {}",
                rule.table_name
            );
            assert!(
                rule.delete_sql.contains("WHERE ctid IN (SELECT ctid FROM")
                    && rule.delete_sql.contains("LIMIT $1"),
                "hygiene rule for {} must use bounded ctid LIMIT $1 delete",
                rule.table_name
            );
        }
        assert!(tables.contains("nanostore_findings_delivery_receipts"));
        assert!(tables.contains("nanostore_alert_hook_outbox"));
        assert!(
            !tables.contains("nanostore_findings_outbox"),
            "NEW-P1-04: hygiene must prune nanostore_findings_delivery_receipts, never nanostore_findings_outbox"
        );
        for required in [
            "sessions",
            "api_keys",
            "user_recent_activity",
            "shared_searches",
            "detection_matched_events",
            "detection_matches",
            "detection_finding_emissions",
            "detection_rule_metrics",
            "webhook_delivery_log",
            "system_health_outbox",
            "detection_coverage_gaps",
            "detection_skipped_events",
            "leader_lease_history",
        ] {
            assert!(tables.contains(required), "missing hygiene rule for {required}");
        }
        for enterprise_table in ["ai_failures", "custom_enrichment_runs", "playbook_runs"] {
            #[cfg(feature = "enterprise")]
            assert!(
                tables.contains(enterprise_table),
                "missing enterprise hygiene rule for {enterprise_table}"
            );
            #[cfg(not(feature = "enterprise"))]
            assert!(
                !tables.contains(enterprise_table),
                "open-core hygiene rules must not reference enterprise table {enterprise_table}"
            );
        }

        let defaults = PgHygieneConfig::from_env_lookup(|_| None);
        assert_eq!(defaults.interval_secs, 3600);
        assert_eq!(defaults.retention_days, 90);
        assert_eq!(defaults.api_key_grace_days, 30);
        assert_eq!(defaults.batch_limit, 5000);

        let clamped = PgHygieneConfig::from_env_lookup(|k| match k {
            "PG_HYGIENE_RETENTION_DAYS" => Some("2".to_string()),
            "PG_HYGIENE_INTERVAL_SECS" => Some("5".to_string()),
            "PG_HYGIENE_BATCH_LIMIT" => Some("999999".to_string()),
            _ => None,
        });
        assert_eq!(clamped.retention_days, 7);
        assert_eq!(clamped.api_key_grace_days, 7);
        assert_eq!(clamped.interval_secs, 60);
        assert_eq!(clamped.batch_limit, 50_000);
    }

    #[test]
    fn d30_17_multivm_object_store_mode_detector_gates_local_fifo_eviction() {
        use super::is_multivm_object_store_mode_from;

        assert!(!is_multivm_object_store_mode_from(|_| None));
        // Single-VM with cold-tier archival only (no NANO_CATALOG_URL) still keeps local FIFO guard.
        assert!(!is_multivm_object_store_mode_from(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("s3".to_string()),
            _ => None,
        }));
        assert!(is_multivm_object_store_mode_from(|k| match k {
            "NANO_CATALOG_URL" => Some("postgres://u:p@pg:5432/nanosiem".to_string()),
            _ => None,
        }));
        assert!(is_multivm_object_store_mode_from(|k| match k {
            "NANO_OCSF_OBJECT_STORE_URI" => Some("gs://my-bucket/prefix".to_string()),
            _ => None,
        }));
        assert!(is_multivm_object_store_mode_from(|k| match k {
            "NANO_OBJECT_STORE_BACKEND" => Some("gcs".to_string()),
            _ => None,
        }));
        assert!(!is_multivm_object_store_mode_from(|k| match k {
            "NANO_OBJECT_STORE_BACKEND" => Some("local".to_string()),
            _ => None,
        }));
    }

    #[tokio::test]
    async fn rc16_scheduler_metric_monitor_eval_does_not_truncate_at_100_series() {
        use nano_spool::storage::otel_store::{OtelMetricPoint, OtelStore};
        use nanosiem_core::observability::{MetricMonitor, MonitorComparator};
        use serde_json::Map;

        let dir = std::env::temp_dir().join(format!("nano_rc16_sched_mon_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = OtelStore::open_under_data_dir(&dir).unwrap();
        let now = chrono::Utc::now();
        let ts_ms = now.timestamp_millis() - 5_000;

        let mut pts = Vec::new();
        for idx in 0..125usize {
            let mut attrs = Map::new();
            attrs.insert("host".into(), serde_json::json!(format!("srv-{idx:03}")));
            pts.push(OtelMetricPoint {
                tenant_id: "default".to_string(),
                metric_name: "system.mem.pct".to_string(),
                metric_type: "gauge".to_string(),
                unit: "1".to_string(),
                timestamp_ms: ts_ms,
                value_f64: 0.91,
                count: 1,
                sum: 0.91,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: "api".to_string(),
                host_name: Some(format!("srv-{idx:03}")),
                attributes: attrs,
                resource_attributes: Map::new(),
            });
        }
        store.append_metrics(pts).unwrap();
        drop(store);

        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let monitor = MetricMonitor {
            id: uuid::Uuid::now_v7(),
            name: "high-mem".to_string(),
            metric_name: "system.mem.pct".to_string(),
            service_name: Some("api".to_string()),
            agg: "avg".to_string(),
            group_by: Some("host".to_string()),
            filters: vec![],
            comparator: MonitorComparator::Gt,
            threshold: 0.85,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        let results = super::evaluate_metric_monitor_nano_for_tenant(&nano, &monitor, now, "default")
            .await
            .expect("lifecycle eval succeeds");
        assert_eq!(
            results.len(),
            125,
            "scheduler must receive ALL 125 series, not a 100-row UI preview sample"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rc16_emit_nano_synthetic_probe_event_detects_non_2xx_rejections() {
        use axum::{http::StatusCode, routing::post, Router};
        use nanosiem_core::observability::SyntheticCheck;

        let now = chrono::Utc::now();
        let check = SyntheticCheck {
            id: uuid::Uuid::now_v7(),
            name: "checkout-health".to_string(),
            check_type: "http".to_string(),
            target_url: "https://example.com/health".to_string(),
            interval_secs: 60,
            expected_status: 200,
            timeout_secs: 10,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let client = reqwest::Client::new();

        // 1. Server returns 401 Unauthorized -> MUST return Err instead of silently swallowing!
        let reject_app = Router::new().route(
            "/ingest",
            post(|| async { (StatusCode::UNAUTHORIZED, "bad ingest token") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reject_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, reject_app).await;
        });

        let res = super::emit_nano_synthetic_probe_event(
            &client,
            &format!("http://{addr}"),
            Some("tok"),
            Some("int"),
            &check,
            200,
            true,
            14.2,
            "",
            now.timestamp_millis(),
        )
        .await;
        let err = res.expect_err("non-2xx ingest rejection must be surfaced as error");
        assert!(err.contains("401") && err.contains("bad ingest token"), "got {err}");
        reject_srv.abort();

        // 2. Server returns 200 OK -> returns Ok(())
        let ok_app = Router::new().route("/ingest", post(|| async { StatusCode::OK }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, ok_app).await;
        });

        let ok = super::emit_nano_synthetic_probe_event(
            &client,
            &format!("http://{addr}"),
            Some("tok"),
            Some("int"),
            &check,
            200,
            true,
            14.2,
            "",
            now.timestamp_millis(),
        )
        .await;
        assert!(ok.is_ok(), "200 OK ingest must succeed: {ok:?}");
        ok_srv.abort();
    }

    #[test]
    fn wave2_p0_1_evaluate_scheduled_log_rules_shared_with_windows_honors_batch_plan_window_end() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};

        let dir = std::env::temp_dir().join(format!("nano_wave2_p0_1_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = chrono::Utc::now();
        let last_run = now - chrono::Duration::hours(6);

        let mut rule = DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Catchup Lagging Rule".to_string(),
            description: None,
            query: "class_uid=3002 status_id=2 | stats count by actor.user.name".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec!["tenant:acme".to_string()],
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: last_run - chrono::Duration::hours(1),
            updated_at: last_run,
            last_run_at: Some(last_run),
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(15),
            dataset: Some("logs".to_string()),
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let plan = super::plan_nano_rule_window(&rule, now, 15, 720);
        assert!(
            plan.window_end < now - chrono::Duration::hours(4),
            "6h outage must slice catch-up window_end far before now: {plan:?}"
        );

        let stid = deterministic_source_type_id("windows_security");
        let mk = |ts_ms: i64, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts_ms, 3002, stid, seq),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_security".to_string(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "class_uid": 3002,
                "status_id": 2,
                "actor": { "user": { "name": "alice" } },
            }),
            matched_rule_ids: Vec::new(),
        };

        let ws_ms = plan.window_start.timestamp_millis();
        let we_ms = plan.window_end.timestamp_millis();
        // 2 events inside the planned 20m slice + 4 events AFTER plan.window_end (before `now`).
        let recs = vec![
            mk(ws_ms + 60_000, 1),
            mk(ws_ms + 120_000, 2),
            mk(we_ms + 600_000, 3),
            mk(we_ms + 1_200_000, 4),
            mk(we_ms + 1_800_000, 5),
            mk(we_ms + 2_400_000, 6),
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("p0_1_slice.seg"),
            recs,
            WriterConfig {
                segment_id: "p0_1_slice".to_string(),
                tenant_id: "acme".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "p0_1_slice.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let mut planned = std::collections::HashMap::new();
        planned.insert(rule.id.to_string(), (ws_ms, we_ms));
        let mut wms = std::collections::HashMap::new();
        wms.insert(rule.id.to_string(), last_run.timestamp_millis());

        let mut spec = super::detection_rule_to_nano_spec_with_suppression(&rule, 15, "default", 300);
        spec.threshold = 3;
        let rep = super::evaluate_scheduled_log_rules_shared_with_windows(
            &nano,
            std::slice::from_ref(&spec),
            now.timestamp_millis(),
            &planned,
            &wms,
            43_200,
        )
        .unwrap();
        assert!(rep.errors.is_empty(), "errors: {:?}", rep.errors);
        assert!(
            rep.alerts.is_empty(),
            "events past batch_plan.window_end must NOT trigger threshold=3 in a 2-event slice: {:?}",
            rep.alerts
        );

        spec.threshold = 2;
        rule.tags.push("extra".to_string());
        let rep2 = super::evaluate_scheduled_log_rules_shared_with_windows(
            &nano,
            std::slice::from_ref(&spec),
            now.timestamp_millis(),
            &planned,
            &wms,
            43_200,
        )
        .unwrap();
        assert_eq!(rep2.alerts.len(), 1);
        assert_eq!(rep2.alerts[0].match_count, 2);
        assert_eq!(rep2.alerts[0].window_end_ms, we_ms);
        assert_eq!(rep2.alerts[0].tenant_id.as_deref(), Some("acme"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave2_p0_4_daily_usage_deduplicates_hot_cold_segments_and_excludes_platform_internal() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::live_store::{
            ColdSegmentRef, ColdTierManifestState, LiveStoreSnapshot, LiveStoreStats,
        };
        use nano_spool::storage::object_store::ColdTierProvider;
        use nano_spool::types::OcsfVersion;
        use nanosiem_search::nano_ocsf::backend::{NanoMetadataSnapshot, NanoSegmentMetaSummary};
        use std::collections::BTreeMap;

        let ts_day = chrono::NaiveDate::from_ymd_opt(2026, 12, 5)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp_millis();

        let st_win = deterministic_source_type_id("windows_security");
        let st_fw = deterministic_source_type_id("firewall");
        let st_audit = deterministic_source_type_id("audit");
        let st_synth = deterministic_source_type_id("synthetics");
        let st_okta = deterministic_source_type_id("okta");

        let mk_hot = |id: &str,
                      class_uid: u32,
                      rows: u64,
                      wire: u64,
                      names: Vec<(u16, &str)>,
                      counts: Vec<(u16, u64)>| NanoSegmentMetaSummary {
            segment_id: id.to_string(),
            tenant_id: "default".to_string(),
            tenant_ids: vec!["default".to_string()],
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: ts_day,
            max_event_time_ms: ts_day + 10_000,
            row_count: rows,
            bytes: wire / 2,
            raw_wire_bytes: wire,
            source_type_ids: names.iter().map(|(k, _)| *k).collect(),
            source_type_names: names.into_iter().map(|(k, v)| (k, v.to_string())).collect(),
            source_type_counts: counts.into_iter().collect(),
            is_cold: false,
            compaction_level: 1,
            created_at_ms: ts_day + 10_000,
        };

        let mk_cold = |id: &str, class_uid: u32, rows: u64, wire: u64, st_id: u16, st_name: &str| {
            let mut names = BTreeMap::new();
            names.insert(st_id, st_name.to_string());
            let mut counts = BTreeMap::new();
            counts.insert(st_id, rows);
            ColdSegmentRef {
                segment_id: id.to_string(),
                object_key: format!("cold/{id}.parquet"),
                object_uri: format!("file:///cold/{id}.parquet"),
                provider: ColdTierProvider::Local,
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: ts_day,
                max_event_time_ms: ts_day + 10_000,
                row_count: rows,
                raw_wire_bytes: wire,
                bytes: wire / 2,
                source_type_ids: vec![st_id],
                source_type_names: names,
                source_type_counts: counts,
                tenant_ids: vec!["default".to_string()],
                sha256: "0".repeat(64),
                tiered_at_ms: ts_day + 20_000,
                trailer_sha256: None,
            }
        };

        let snap = NanoMetadataSnapshot {
            generation: 1,
            hot_segments: vec![
                // Customer hot segment (also mirrored in cold_segments -> MUST count 1x!)
                mk_hot(
                    "seg-shared",
                    3002,
                    100,
                    10_000,
                    vec![(st_win, "windows_security")],
                    vec![(st_win, 100)],
                ),
                // Platform internal class_uid=2004 findings -> MUST exclude!
                mk_hot(
                    "seg-findings",
                    2004,
                    1_000,
                    90_000,
                    vec![(st_win, "windows_security")],
                    vec![(st_win, 1_000)],
                ),
                // Platform internal audit -> MUST exclude!
                mk_hot(
                    "seg-audit",
                    6003,
                    500,
                    50_000,
                    vec![(st_audit, "audit")],
                    vec![(st_audit, 500)],
                ),
                // Platform internal synthetics -> MUST exclude!
                mk_hot(
                    "seg-synth",
                    4002,
                    300,
                    30_000,
                    vec![(st_synth, "synthetics")],
                    vec![(st_synth, 300)],
                ),
                // Mixed compacted segment (80 okta + 20 audit) -> MUST bill ONLY 80 rows & 8_000 bytes!
                mk_hot(
                    "seg-mixed",
                    3002,
                    100,
                    10_000,
                    vec![(st_okta, "okta"), (st_audit, "audit")],
                    vec![(st_okta, 80), (st_audit, 20)],
                ),
            ],
            cold_segments: vec![
                // Duplicate of `seg-shared` tiered before hot eviction -> MUST be deduplicated!
                mk_cold("seg-shared", 3002, 100, 10_000, st_win, "windows_security"),
                // Distinct cold-only customer segment -> MUST be counted once!
                mk_cold("seg-cold-only", 4001, 50, 5_000, st_fw, "firewall"),
                // Cold-only platform findings -> MUST exclude!
                mk_cold("seg-cold-2004", 2004, 400, 40_000, st_win, "windows_security"),
            ],
            stats: LiveStoreStats::default(),
            total_rows: 0,
            live_metadata_snapshot: std::sync::Arc::new(LiveStoreSnapshot {
                generation: 1,
                segments: Vec::new(),
                cold_segments: Vec::new(),
                cold_tier: ColdTierManifestState::default(),
                stats: LiveStoreStats::default(),
                prevalence: None,
                prevalence_index: None,
                entity_directory: None,
                total_rows: 0,
                committed_flush_ids: std::sync::Arc::new(std::collections::HashSet::new()),
            }),
        };

        let entries = super::collect_usage_segment_entries_from_snapshot(&snap);
        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 5).unwrap();
        let totals = super::aggregate_nano_daily_usage_entries(entries, day, day);
        assert_eq!(totals.len(), 1);
        assert_eq!(
            totals[0].events, 230,
            "expected 100 (shared once) + 80 (mixed customer share) + 50 (cold-only) = 230"
        );
        assert_eq!(
            totals[0].bytes, 23_000,
            "expected 10_000 + 8_000 + 5_000 = 23_000 bytes"
        );
    }

    #[test]
    fn collect_usage_segment_entries_preserves_distinct_tenant_ids_across_hot_and_cold() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::live_store::{
            ColdSegmentRef, ColdTierManifestState, LiveStoreSnapshot, LiveStoreStats,
        };
        use nano_spool::storage::object_store::ColdTierProvider;
        use nano_spool::types::OcsfVersion;
        use nanosiem_search::nano_ocsf::backend::{NanoMetadataSnapshot, NanoSegmentMetaSummary};
        use std::collections::BTreeMap;

        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let ts = day
            .and_hms_opt(10, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        let st_win = deterministic_source_type_id("windows_security");

        let mk_hot = |id: &str, tenant: &str, rows: u64, wire: u64| NanoSegmentMetaSummary {
            segment_id: id.to_string(),
            tenant_id: tenant.to_string(),
            tenant_ids: vec![tenant.to_string()],
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: ts,
            max_event_time_ms: ts + 5_000,
            row_count: rows,
            bytes: wire / 2,
            raw_wire_bytes: wire,
            source_type_ids: vec![st_win],
            source_type_names: BTreeMap::from([(st_win, "windows_security".to_string())]),
            source_type_counts: BTreeMap::from([(st_win, rows)]),
            is_cold: false,
            compaction_level: 1,
            created_at_ms: ts + 5_000,
        };
        let mk_cold = |id: &str, tenant: &str, rows: u64, wire: u64| ColdSegmentRef {
            segment_id: id.to_string(),
            object_key: format!("cold/{id}.parquet"),
            object_uri: format!("file:///cold/{id}.parquet"),
            provider: ColdTierProvider::Local,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: ts,
            max_event_time_ms: ts + 5_000,
            row_count: rows,
            raw_wire_bytes: wire,
            bytes: wire / 2,
            source_type_ids: vec![st_win],
            source_type_names: BTreeMap::from([(st_win, "windows_security".to_string())]),
            source_type_counts: BTreeMap::from([(st_win, rows)]),
            tenant_ids: vec![tenant.to_string()],
            sha256: "1".repeat(64),
            tiered_at_ms: ts + 10_000,
            trailer_sha256: None,
        };

        let snap = NanoMetadataSnapshot {
            generation: 2,
            hot_segments: vec![
                mk_hot("seg-acme-hot", "tenant-acme", 120, 12_000),
                mk_hot("seg-globex-hot", "tenant-globex", 45, 4_500),
            ],
            cold_segments: vec![
                mk_cold("seg-acme-cold", "tenant-acme", 80, 8_000),
                mk_cold("seg-globex-cold", "tenant-globex", 55, 5_500),
            ],
            stats: LiveStoreStats::default(),
            total_rows: 300,
            live_metadata_snapshot: std::sync::Arc::new(LiveStoreSnapshot {
                generation: 2,
                segments: Vec::new(),
                cold_segments: Vec::new(),
                cold_tier: ColdTierManifestState::default(),
                stats: LiveStoreStats::default(),
                prevalence: None,
                prevalence_index: None,
                entity_directory: None,
                total_rows: 300,
                committed_flush_ids: std::sync::Arc::new(std::collections::HashSet::new()),
            }),
        };

        let entries = super::collect_usage_segment_entries_from_snapshot(&snap);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries.iter().filter(|e| e.tenant_id == "tenant-acme").count(),
            2
        );
        assert_eq!(
            entries.iter().filter(|e| e.tenant_id == "tenant-globex").count(),
            2
        );

        let by_tenant = super::aggregate_nano_daily_usage_entries_by_tenant(entries, day, day);
        assert_eq!(by_tenant.len(), 2);
        assert_eq!(by_tenant["tenant-acme"][0].events, 200);
        assert_eq!(by_tenant["tenant-acme"][0].bytes, 20_000);
        assert_eq!(by_tenant["tenant-globex"][0].events, 100);
        assert_eq!(by_tenant["tenant-globex"][0].bytes, 10_000);
    }

    #[cfg(feature = "enterprise")]
    #[tokio::test]
    async fn wave2_p1_9_shared_tuning_cache_clone_shares_state_across_schedulers() {
        use nanosiem_rules::tuning::{RuleConfig, TuningCache};

        let app_cache = TuningCache::new();
        let scheduler_cache = app_cache.clone();
        let rule_id = uuid::Uuid::now_v7();

        app_cache
            .set_rule_config(RuleConfig {
                rule_id,
                auto_tuning_enabled: true,
                auto_tuning_min_confidence: 0.85,
                auto_tuning_critical: false,
                auto_tuning_disabled_until: None,
            })
            .await;
        assert!(
            scheduler_cache.get_rule_config(rule_id).await.is_some(),
            "scheduler must see entries populated in the shared AppState tuning_cache"
        );
        scheduler_cache.invalidate_rule_config(rule_id).await;
        assert!(app_cache.get_rule_config(rule_id).await.is_none());
        assert_eq!(app_cache.get_stats().await.total_entries, 0);
    }

    #[tokio::test]
    async fn wave2_p1_10_tier0_rules_sync_coordinator_serializes_coalesces_and_holds_rev_on_error()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let coord = Arc::new(super::Tier0RulesSyncCoordinator::default());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let exec_count = Arc::new(AtomicUsize::new(0));

        // 1. Two overlapping syncs for revisions 1 and 2 serialize strictly (max_in_flight == 1)
        //    and coalesce when rev 1 already observed rev 2 before starting!
        let rev1 = coord.bump_requested_revision();
        let rev2 = coord.bump_requested_revision();
        assert_eq!(rev1, 1);
        assert_eq!(rev2, 2);

        let c1 = Arc::clone(&coord);
        let inf1 = Arc::clone(&in_flight);
        let max1 = Arc::clone(&max_in_flight);
        let cnt1 = Arc::clone(&exec_count);
        let t1 = tokio::spawn(async move {
            c1.sync_to_revision(rev1, || async move {
                let cur = inf1.fetch_add(1, Ordering::SeqCst) + 1;
                max1.fetch_max(cur, Ordering::SeqCst);
                cnt1.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                inf1.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })
            .await
        });

        let c2 = Arc::clone(&coord);
        let inf2 = Arc::clone(&in_flight);
        let max2 = Arc::clone(&max_in_flight);
        let cnt2 = Arc::clone(&exec_count);
        let t2 = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            c2.sync_to_revision(rev2, || async move {
                let cur = inf2.fetch_add(1, Ordering::SeqCst) + 1;
                max2.fetch_max(cur, Ordering::SeqCst);
                cnt2.fetch_add(1, Ordering::SeqCst);
                inf2.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })
            .await
        });

        t1.await.unwrap().expect("first sync succeeds");
        t2.await.unwrap().expect("second coalesced sync succeeds");
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1, "syncs must never overlap");
        assert_eq!(exec_count.load(Ordering::SeqCst), 1, "rev2 should coalesce into rev1");
        assert_eq!(coord.synced_revision(), 2);

        // 2. Partial/node failure MUST return Err and hold `synced_revision()` at 2 so callers
        //    never mark rules `synced` falsely, and a retry for rev 3 runs cleanly.
        let rev3 = coord.bump_requested_revision();
        assert_eq!(rev3, 3);
        let err = coord
            .sync_to_revision(rev3, || async { Err("node-2 returned HTTP 503".to_string()) })
            .await
            .expect_err("node failure must propagate as Err");
        assert!(err.contains("503"));
        assert_eq!(coord.synced_revision(), 2, "failed sync must NOT advance synced_revision");

        coord
            .sync_to_revision(rev3, || async { Ok(()) })
            .await
            .expect("retry after node recovery succeeds");
        assert_eq!(coord.synced_revision(), 3);
    }

    #[test]
    fn wave2_p1_11_and_p2_15_tier1_specs_honor_tenant_tag_and_exclude_replay_pre_scan() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};

        let now = chrono::Utc::now();
        let mut rule = DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "RT Rule".to_string(),
            description: None,
            query: "class_uid=3002 status_id=2".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: None,
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec!["TENANT=acme".to_string()],
            ai_generated: false,
            realtime_enabled: true,
            detection_mode: DetectionMode::RealTime,
            materialized_view_name: None,
            risk_score: Some(50),
            risk_entity_field: Some("actor.user.name".to_string()),
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: now,
            updated_at: now,
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(15),
            dataset: Some("logs".to_string()),
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::PerEvent,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        // P1 #11: `tenant=` / `tenant:` tag honored symmetrically with Tier-0; untagged falls back.
        let spec = super::detection_rule_to_nano_spec_with_suppression(&rule, 15, "default", 300);
        assert_eq!(spec.tenant_id.as_deref(), Some("acme"));
        assert_eq!(spec.alert_mode, AlertMode::PerEvent);
        assert_eq!(spec.risk_entity_field.as_deref(), Some("actor.user.name"));
        // The suppression bucket groups events, so only a grouped rule has one.
        assert_eq!(spec.dedup_bucket_secs, None);
        rule.alert_mode = AlertMode::Grouped;
        let grouped =
            super::detection_rule_to_nano_spec_with_suppression(&rule, 15, "default", 300);
        assert_eq!(grouped.dedup_bucket_secs, Some(300));
        rule.alert_mode = AlertMode::PerEvent;

        rule.tags.clear();
        let untagged_spec =
            super::detection_rule_to_nano_spec_with_suppression(&rule, 15, "prod-default", 300);
        assert_eq!(untagged_spec.tenant_id.as_deref(), Some("prod-default"));

        // P2 #15: Pre-scan replay filter excludes `_nano_replay="true"` rows BEFORE aggregation/threshold!
        let dir = std::env::temp_dir().join(format!("nano_wave2_p2_15_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let stid = deterministic_source_type_id("windows_security");
        let ts_ms = now.timestamp_millis() - 30_000;
        let mk = |seq: u64, is_replay: bool| {
            let mut payload = serde_json::json!({
                "class_uid": 3002,
                "status_id": 2,
                "actor": { "user": { "name": "alice" } },
            });
            if is_replay {
                payload["unmapped"] = serde_json::json!({ "_nano_replay": "true" });
            }
            OcsfRecord {
                id: mint_uuidv8(ts_ms + seq as i64, 3002, stid, seq),
                event_time_ms: ts_ms + seq as i64,
                ingest_time_ms: ts_ms + seq as i64 + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "windows_security".to_string(),
                wire_bytes: 128,
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("p2_15.seg"),
            vec![mk(1, false), mk(2, true), mk(3, true), mk(4, true)],
            WriterConfig {
                segment_id: "p2_15".to_string(),
                tenant_id: "prod-default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "p2_15.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let mut rt_spec = super::detection_rule_to_nano_spec_with_suppression(
            &rule,
            15,
            "prod-default",
            300,
        );
        rt_spec.alert_mode = AlertMode::Grouped;
        rt_spec.threshold = 2; // 1 live + 3 replay -> MUST NOT fire when replay excluded pre-scan!
        rt_spec.npl_query = super::append_exclude_nano_replay_filter(&rt_spec.npl_query);

        let rep = super::evaluate_realtime_gap_catchup_shared(
            &nano,
            std::slice::from_ref(&rt_spec),
            now.timestamp_millis() - 120_000,
            now.timestamp_millis(),
            3_600,
        )
        .unwrap();
        assert!(rep.errors.is_empty(), "errors: {:?}", rep.errors);
        assert!(
            rep.alerts.is_empty(),
            "replay rows must be excluded pre-scan so 1 live + 3 replay does not cross threshold=2: {:?}",
            rep.alerts
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn realtime_gap_catchup_dedups_tier0_matched_ids_and_tags_backcheck() {
        use nanosiem_search::nano_ocsf::detections::NanoDetectionAlert;
        use std::collections::{HashMap, HashSet};

        let mk_alert = |rule_id: &str, ids: &[&str], match_count: u64| NanoDetectionAlert {
            rule_id: rule_id.to_string(),
            rule_name: "gcp_iam".to_string(),
            tenant_id: Some("default".to_string()),
            severity: "high".to_string(),
            entity_key: "managed-provisioner".to_string(),
            match_count,
            window_start_ms: 1_700_000_000_000,
            window_end_ms: 1_700_000_900_000,
            window_bucket_start_ms: 1_700_000_000_000,
            dedup_hash: "h".to_string(),
            is_late_arrival_backcheck: true,
            matched_rows: ids
                .iter()
                .map(|id| serde_json::json!({ "_id": id, "class_uid": 6003 }))
                .collect(),
            scan_truncated: false,
        };

        let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
        seen.insert(
            "r1".to_string(),
            ["e1", "e2", "e3", "e4", "e5", "e6"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        seen.insert(
            "r2".to_string(),
            ["a1", "a2"].into_iter().map(String::from).collect(),
        );
        seen.insert(
            "r3".to_string(),
            ["c1", "c2"].into_iter().map(String::from).collect(),
        );

        let alerts = vec![
            // 1. All 6 events already caught by Tier-0 -> must be dropped completely.
            mk_alert("r1", &["e1", "e2", "e3", "e4", "e5", "e6"], 6),
            // 2. 2 of 4 already caught -> only the 2 missed events survive with match_count=2.
            mk_alert("r2", &["a1", "a2", "a3", "a4"], 4),
            // 3. Sample-capped burst (match_count=500, only 2 sample rows) -> must NOT drop.
            mk_alert("r3", &["c1", "c2"], 500),
            // 4. Aggregated alert without `_id`s -> preserved intact.
            NanoDetectionAlert {
                matched_rows: vec![serde_json::json!({ "count": 10 })],
                ..mk_alert("r1", &[], 10)
            },
        ];

        let out = super::dedup_realtime_catchup_alerts_against_seen_ids(alerts, &seen);
        assert_eq!(out.len(), 3, "fully Tier-0-covered r1 alert must be dropped");

        assert_eq!(out[0].rule_id, "r2");
        assert_eq!(out[0].match_count, 2);
        assert_eq!(out[0].matched_rows.len(), 2);
        assert!(out[0].is_late_arrival_backcheck);
        let kept_ids: Vec<&str> = out[0]
            .matched_rows
            .iter()
            .filter_map(|r| r.get("_id").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(kept_ids, vec!["a3", "a4"]);

        assert_eq!(out[1].rule_id, "r3");
        assert_eq!(out[1].match_count, 498);
        assert!(out[1].matched_rows.is_empty());

        assert_eq!(out[2].rule_id, "r1");
        assert_eq!(out[2].match_count, 10);
        assert_eq!(out[2].matched_rows.len(), 1);
    }

    #[test]
    fn astra_p1_06_decide_realtime_gap_reconciliation_handles_clamped_horizon_and_non_horizon_gaps() {
        use super::{decide_realtime_gap_reconciliation, GapReconcileDecision};
        use nanosiem_search::nano_ocsf::detections::{DetectionTickReport, RuleCoverageGap};

        let hour_ms = 3_600_000i64;
        let gap_start = 1_700_000_000_000i64;
        let sweep_end_25h = gap_start + 25 * hour_ms;
        let horizon_floor = gap_start + hour_ms;

        // 1. Clean sweep with no coverage gaps -> FullClear.
        let clean = DetectionTickReport::default();
        assert_eq!(
            decide_realtime_gap_reconciliation(gap_start, sweep_end_25h, &clean, 0),
            GapReconcileDecision::FullClear {
                scanned_from_ms: gap_start,
                scanned_to_ms: sweep_end_25h,
            }
        );

        // 2. 25h outage clamped to 24h (`catchup_horizon_exceeded`) -> MUST narrow uncovered
        //    [gap_start, horizon_floor] prefix instead of clearing the whole gap!
        let mut clamped = DetectionTickReport::default();
        clamped.coverage_gaps.push(RuleCoverageGap {
            rule_id: "r1".to_string(),
            rule_name: "RT Rule 1".to_string(),
            window_start_ms: gap_start,
            window_end_ms: horizon_floor,
            reason: "catchup_horizon_exceeded:86400s".to_string(),
        });
        assert_eq!(
            decide_realtime_gap_reconciliation(gap_start, sweep_end_25h, &clamped, 0),
            GapReconcileDecision::NarrowUncoveredPrefix {
                scanned_from_ms: horizon_floor,
                scanned_to_ms: sweep_end_25h,
            }
        );

        // 3. Non-horizon coverage gap (e.g. circuit breaker soft pause) -> RetainUnchanged!
        let mut breaker_gap = clamped.clone();
        breaker_gap.coverage_gaps.push(RuleCoverageGap {
            rule_id: "r2".to_string(),
            rule_name: "RT Rule 2".to_string(),
            window_start_ms: horizon_floor,
            window_end_ms: sweep_end_25h,
            reason: "circuit_breaker:consecutive_failures: soft-paused".to_string(),
        });
        assert_eq!(
            decide_realtime_gap_reconciliation(gap_start, sweep_end_25h, &breaker_gap, 0),
            GapReconcileDecision::RetainUnchanged
        );

        // 4. Truncated or failed alert persistence -> RetainUnchanged!
        assert_eq!(
            decide_realtime_gap_reconciliation(gap_start, sweep_end_25h, &clean, 1),
            GapReconcileDecision::RetainUnchanged
        );
        let mut trunc = DetectionTickReport::default();
        trunc.scan_cap_truncated_rules.push("r1".to_string());
        assert_eq!(
            decide_realtime_gap_reconciliation(gap_start, sweep_end_25h, &trunc, 0),
            GapReconcileDecision::RetainUnchanged
        );
    }

    #[tokio::test]
    async fn astra_p0_09_gdpr_job_scrubs_pg_tier0_signals_and_findings_outbox_before_done() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("sched").await else {
            return;
        };
        let url = test_db.url.clone();
        use axum::{routing::post, Json, Router};
        use nanosiem_core::gdpr::nanostore_jobs;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();

        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs")
            .execute(&pool)
            .await;
        nanostore_jobs::ensure_jobs_table(&pool).await.unwrap();
        let _ = nanostore_jobs::ensure_tenant_generations_table(&pool)
            .await
            .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS gdpr_erasure_tombstones (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_identifier TEXT NOT NULL DEFAULT '',
                subject_type TEXT NOT NULL DEFAULT 'email',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_outbox")
            .execute(&pool)
            .await;
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                dedup_key TEXT,
                alert_id UUID,
                delivered_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_findings_delivery_receipts (
                dedup_key TEXT PRIMARY KEY,
                alert_id UUID,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let _ = sqlx::query("DELETE FROM nanostore_gdpr_erase_jobs").execute(&pool).await;
        let _ = sqlx::query("DELETE FROM gdpr_erasure_tombstones").execute(&pool).await;
        let _ = sqlx::query("DELETE FROM nanostore_tier0_signals").execute(&pool).await;
        let _ = sqlx::query("DELETE FROM nanostore_findings_delivery_receipts").execute(&pool).await;

        let subject = "erased.user@acme.example";
        let request_id = uuid::Uuid::now_v7();
        let tenant = "acme";
        let past_ms = chrono::Utc::now().timestamp_millis() - 5_000;

        // Seed matching + non-matching rows in BOTH `nanostore_tier0_signals` AND `nanostore_findings_outbox`.
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, payload_json) VALUES \
             ('n1', $1), ('n1', $2)",
        )
        .bind(serde_json::json!({
            "tenant_id": tenant,
            "ingest_time_ms": past_ms,
            "matched_event": { "user": { "email_addr": subject } }
        }))
        .bind(serde_json::json!({
            "tenant_id": tenant,
            "ingest_time_ms": past_ms,
            "matched_event": { "user": { "email_addr": "innocent@acme.example" } }
        }))
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) VALUES \
             ($1, $2, 'alert:erased-1'), ($1, $3, 'alert:clean-1')",
        )
        .bind(tenant)
        .bind(serde_json::json!({
            "class_uid": 2004,
            "time": past_ms,
            "evidences": [{ "user": { "email_addr": subject } }]
        }))
        .bind(serde_json::json!({
            "class_uid": 2004,
            "time": past_ms,
            "evidences": [{ "user": { "email_addr": "innocent@acme.example" } }]
        }))
        .execute(&pool)
        .await
        .unwrap();

        // Seed tombstone + enqueue GDPR erasure job (`drop_matching_rows`).
        sqlx::query(
            "INSERT INTO gdpr_erasure_tombstones (id, request_id, tenant_id, subject_identifier, subject_type) VALUES ($1, $2, $3, $4, 'email')",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(request_id)
        .bind(tenant)
        .bind(subject)
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        nanostore_jobs::enqueue_in_tx(&mut tx, request_id, tenant, subject, "drop_matching_rows")
            .await
            .unwrap();
        tx.commit().await.unwrap();

        // 1. P0-09: Mock nanostore node OMITTING `otel_native_verified_clean` must FAIL CLOSED!
        let app_no_otel = Router::new().route(
            "/internal/storage/gdpr/erase",
            post(|| async {
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({ "complete": true, "rows_dropped": 1 })),
                )
            }),
        );
        let l_no_otel = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_no_otel = format!("http://{}", l_no_otel.local_addr().unwrap());
        let srv_no_otel = tokio::spawn(async move {
            let _ = axum::serve(l_no_otel, app_no_otel).await;
        });
        let client = reqwest::Client::new();
        let done_without_otel = super::run_nanostore_gdpr_jobs_once(
            &pool,
            &client,
            &[base_no_otel],
            Some("tok"),
            Some("admin-tok"),
        )
        .await;
        assert_eq!(
            done_without_otel, 0,
            "P0-09: omitting otel_native_verified_clean must NOT mark GDPR job done"
        );
        srv_no_otel.abort();
        sqlx::query("UPDATE nanostore_gdpr_erase_jobs SET next_attempt_at = NOW(), attempts = 0")
            .execute(&pool)
            .await
            .unwrap();

        // 2. Mock nanostore coordinator endpoint returning explicit `otel_native_verified_clean: true`.
        let app = Router::new().route(
            "/internal/storage/gdpr/erase",
            post(|| async {
                (
                    axum::http::StatusCode::OK,
                    Json(serde_json::json!({
                        "complete": true,
                        "otel_native_verified_clean": true,
                        "rows_dropped": 1
                    })),
                )
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });

        let done = super::run_nanostore_gdpr_jobs_once(
            &pool,
            &client,
            &[base],
            Some("tok"),
            Some("admin-tok"),
        )
        .await;
        assert_eq!(done, 1, "GDPR job must complete once all stores including otel_native verified clean");

        // Verify receipt records all required completed_stores.
        let (status, result): (String, serde_json::Value) = sqlx::query_as(
            "SELECT status, result FROM nanostore_gdpr_erase_jobs WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "done");
        assert!(
            nanostore_jobs::receipt_covers_required_stores(&result),
            "receipt must cover all required stores including otel_native: {result}"
        );
        for store in ["pg_tier0_signals", "pg_findings_outbox", "pg_forged_parsers"] {
            assert_eq!(result["store_checks"][store]["unclear_matches"], 0, "{store}: {result}");
        }
        assert!(
            result["tenant_erasure_generation"].as_i64().unwrap_or(0) >= 2,
            "enqueue + worker must bump tenant GDPR erasure generation: {result}"
        );

        // Verify matching queued Tier-0 signal was deleted and innocent signal preserved.
        let remaining_sigs: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT payload_json FROM nanostore_tier0_signals")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining_sigs.len(), 1);
        assert!(!remaining_sigs[0].to_string().contains(subject));

        // NEW-P1-04: Verify `nanostore_findings_outbox` holds ONLY undelivered pending rows (ZERO
        // `{}` placeholders visible to rc.16/rc.17!) while the erased key is recorded in
        // `nanostore_findings_delivery_receipts`!
        let all_outbox_rows: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT finding FROM nanostore_findings_outbox")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(all_outbox_rows.len(), 1, "rc.17 SELECT must see ONLY pending innocent row");
        assert!(!all_outbox_rows[0].to_string().contains(subject));

        let receipt_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_findings_delivery_receipts WHERE dedup_key = 'alert:erased-1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(receipt_count, 1, "erased dedup_key must be recorded in delivery receipts");

        srv.abort();
    }

    /// P1-06 residual: PG hygiene (`run_pg_hygiene_pass`) MUST NEVER delete >24h queued Tier-0 gap
    /// markers (`is_gap_marker = TRUE`) or flood-breaker throttle warning signals from
    /// `nanostore_tier0_signals`, AND whenever >24h normal expired signals ARE pruned, it MUST
    /// atomically upsert an open gap into `nanostore_tier0_reconcile_gaps` in the same transaction!
    #[tokio::test]
    async fn astra_r3_p1_06_pg_hygiene_preserves_old_gap_markers_and_records_gap_for_expired_signals()
    {
        // 1. Static SQL audit on `PG_HYGIENE_RULES` (always runs even without PG!).
        let tier0_rule = super::PG_HYGIENE_RULES
            .iter()
            .find(|r| r.table_name == "nanostore_tier0_signals")
            .expect("nanostore_tier0_signals hygiene rule must exist");
        assert!(
            tier0_rule.delete_sql.contains("is_gap_marker = FALSE"),
            "P1-06: nanostore_tier0_signals hygiene SQL must exclude is_gap_marker = TRUE: {}",
            tier0_rule.delete_sql
        );
        assert!(
            tier0_rule
                .delete_sql
                .contains("__tier0_flood_breaker_warning__")
                // NAN-6320 f213: a flag inside the event must not keep its row forever.
                && !tier0_rule
                    .delete_sql
                    .contains("_nano_tier0_throttle_warning"),
            "P1-06: nanostore_tier0_signals hygiene SQL must exclude flood-breaker warning rows by rule_uid only: {}",
            tier0_rule.delete_sql
        );

        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("sched").await else {
            return;
        };
        let url = test_db.url.clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();

        for stmt in [
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                gap_end_ms BIGINT,
                reason TEXT NOT NULL,
                generation BIGINT NOT NULL DEFAULT 1,
                head_fence_required BOOLEAN NOT NULL DEFAULT FALSE,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // Seed 4 rows:
        // (1) 48h-old `is_gap_marker = TRUE` -> MUST SURVIVE!
        // (2) 48h-old flood-breaker warning (`__tier0_flood_breaker_warning__`) -> MUST SURVIVE!
        // (3) 48h-old expired normal signal -> MUST BE PRUNED + record gap!
        // (4) 1h-old fresh normal signal -> MUST SURVIVE!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, ring_seq, is_gap_marker, payload_json, created_at) VALUES \
             ('n1', 1, TRUE,  '{\"rule_uid\":\"gap\"}', NOW() - INTERVAL '48 hours'), \
             ('n1', 2, FALSE, '{\"rule_uid\":\"__tier0_flood_breaker_warning__\",\"matched_event\":{\"_nano_tier0_throttle_warning\":\"true\"}}', NOW() - INTERVAL '48 hours'), \
             ('n1', 3, FALSE, '{\"rule_uid\":\"normal-old\",\"matched_event\":{\"_nano_tier0_throttle_warning\":\"true\"}}', NOW() - INTERVAL '48 hours'), \
             ('n1', 4, FALSE, '{\"rule_uid\":\"normal-fresh\"}', NOW() - INTERVAL '1 hour')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let deleted = super::prune_expired_tier0_signals_batch_with_gap_handoff(&pool, 100, 30)
            .await
            .unwrap();
        assert_eq!(
            deleted, 1,
            "P1-06: ONLY the single 48h-old normal signal should be deleted"
        );

        let surviving_seqs: Vec<i64> = sqlx::query_scalar(
            "SELECT ring_seq FROM nanostore_tier0_signals ORDER BY ring_seq ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            surviving_seqs,
            vec![1, 2, 4],
            "P1-06: 48h-old gap marker (1), 48h-old throttle warning (2), and fresh signal (4) MUST survive!"
        );

        let (gap_reason, gap_reconciled): (String, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as(
                "SELECT reason, reconciled_at FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
            )
            .fetch_one(&pool)
            .await
            .expect("P1-06: pruning expired normal signals MUST atomically record a reconciliation gap");
        assert!(
            gap_reason.contains("tier0_pg_queue_hygiene_expired"),
            "unexpected gap reason: {gap_reason}"
        );
        assert!(gap_reconciled.is_none());
    }

    #[test]
    fn nanostore_detection_batch_size_and_poll_defaults_prevent_20_per_min_choke() {
        use nanosiem_search::nano_ocsf::PressureState;

        // Dynamic idle sizing opens up with RAM/CPUs while staying strictly bounded under load/pressure.
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                10,
                2_048,
                4,
                PressureState::Normal,
                true
            ),
            50
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                4_096,
                8,
                PressureState::Normal,
                true
            ),
            75
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                8_192,
                8,
                PressureState::Normal,
                true
            ),
            120
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                16_384,
                16,
                PressureState::Normal,
                true
            ),
            150
        );
        // Active interactive traffic backs off to baseline; Warm/Hot pressure shrinks cleanly.
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                16_384,
                16,
                PressureState::Normal,
                false
            ),
            50
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                16_384,
                16,
                PressureState::Warm,
                true
            ),
            30
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                None,
                50,
                16_384,
                16,
                PressureState::Hot,
                true
            ),
            15
        );

        // Explicit env precedence: NANO_OCSF_DETECTION_BATCH_SIZE > NRT_CLAIM_BATCH_SIZE > dynamic.
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                Some("80"),
                Some("12"),
                50,
                4_096,
                8,
                PressureState::Hot,
                false
            ),
            80
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                None,
                Some("25"),
                50,
                4_096,
                8,
                PressureState::Normal,
                true
            ),
            25
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                Some("999"),
                None,
                50,
                4_096,
                8,
                PressureState::Normal,
                true
            ),
            200
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                Some("0"),
                Some("30"),
                50,
                4_096,
                8,
                PressureState::Normal,
                true
            ),
            30
        );
        assert_eq!(
            super::resolve_dynamic_nanostore_batch_size(
                Some("abc"),
                Some("0"),
                50,
                4_096,
                8,
                PressureState::Normal,
                true
            ),
            75
        );

        // Dynamic heavy chunk sizing scales cleanly with RAM/CPU/idle/pressure.
        assert_eq!(
            super::resolve_dynamic_heavy_chunk_size(4_096, 8, PressureState::Normal, true),
            8
        );
        assert_eq!(
            super::resolve_dynamic_heavy_chunk_size(4_096, 8, PressureState::Normal, false),
            6
        );
        assert_eq!(
            super::resolve_dynamic_heavy_chunk_size(16_384, 16, PressureState::Normal, true),
            16
        );
        assert_eq!(
            super::resolve_dynamic_heavy_chunk_size(4_096, 8, PressureState::Warm, true),
            4
        );
        assert_eq!(
            super::resolve_dynamic_heavy_chunk_size(4_096, 8, PressureState::Hot, true),
            2
        );

        // Poll cadence defaults to 5s while still honoring explicit overrides.
        assert_eq!(
            super::poll_interval_secs(None, super::DEFAULT_NANOSTORE_DETECTION_POLL_SECS),
            5
        );
        assert_eq!(
            super::poll_interval_secs(Some("2"), super::DEFAULT_NANOSTORE_DETECTION_POLL_SECS),
            2
        );

        // Phase jitter defaults to 0 on nano/spool (ignoring ClickHouse's NRT_PHASE_MAX_SECS=300)
        // so co-due rules coalesce into one shared stripe scan; explicit override is clamped <= 300.
        assert_eq!(super::resolve_nanostore_phase_cap_secs(None), 0);
        assert_eq!(super::resolve_nanostore_phase_cap_secs(Some("30")), 30);
        assert_eq!(super::resolve_nanostore_phase_cap_secs(Some("999")), 300);
        assert_eq!(super::resolve_nanostore_phase_cap_secs(Some("bad")), 0);
    }

    #[test]
    fn nanostore_drain_continues_only_on_full_batch_within_bounds() {
        use std::time::Duration;
        let budget = Duration::from_secs(30);

        // Partial batch -> queue is empty; stop draining immediately.
        assert!(!super::should_continue_nanostore_drain(
            49,
            50,
            1,
            8,
            Duration::from_secs(1),
            budget
        ));
        assert!(!super::should_continue_nanostore_drain(
            0,
            50,
            1,
            8,
            Duration::from_secs(0),
            budget
        ));

        // Full batch within both batch-count and wall-clock budgets -> keep draining.
        assert!(super::should_continue_nanostore_drain(
            50,
            50,
            1,
            8,
            Duration::from_secs(2),
            budget
        ));

        // Stop once max_drain_batches or max_drain_duration is reached so Step 2 is never starved.
        assert!(!super::should_continue_nanostore_drain(
            50,
            50,
            8,
            8,
            Duration::from_secs(2),
            budget
        ));
        assert!(!super::should_continue_nanostore_drain(
            50,
            50,
            2,
            8,
            Duration::from_secs(30),
            budget
        ));
    }

    #[tokio::test]
    async fn wave2_decoupled_backcheck_scheduler_exits_promptly_on_shutdown() {
        use std::sync::Arc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let signal_processor = Arc::new(
            nanosiem_search::nano_ocsf::signals::NanoSignalProcessor::new(
                dead_pg.clone(),
                nanosiem_search::nano_ocsf::signals::NanoSignalProcessorConfig::default(),
            ),
        );
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let handle = super::spawn_nano_ocsf_backcheck_scheduler(
            dead_pg,
            nano,
            signal_processor,
            "test-node-w2".to_string(),
            nanosiem_core::leader::LeaderFence::disabled(),
            shutdown.clone(),
            nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig::default(),
            Duration::from_secs(1), // floor enforces >= 15s, must not block shutdown
            15,
            3600,
            900,
        );

        tokio::time::sleep(Duration::from_millis(40)).await;
        shutdown.cancel();

        tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("decoupled backcheck scheduler must exit promptly on shutdown")
            .expect("decoupled backcheck scheduler task should not panic");
    }

    #[tokio::test]
    async fn wave2_batch_claim_release_and_runtime_sync_contracts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        assert_eq!(super::NANOSTORE_DATASET_RULE_CONCURRENCY, 4);
        assert_eq!(super::NANOSTORE_CLAIM_RELEASE_CONCURRENCY, 8);
        assert_eq!(super::NANOSTORE_OBS_EVAL_CONCURRENCY, 4);
        assert_eq!(super::NANOSTORE_RUNTIME_SYNC_BATCH_LIMIT, 500);
        assert_eq!(super::DEFAULT_NANOSTORE_BACKCHECK_INTERVAL_SECS, 15);
        assert_eq!(super::NANO_WATCHDOG_PROBE_CONCURRENCY, 16);
        assert_eq!(super::resolve_nanostore_dataset_rule_concurrency(1), 1);
        assert_eq!(super::resolve_nanostore_dataset_rule_concurrency(10), 2);
        assert_eq!(super::resolve_nanostore_dataset_rule_concurrency(20), 4);
        assert_eq!(super::resolve_nanostore_dataset_rule_concurrency(25), 4);
        assert_eq!(super::resolve_nanostore_dataset_rule_concurrency(100), 4);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(1), 1);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(8), 2);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(20), 5);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(25), 6);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(32), 8);
        assert_eq!(super::resolve_nanostore_claim_release_concurrency(100), 8);
        assert_eq!(super::resolve_nanostore_obs_concurrency(1), 1);
        assert_eq!(super::resolve_nanostore_obs_concurrency(10), 2);
        assert_eq!(super::resolve_nanostore_obs_concurrency(20), 4);
        assert_eq!(super::resolve_nanostore_obs_concurrency(25), 4);
        assert_eq!(super::resolve_nanostore_obs_concurrency(100), 4);
        // Combined steady budget on 20-conn Compose and 25-conn Helm leaves headroom for API/leader.
        for pool_max in [20u32, 25u32] {
            let dataset = super::resolve_nanostore_dataset_rule_concurrency(pool_max);
            let obs_shared = super::resolve_nanostore_obs_concurrency(pool_max);
            let claim_rel = super::resolve_nanostore_claim_release_concurrency(pool_max);
            assert!(
                dataset + obs_shared + claim_rel <= (pool_max as usize) - 4,
                "pool_max={pool_max}: dataset({dataset}) + obs({obs_shared}) + release({claim_rel}) must leave headroom"
            );
        }

        // Empty batch release must be a zero-RTT no-op even against an unreachable pool.
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let rule_repo = nanosiem_core::db::repository::DetectionRuleRepository::new(dead_pg.clone());
        let rule_breaker =
            nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker::default();
        let health_repo =
            nanosiem_core::system_health::SystemHealthRepository::new(dead_pg.clone());

        super::release_nanostore_completed_rules(
            &rule_repo,
            &rule_breaker,
            &health_repo,
            "test-node-w2",
            0,
            100,
            dead_pg.options().get_max_connections(),
            Vec::new(),
        )
        .await;
        super::release_nanostore_breaker_skipped_rules(
            &rule_repo,
            "test-node-w2",
            0,
            15,
            1_440,
            dead_pg.options().get_max_connections(),
            Vec::new(),
        )
        .await;

        // Batch runtime sync reconciler MUST NOT fire Tier-0 sync when claim fails.
        let sync_calls = Arc::new(AtomicUsize::new(0));
        let sync_calls_c = Arc::clone(&sync_calls);
        let err = super::reconcile_nanostore_runtime_sync_batch_with(
            &dead_pg,
            "test-node-w2",
            super::NANOSTORE_RUNTIME_SYNC_BATCH_LIMIT,
            move || async move {
                sync_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert!(err.is_err());
        assert_eq!(
            sync_calls.load(Ordering::SeqCst),
            0,
            "Tier-0 sync broadcast must not execute when batch claim fails"
        );
    }

    #[tokio::test]
    async fn wave2_watchdog_probes_run_concurrently_without_hol_blocking() {
        use axum::{http::HeaderMap, http::StatusCode, routing::get, Router};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let saw_metrics_token = Arc::new(AtomicBool::new(false));
        let saw_metrics_token_c = Arc::clone(&saw_metrics_token);

        // Node 0: slow (350ms on BOTH /health and /metrics) -> sequential would take >=700ms!
        // Returns 500 on /health so we also verify deterministic endpoint-index ordering even
        // though Node 2 fails ~345ms earlier.
        let app0 = Router::new()
            .route(
                "/health",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    StatusCode::INTERNAL_SERVER_ERROR
                }),
            )
            .route(
                "/metrics",
                get(move |headers: HeaderMap| {
                    let saw = Arc::clone(&saw_metrics_token_c);
                    async move {
                        if headers
                            .get(crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER)
                            .and_then(|v| v.to_str().ok())
                            == Some("tok-w2")
                        {
                            saw.store(true, Ordering::SeqCst);
                        }
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        StatusCode::OK
                    }
                }),
            );
        // Node 1: fast healthy.
        let app1 = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route("/metrics", get(|| async { StatusCode::OK }));
        // Node 2: healthy /health, failing /metrics (503).
        let app2 = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/metrics",
                get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            );

        let spawn = |app: Router| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), handle)
        };

        let (ep0, h0) = spawn(app0).await;
        let (ep1, h1) = spawn(app1).await;
        let (ep2, h2) = spawn(app2).await;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let endpoints = vec![ep0.clone(), ep1.clone(), ep2.clone()];

        let start = Instant::now();
        let failures =
            super::probe_nanostore_ingest_endpoints(&client, &endpoints, Some("tok-w2")).await;
        let elapsed = start.elapsed();

        assert!(
            saw_metrics_token.load(Ordering::SeqCst),
            "watchdog /metrics probe must pass X-Nano-Internal-Token"
        );
        assert_eq!(
            failures.len(),
            2,
            "expected deterministic [node0 /health, node2 /metrics] failures: {failures:?}"
        );
        assert!(
            failures[0].contains(&format!("{ep0}/health")) && failures[0].contains("500"),
            "slow node 0 failure must still sort first: {}",
            failures[0]
        );
        assert!(
            failures[1].contains(&format!("{ep2}/metrics")) && failures[1].contains("503"),
            "fast node 2 failure must sort second: {}",
            failures[1]
        );
        assert!(
            elapsed < Duration::from_millis(650),
            "concurrent watchdog probes should complete in ~350ms, not sequential >=700ms (took {elapsed:?})"
        );

        h0.abort();
        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn wave2_backcheck_and_rt_gap_fail_closed_when_not_leader() {
        use std::collections::HashMap;
        use std::time::Duration;

        // A pinned LeaderFence against an unreachable PG pool always fails closed (`still_leader == false`).
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let fenced_out = nanosiem_core::leader::LeaderFence::pinned(999_001, 42);
        assert!(
            !fenced_out.still_leader(&dead_pg).await,
            "pinned fence on dead PG must fail closed"
        );

        let signal_processor = nanosiem_search::nano_ocsf::signals::NanoSignalProcessor::new(
            dead_pg.clone(),
            nanosiem_search::nano_ocsf::signals::NanoSignalProcessorConfig::default(),
        );

        // 1. 72h backcheck MUST NOT mutate `leader_backcheck_state` or `backcheck_watermark_dirty`.
        let mut leader_state = super::ScheduledBackcheckState::default();
        let mut updated_state = super::ScheduledBackcheckState::default();
        updated_state.seen_segment_ids.insert("seg-late-1".to_string());
        updated_state.last_tick_ms = Some(1_700_000_000_000);
        let mut dirty = false;
        let mut last_persisted_ms = None;

        let committed_bc = super::commit_late_arrival_backcheck_as_leader(
            &fenced_out,
            &dead_pg,
            &signal_processor,
            &[],
            updated_state,
            &[],
            1,
            &mut leader_state,
            &mut dirty,
            &mut last_persisted_ms,
        )
        .await;
        assert!(
            !committed_bc,
            "lost leadership must fail closed before mutating backcheck watermarks"
        );
        assert!(
            leader_state.seen_segment_ids.is_empty(),
            "seen_segment_ids must NOT advance when still_leader == false"
        );
        assert_eq!(leader_state.last_tick_ms, None);
        assert!(!dirty, "backcheck_watermark_dirty must stay false");

        // 2. RT gap reconciliation MUST NOT clear the pending Tier-0 gap or advance reconcile_ms.
        let gap_start_ms = 1_700_000_000_000i64;
        let now_ms = gap_start_ms + 60_000;
        signal_processor.record_tier0_gap_in_memory(gap_start_ms, "test_outage");
        let gap_snap = signal_processor
            .pending_tier0_gap_state_in_memory()
            .expect("pending gap should be recorded");
        let report = nanosiem_search::nano_ocsf::detections::DetectionTickReport::default();
        let empty_rules: HashMap<String, &nanosiem_core::models::DetectionRule> = HashMap::new();
        let mut last_reconcile_ms = gap_start_ms - 10_000;

        let committed_rt = super::commit_realtime_gap_sweep_as_leader(
            &fenced_out,
            &dead_pg,
            &signal_processor,
            &empty_rules,
            &report,
            Some(&gap_snap),
            "test_outage",
            gap_start_ms,
            now_ms,
            now_ms,
            1,
            &mut last_reconcile_ms,
        )
        .await;
        assert!(
            committed_rt.is_none(),
            "lost leadership must fail closed before clearing Tier-0 reconciliation gap"
        );
        assert_eq!(
            last_reconcile_ms,
            gap_start_ms - 10_000,
            "last_tier0_safety_reconcile_ms must NOT advance"
        );
        assert!(
            signal_processor.pending_tier0_gap_in_memory().is_some(),
            "pending Tier-0 gap must NOT be cleared when still_leader == false"
        );
    }

    #[tokio::test]
    async fn wave2_p1_3_retro_hunt_inflight_guard_prevents_duplicate_claim_and_overflow_release() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};
        use uuid::Uuid;

        assert_eq!(super::resolve_retro_claim_heartbeat_secs(360), 120);
        assert_eq!(super::resolve_retro_claim_heartbeat_secs(90), 30);
        assert_eq!(super::resolve_retro_claim_heartbeat_secs(10), 15);
        assert_eq!(super::resolve_retro_claim_heartbeat_secs(900), 120);

        let in_flight: Arc<Mutex<HashSet<Uuid>>> = Arc::new(Mutex::new(HashSet::new()));
        let rule_a = Uuid::new_v4();
        let rule_b = Uuid::new_v4();
        let max_queued = 2;

        // First claim for rule_a is admitted and recorded in-flight.
        let guard_a = match super::admit_retro_hunt_claim(&in_flight, rule_a, 0, max_queued) {
            super::RetroHuntClaimDecision::Admitted(g) => g,
            _ => panic!("first claim for rule_a must be admitted"),
        };
        assert!(in_flight.lock().unwrap().contains(&rule_a));

        // Re-claiming rule_a while queue has room MUST return AlreadyInFlight (no double-run).
        assert!(matches!(
            super::admit_retro_hunt_claim(&in_flight, rule_a, 1, max_queued),
            super::RetroHuntClaimDecision::AlreadyInFlight
        ));

        // Re-claiming rule_a while queue is FULL MUST STILL return AlreadyInFlight —
        // NEVER Overflow (which would release `claimed_by` on the still-running hunt!).
        assert!(matches!(
            super::admit_retro_hunt_claim(&in_flight, rule_a, max_queued, max_queued),
            super::RetroHuntClaimDecision::AlreadyInFlight
        ));

        // A distinct NOT-in-flight rule_b when queue is full cleanly returns Overflow.
        assert!(matches!(
            super::admit_retro_hunt_claim(&in_flight, rule_b, max_queued, max_queued),
            super::RetroHuntClaimDecision::Overflow
        ));
        assert!(!in_flight.lock().unwrap().contains(&rule_b));

        // Dropping the RAII guard (e.g. task finishes, cancels, or panics) removes rule_a
        // so a future scheduled cycle can run it again.
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _moved_guard = guard_a;
            panic!("simulated task panic");
        }));
        assert!(panic_res.is_err());
        assert!(
            !in_flight.lock().unwrap().contains(&rule_a),
            "RAII guard must remove rule_a on panic/unwind"
        );
        assert!(matches!(
            super::admit_retro_hunt_claim(&in_flight, rule_a, 0, max_queued),
            super::RetroHuntClaimDecision::Admitted(_)
        ));
    }

    #[tokio::test]
    async fn baseline_definitions_push_rejects_stale_ignored_and_does_not_advance_synced_rev() {
        use axum::{routing::put, Json, Router};
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let force_stale = Arc::new(AtomicBool::new(true));
        let force_stale_srv = Arc::clone(&force_stale);
        let app = Router::new().route(
            "/internal/baseline/definitions",
            put(move |Json(body): Json<serde_json::Value>| {
                let stale_flag = Arc::clone(&force_stale_srv);
                async move {
                    let pushed_rev = body["revision"].as_u64().unwrap_or(0);
                    if stale_flag.load(Ordering::Acquire) {
                        Json(serde_json::json!({
                            "revision": 1_735_000_000_000u64,
                            "tenants": 1,
                            "builtin_overrides": 0,
                            "active_definitions": 1,
                            "rejected_definitions": [],
                            "stale_ignored": true
                        }))
                    } else {
                        Json(serde_json::json!({
                            "revision": pushed_rev,
                            "tenants": 1,
                            "builtin_overrides": 0,
                            "active_definitions": 1,
                            "rejected_definitions": [],
                            "stale_ignored": false
                        }))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let endpoint = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let payload = nanosiem_behavior::SpoolBaselineDefinitionsPayload {
            revision: 3,
            tenants: Vec::new(),
        };

        // 1. When spool responds HTTP 200 with `stale_ignored: true`, push MUST return Err
        //    carrying both pushed and spool revisions — NEVER silently treated as success!
        let err = super::push_baseline_definitions_to_endpoint(&client, &endpoint, &payload, None)
            .await
            .expect_err("stale_ignored: true MUST fail push");
        let msg = err.to_string();
        assert!(msg.contains("stale_ignored"), "missing stale_ignored: {msg}");
        assert!(msg.contains("pushed_revision=3"), "missing pushed revision: {msg}");
        assert!(
            msg.contains("spool_revision=1735000000000"),
            "missing spool revision: {msg}"
        );

        // 2. Coordinator MUST NOT advance `synced_rev` when fanout hits `stale_ignored: true`.
        let coord = super::BaselineDefinitionsSyncCoordinator::default();
        let target_rev = coord.bump_requested_revision();
        let (pushed, errors) = coord
            .sync_to_revision(target_rev, |_fallback_rev| {
                let c = client.clone();
                let ep = endpoint.clone();
                let p = payload.clone();
                async move {
                    let outcomes = super::fanout_baseline_definitions_sync(&c, &[ep], &p, None).await;
                    let mut ok_cnt = 0usize;
                    let mut errs = Vec::new();
                    for (e, r) in outcomes {
                        match r {
                            Ok(()) => ok_cnt += 1,
                            Err(err) => errs.push(format!("{e}: {err}")),
                        }
                    }
                    Ok((ok_cnt, errs))
                }
            })
            .await
            .expect("coordinator outer result");
        assert_eq!(pushed, 0, "stale_ignored endpoint must NOT count as pushed");
        assert_eq!(errors.len(), 1);
        assert_eq!(
            coord.synced_revision(),
            0,
            "synced_rev must NOT advance when any endpoint reported stale_ignored"
        );

        // 3. Once spool accepts (`stale_ignored: false`), retry succeeds and advances `synced_rev`.
        force_stale.store(false, Ordering::Release);
        let (pushed2, errors2) = coord
            .sync_to_revision(target_rev, |_fallback_rev| {
                let c = client.clone();
                let ep = endpoint.clone();
                let p = payload.clone();
                async move {
                    let outcomes = super::fanout_baseline_definitions_sync(&c, &[ep], &p, None).await;
                    let mut ok_cnt = 0usize;
                    let mut errs = Vec::new();
                    for (e, r) in outcomes {
                        match r {
                            Ok(()) => ok_cnt += 1,
                            Err(err) => errs.push(format!("{e}: {err}")),
                        }
                    }
                    Ok((ok_cnt, errs))
                }
            })
            .await
            .expect("coordinator retry result");
        assert_eq!(pushed2, 1);
        assert!(errors2.is_empty());
        assert_eq!(coord.synced_revision(), target_rev);
    }

    #[tokio::test]
    async fn nan_6223_scheduled_flush_gap_15s_late_caught_by_both_overlap_and_backcheck_with_zero_duplicates() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, CatalogSegmentRecord, CatalogTier, ColdTierConfig,
            InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore, SegmentCatalog,
            SegmentFormat, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner, WATERMARK_OVERLAP_BUFFER_MS,
        };
        use serde_json::json;
        use std::collections::HashMap;
        use std::sync::Arc;

        assert_eq!(WATERMARK_OVERLAP_BUFFER_MS, 30_000);

        let dir = tempfile::tempdir().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(InMemoryObjectStore::new());
        let nano = Arc::new(
            nanosiem_search::NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        // Pin T to an exact minute boundary (`1m cron / 1m lookback`).
        let t_ms: i64 = 1_767_000_000_000 - (1_767_000_000_000 % 60_000);
        let t_dt = chrono::DateTime::<Utc>::from_timestamp_millis(t_ms).unwrap();
        let event_ts_ms = t_ms - 12_000; // Event occurred 12s before Run 1 (outside old 5s overlap!)
        let seg_commit_ms = t_ms + 15_000; // Segment flushed 15s AFTER Run 1 completed at T!

        let grouped_rule_id = uuid::Uuid::now_v7();
        let mut grouped_rule =
            super::tests::test_detection_rule(grouped_rule_id, "auth_fail_grouped_1m", t_dt);
        grouped_rule.query = "class_uid=3002 status_id=2".to_string();
        grouped_rule.lookback_minutes = Some(1);
        grouped_rule.alert_mode = AlertMode::Grouped;
        grouped_rule.last_run_at = None;

        let perevent_rule_id = uuid::Uuid::now_v7();
        let mut perevent_rule =
            super::tests::test_detection_rule(perevent_rule_id, "auth_fail_perevent_1m", t_dt);
        perevent_rule.query = "class_uid=3002 status_id=2".to_string();
        perevent_rule.lookback_minutes = Some(1);
        perevent_rule.alert_mode = AlertMode::PerEvent;
        perevent_rule.last_run_at = None;

        // --- Run 1 at T: event is still in ingest's flush buffer (segment not committed yet) ---
        let run1_grouped_plan = super::plan_nano_rule_window(&grouped_rule, t_dt, 1, 1440);
        let run1_pe_plan = super::plan_nano_rule_window(&perevent_rule, t_dt, 1, 1440);
        let mut run1_windows = HashMap::new();
        run1_windows.insert(
            grouped_rule_id.to_string(),
            (
                run1_grouped_plan.window_start.timestamp_millis(),
                run1_grouped_plan.window_end.timestamp_millis(),
            ),
        );
        run1_windows.insert(
            perevent_rule_id.to_string(),
            (
                run1_pe_plan.window_start.timestamp_millis(),
                run1_pe_plan.window_end.timestamp_millis(),
            ),
        );
        let run1_specs = vec![
            super::detection_rule_to_nano_spec_with_suppression(&grouped_rule, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(&perevent_rule, 1, "default", 60),
        ];
        let run1_rep = super::evaluate_scheduled_log_rules_shared_with_windows(
            &nano,
            &run1_specs,
            t_ms,
            &run1_windows,
            &HashMap::new(),
            86_400,
        )
        .unwrap();
        assert!(run1_rep.alerts.is_empty(), "Run 1 at T sees 0 alerts before flush");

        // --- At T + 15s: ingest flushes TWO segments AFTER Run 1 completed at T:
        //     (a) `seg_late_15s` at T - 12s (inside 30s overlap -> caught by Run 2, MUST NOT
        //         burn back-check windows or bypass alert_cooldown_minutes per Fable P1-2!)
        //     (b) `seg_late_50s` at T - 35s (beyond 30s overlap -> MUST be caught by 72h back-check!)
        let stid = deterministic_source_type_id("windows_security");
        let rec_15s = OcsfRecord {
            id: mint_uuidv8(event_ts_ms, 3002, stid, 77),
            event_time_ms: event_ts_ms,
            ingest_time_ms: seg_commit_ms,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_security".to_string(),
            wire_bytes: 128,
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "user": { "name": "alice_flush_gap" },
                "src_endpoint": { "ip": "198.51.100.42" },
                "metadata": { "log_source": "windows_security" }
            }),
            matched_rule_ids: Vec::new(),
        };
        let seg_path = dir.path().join("seg_late_15s.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            vec![rec_15s],
            WriterConfig {
                segment_id: "seg_late_15s".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_bytes = std::fs::read(&seg_path).unwrap();
        let seg_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes));
        let obj_key = "segments/seg_late_15s.seg".to_string();
        store.put(&obj_key, &seg_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_late_15s".to_string(),
                node_id: "ing-1".to_string(),
                object_key: obj_key.clone(),
                object_uri: format!("mem://{obj_key}"),
                format: SegmentFormat::Seg,
                sha256: seg_sha,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                source_type_counts: meta.source_type_counts.clone(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: seg_commit_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let event_50s_ms = t_ms - 35_000;
        let rec_50s = OcsfRecord {
            id: mint_uuidv8(event_50s_ms, 3002, stid, 78),
            event_time_ms: event_50s_ms,
            ingest_time_ms: seg_commit_ms,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_security".to_string(),
            wire_bytes: 128,
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "user": { "name": "alice_flush_gap" },
                "src_endpoint": { "ip": "198.51.100.43" },
                "metadata": { "log_source": "windows_security" }
            }),
            matched_rule_ids: Vec::new(),
        };
        let seg50_path = dir.path().join("seg_late_50s.seg");
        let (meta50, _) = write_segment_atomic_with_sidecar(
            &seg50_path,
            vec![rec_50s],
            WriterConfig {
                segment_id: "seg_late_50s".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg50_bytes = std::fs::read(&seg50_path).unwrap();
        let seg50_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg50_bytes));
        let obj50_key = "segments/seg_late_50s.seg".to_string();
        store.put(&obj50_key, &seg50_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_late_50s".to_string(),
                node_id: "ing-1".to_string(),
                object_key: obj50_key.clone(),
                object_uri: format!("mem://{obj50_key}"),
                format: SegmentFormat::Seg,
                sha256: seg50_sha,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta50.min_event_time_ms,
                max_event_time_ms: meta50.max_event_time_ms,
                row_count: meta50.row_count,
                bytes: seg50_bytes.len() as u64,
                raw_wire_bytes: meta50.raw_wire_bytes,
                source_type_ids: meta50.source_type_ids.clone(),
                source_type_names: meta50.source_type_names.clone(),
                source_type_counts: meta50.source_type_counts.clone(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: seg_commit_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // --- In-flight Run 1 race check (T + 16s): rule still claimed with last_run_at = T - 60s ---
        let mut inflight_grouped = grouped_rule.clone();
        inflight_grouped.last_run_at = Some(t_dt - Duration::minutes(1));
        inflight_grouped.claimed_at = Some(t_dt);
        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());
        let inflight_specs = vec![super::detection_rule_to_nano_spec_with_suppression(
            &inflight_grouped,
            1,
            "default",
            60,
        )];
        let (state_inflight, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &inflight_specs,
            &super::ScheduledBackcheckState::default(),
            &cfg,
            t_ms + 16_000,
        )
        .unwrap();
        assert!(
            !state_inflight.seen_segment_ids.contains("seg_late_50s"),
            "in-flight rule claim must prevent premature promotion into seen_segment_ids"
        );
        assert!(
            state_inflight.pending_segment_evaluated.contains_key("seg_late_50s"),
            "deferred segment must be tracked in pending_segment_evaluated for L1->L2 compaction safety"
        );

        // --- Now Run 1 has completed (`last_run_at = T`, `claimed_at = None`) ---
        grouped_rule.last_run_at = Some(t_dt);
        perevent_rule.last_run_at = Some(t_dt);
        grouped_rule.next_run_at = Some(t_dt + Duration::minutes(1));
        perevent_rule.next_run_at = Some(t_dt + Duration::minutes(1));

        // 1. Late-arrival back-check at T + 20s:
        //    - `seg_late_15s` (T - 12s, inside 30s overlap) is handled by Run 2's overlap (NOT
        //      wastefully back-checked), preserving cooldown and the 64-window cap.
        //    - `seg_late_50s` (T - 35s, outside 30s overlap) MUST be caught immediately by
        //      back-check (`b_end < last_run_at`) for BOTH Grouped and PerEvent rules!
        let bc_specs = vec![
            super::detection_rule_to_nano_spec_with_suppression(&grouped_rule, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(&perevent_rule, 1, "default", 60),
        ];
        let (state_after_bc, bc_alerts, bc_wins) =
            super::run_late_arrival_backchecks_for_scheduled_rules(
                &nano,
                &runner,
                &bc_specs,
                &state_inflight,
                &cfg,
                t_ms + 20_000,
            )
            .unwrap();
        assert_eq!(bc_wins, 2, "back-check must evaluate both rules for the missed bucket B0");
        assert!(
            bc_alerts.len() >= 2,
            "back-check must catch 100% of late-flushed events in bucket B0"
        );
        assert!(state_after_bc.seen_segment_ids.contains("seg_late_50s"));
        // `seg_late_15s` (`ev = T - 12s`) is read by Run 2. It is held pending, with 0 wasted
        // back-check windows, until that run is over (NAN-6345).
        assert!(state_after_bc.pending_segment_evaluated.contains_key("seg_late_15s"));
        let (state_after_hold, hold_alerts, hold_wins) =
            super::run_late_arrival_backchecks_for_scheduled_rules(
                &nano,
                &runner,
                &bc_specs,
                &state_after_bc,
                &cfg,
                t_ms + 26_000,
            )
            .unwrap();
        assert_eq!(hold_wins, 0);
        assert!(hold_alerts.is_empty());
        assert!(state_after_hold.pending_segment_evaluated.contains_key("seg_late_15s"));
        let mut after_run2 = bc_specs.clone();
        for spec in &mut after_run2 {
            spec.last_run_at_ms = Some(t_ms + 60_000);
            spec.next_run_at_ms = Some(t_ms + 120_000);
        }
        let (state_after_run2, _, run2_wins) =
            super::run_late_arrival_backchecks_for_scheduled_rules(
                &nano,
                &runner,
                &after_run2,
                &state_after_hold,
                &cfg,
                t_ms + 66_000,
            )
            .unwrap();
        assert_eq!(run2_wins, 0);
        assert!(state_after_run2.seen_segment_ids.contains("seg_late_15s"));
        let bc_grouped = bc_alerts
            .iter()
            .find(|a| a.rule_id == grouped_rule_id.to_string())
            .expect("grouped back-check alert");
        let bc_pe_15s = bc_alerts
            .iter()
            .find(|a| {
                a.rule_id == perevent_rule_id.to_string()
                    && a.matched_rows
                        .first()
                        .and_then(|r| r.pointer("/src_endpoint/ip").or_else(|| r.get("src_endpoint.ip")))
                        .and_then(serde_json::Value::as_str)
                        == Some("198.51.100.42")
            })
            .expect("per-event back-check alert for T-12s event in same bucket B0");
        assert!(bc_grouped.is_late_arrival_backcheck);
        assert!(bc_pe_15s.is_late_arrival_backcheck);

        // 2. Run 2 at T + 60s: `plan_nano_rule_window` overlaps 30s behind T (`[T - 30s .. T + 60s]`)
        //    and independently catches `seg_late_15s` with IDENTICAL dedup_hash (0 duplicate alerts!).
        let t2_dt = t_dt + Duration::minutes(1);
        let t2_ms = t2_dt.timestamp_millis();
        let run2_grouped_plan = super::plan_nano_rule_window(&grouped_rule, t2_dt, 1, 1440);
        let run2_pe_plan = super::plan_nano_rule_window(&perevent_rule, t2_dt, 1, 1440);
        assert_eq!(
            run2_grouped_plan.window_start.timestamp_millis(),
            t_ms - 30_000,
            "Run 2 must overlap 30s behind T"
        );
        let mut run2_windows = HashMap::new();
        run2_windows.insert(
            grouped_rule_id.to_string(),
            (
                run2_grouped_plan.window_start.timestamp_millis(),
                run2_grouped_plan.window_end.timestamp_millis(),
            ),
        );
        run2_windows.insert(
            perevent_rule_id.to_string(),
            (
                run2_pe_plan.window_start.timestamp_millis(),
                run2_pe_plan.window_end.timestamp_millis(),
            ),
        );
        let mut last_runs = HashMap::new();
        last_runs.insert(grouped_rule_id.to_string(), t_ms);
        last_runs.insert(perevent_rule_id.to_string(), t_ms);
        let run2_rep = super::evaluate_scheduled_log_rules_shared_with_windows(
            &nano,
            &bc_specs,
            t2_ms,
            &run2_windows,
            &last_runs,
            86_400,
        )
        .unwrap();
        assert_eq!(
            run2_rep.alerts.len(),
            2,
            "Run 2 (30s overlap) must independently catch 100% of late-flushed events in [T-30s..T+60s]"
        );
        let r2_grouped = run2_rep
            .alerts
            .iter()
            .find(|a| a.rule_id == grouped_rule_id.to_string())
            .expect("Run 2 grouped alert");
        let r2_pe = run2_rep
            .alerts
            .iter()
            .find(|a| a.rule_id == perevent_rule_id.to_string())
            .expect("Run 2 per-event alert");

        assert_eq!(
            r2_grouped.dedup_hash, bc_grouped.dedup_hash,
            "Grouped Run 2 (30s overlap) and back-check MUST emit byte-identical dedup_hash (0 duplicate alerts)"
        );
        assert_eq!(
            r2_pe.dedup_hash, bc_pe_15s.dedup_hash,
            "PerEvent Run 2 (30s overlap) and back-check MUST emit byte-identical dedup_hash (0 duplicate alerts)"
        );
    }

    #[tokio::test]
    async fn nan_6223_late_published_deviation_2099_45s_lag_zero_missed_events_and_zero_duplicates() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, CatalogSegmentRecord, CatalogTier, ColdTierConfig,
            InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore, SegmentCatalog,
            SegmentFormat, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner,
            DEVIATION_WATERMARK_OVERLAP_BUFFER_MS, OCSF_CLASS_DEVIATION,
        };
        use serde_json::json;
        use std::sync::Arc;

        assert_eq!(DEVIATION_WATERMARK_OVERLAP_BUFFER_MS, 90_000);
        assert_eq!(OCSF_CLASS_DEVIATION, 2099);

        let dir = tempfile::tempdir().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(InMemoryObjectStore::new());
        let nano = Arc::new(
            nanosiem_search::NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let t_ms: i64 = 1_767_100_000_000 - (1_767_100_000_000 % 60_000);
        let t_dt = chrono::DateTime::<Utc>::from_timestamp_millis(t_ms).unwrap();
        // Deviation A: 45s publish lag (T - 40s committed at T + 5s) -> caught by Run 2's 90s overlap!
        // Deviation B: 105s publish lag (T - 100s committed at T + 5s, beyond 90s overlap!) ->
        //   caught by 72h late-arrival back-check even when immediately compacted to L2!
        let event_45s_ms = t_ms - 40_000;
        let event_105s_ms = t_ms - 100_000;
        let seg_commit_ms = t_ms + 5_000;

        let dev_rule_id = uuid::Uuid::now_v7();
        let mut dev_rule =
            super::tests::test_detection_rule(dev_rule_id, "behavior_dev_high_1m", t_dt);
        dev_rule.dataset = Some("deviations".to_string());
        // Explicitly mention `class_uid=2099` to also verify Fable P2-2 back-check compilation!
        dev_rule.query = "class_uid=2099 severity_id>=4".to_string();
        dev_rule.lookback_minutes = Some(1);
        dev_rule.alert_mode = AlertMode::Grouped;
        dev_rule.last_run_at = Some(t_dt);

        // BOTH wildcard log rule AND explicit `class_uid=2099` log rule MUST NOT match deviations (P2-2)!
        let log_rule_id = uuid::Uuid::now_v7();
        let mut wildcard_log_rule =
            super::tests::test_detection_rule(log_rule_id, "wildcard_log_rule", t_dt);
        wildcard_log_rule.dataset = Some("logs".to_string());
        wildcard_log_rule.query = "severity_id>=4".to_string();
        wildcard_log_rule.lookback_minutes = Some(1);
        wildcard_log_rule.last_run_at = Some(t_dt);

        let explicit_log_2099_id = uuid::Uuid::now_v7();
        let mut explicit_log_2099_rule =
            super::tests::test_detection_rule(explicit_log_2099_id, "logs_explicit_2099", t_dt);
        explicit_log_2099_rule.dataset = Some("logs".to_string());
        explicit_log_2099_rule.query = "class_uid=2099 severity_id>=4".to_string();
        explicit_log_2099_rule.lookback_minutes = Some(1);
        explicit_log_2099_rule.last_run_at = Some(t_dt);

        let stid = deterministic_source_type_id("nano_behavior");
        let mk_dev_seg = |seg_id: &str, ts_ms: i64, user: &str, rand: u64, level: u8| {
            let rec = OcsfRecord {
                id: mint_uuidv8(ts_ms, 2099, stid, rand),
                event_time_ms: ts_ms,
                ingest_time_ms: seg_commit_ms,
                class_uid: 2099,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "nano_behavior".to_string(),
                wire_bytes: 160,
                payload: json!({
                    "class_uid": 2099,
                    "type_uid": 209901,
                    "severity_id": 4,
                    "time": ts_ms,
                    "actor": { "user": { "name": user } },
                    "device": { "hostname": "srv-prod-09" },
                    "metadata": { "log_source": "nano_behavior" }
                }),
                matched_rule_ids: Vec::new(),
            };
            let seg_path = dir.path().join(format!("{seg_id}.seg"));
            let (meta, _) = write_segment_atomic_with_sidecar(
                &seg_path,
                vec![rec],
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let seg_bytes = std::fs::read(&seg_path).unwrap();
            let seg_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes));
            let obj_key = format!("segments/d=20450/c=2099/{seg_id}.seg");
            store.put(&obj_key, &seg_bytes).unwrap();
            CatalogSegmentRecord {
                segment_id: seg_id.to_string(),
                node_id: "compactor-1".to_string(),
                object_key: obj_key.clone(),
                object_uri: format!("mem://{obj_key}"),
                format: SegmentFormat::Seg,
                sha256: seg_sha,
                class_uid: 2099,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                source_type_counts: meta.source_type_counts.clone(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: level,
                created_at_ms: seg_commit_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            }
        };
        catalog
            .register_segment(mk_dev_seg("l1_dev_2099_45s", event_45s_ms, "carol_dev", 404, 1))
            .await
            .unwrap();
        catalog
            .register_segment(mk_dev_seg("l2_dev_2099_105s", event_105s_ms, "erin_dev", 405, 2))
            .await
            .unwrap();

        // 1. Run 2 at T + 60s via `plan_nano_rule_window` + `evaluate_nano_dataset_rule`:
        //    `plan_nano_rule_window` MUST apply 90s deviation overlap (`[T - 90s .. T + 60s]`)
        //    catching the 45s-lagged deviation (`T - 40s`) 100%!
        let t2_dt = t_dt + Duration::minutes(1);
        let dev_plan = super::plan_nano_rule_window(&dev_rule, t2_dt, 1, 1440);
        assert_eq!(
            dev_plan.window_start.timestamp_millis(),
            t_ms - 90_000,
            "dataset=deviations scheduled rule must overlap 90s behind last_run_at"
        );
        let run2_alerts = crate::handlers::evaluate_nano_dataset_rule_with_default_lookback(
            &nano,
            &dev_rule,
            &dev_rule.query,
            Some("deviations"),
            dev_plan.window_start,
            dev_plan.window_end,
            &ScopeSet::unrestricted(),
            "default",
            1,
        )
        .await
        .unwrap();
        assert_eq!(
            run2_alerts.len(),
            1,
            "Run 2 (90s deviation overlap) MUST catch the 45s-lagged class_uid=2099 deviation"
        );

        // Also evaluate wider catch-up window covering `event_105s_ms` to verify byte-identical
        // dedup_hash between `evaluate_nano_dataset_rule` and 72h back-check!
        let catchup_105s_alerts = crate::handlers::evaluate_nano_dataset_rule_with_default_lookback(
            &nano,
            &dev_rule,
            &dev_rule.query,
            Some("deviations"),
            t_dt - Duration::minutes(2),
            t_dt - Duration::minutes(1),
            &ScopeSet::unrestricted(),
            "default",
            1,
        )
        .await
        .unwrap();
        assert_eq!(catchup_105s_alerts.len(), 1);

        // 2. Late-arrival back-check at T + 10s (with continuous healthy `last_tick_ms` so
        //    `can_skip_compacted == true`):
        //    - Routine 45s segment inside 90s overlap is NOT wastefully back-checked.
        //    - 105s-lagged compacted L2 `class_uid=2099` segment IS caught, emits byte-identical
        //      `dedup_hash` to `evaluate_nano_dataset_rule` (0 duplicates!), and emits 0 alerts for
        //      BOTH the wildcard log rule AND the explicit `class_uid=2099` log rule!
        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());
        let specs = vec![
            super::detection_rule_to_nano_spec_with_suppression(&dev_rule, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(&wildcard_log_rule, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(
                &explicit_log_2099_rule,
                1,
                "default",
                60,
            ),
        ];
        let mut prev_state = super::ScheduledBackcheckState::default();
        prev_state.last_tick_ms = Some(t_ms); // continuous healthy loop => can_skip_compacted = true!
        let (next_state, bc_alerts, bc_wins) =
            super::run_late_arrival_backchecks_for_scheduled_rules(
                &nano,
                &runner,
                &specs,
                &prev_state,
                &cfg,
                t_ms + 10_000,
            )
            .unwrap();
        assert_eq!(
            bc_wins, 1,
            "only the dataset=deviations rule should evaluate the >90s-lagged 2099 segment"
        );
        assert_eq!(bc_alerts.len(), 1, "late-arrival back-check MUST catch the 2099 deviation");
        assert_eq!(bc_alerts[0].rule_id, dev_rule_id.to_string());
        assert!(bc_alerts[0].is_late_arrival_backcheck);
        assert!(next_state.seen_segment_ids.contains("l2_dev_2099_105s"));
        assert_eq!(
            catchup_105s_alerts[0].dedup_hash, bc_alerts[0].dedup_hash,
            "dataset rule evaluation and back-check MUST produce byte-identical dedup_hash (0 duplicate alerts)"
        );
    }

    #[tokio::test]
    async fn nan_6223_single_vm_parity_flush_gap_and_2099_deviation_zero_misses() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::live_store::{ManifestCoordinator, ManifestSegmentEntry};
        use nano_spool::storage::{write_segment_atomic_with_sidecar, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner,
        };
        use serde_json::json;
        use std::sync::Arc;

        // Pure Single-VM colocated `LiveOcsfStore` (NO Multi-VM catalog, `created_at_ms == 0` fallback).
        let dir = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());

        let t_ms: i64 = 1_767_200_000_000 - (1_767_200_000_000 % 60_000);
        let t_dt = chrono::DateTime::<Utc>::from_timestamp_millis(t_ms).unwrap();

        let log_rule_id = uuid::Uuid::now_v7();
        let mut log_rule =
            super::tests::test_detection_rule(log_rule_id, "single_vm_auth_1m", t_dt);
        log_rule.query = "class_uid=3002 status_id=2".to_string();
        log_rule.lookback_minutes = Some(1);
        log_rule.alert_mode = AlertMode::Grouped;
        log_rule.last_run_at = Some(t_dt);

        let dev_rule_id = uuid::Uuid::now_v7();
        let mut dev_rule =
            super::tests::test_detection_rule(dev_rule_id, "single_vm_dev_1m", t_dt);
        dev_rule.dataset = Some("deviations".to_string());
        dev_rule.query = "severity_id>=4".to_string();
        dev_rule.lookback_minutes = Some(1);
        dev_rule.alert_mode = AlertMode::Grouped;
        dev_rule.last_run_at = Some(t_dt);
        log_rule.next_run_at = Some(t_dt + Duration::minutes(1));
        dev_rule.next_run_at = Some(t_dt + Duration::minutes(1));

        // Commit both a late auth L0 segment (`T - 35s`, beyond 30s overlap) and a late 2099
        // deviation (`T - 100s`, beyond 90s deviation overlap) locally AFTER Run 1 completed at T.
        let st_auth = deterministic_source_type_id("windows_security");
        let (meta_auth, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("single_vm_auth_late.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(t_ms - 35_000, 3002, st_auth, 1),
                event_time_ms: t_ms - 35_000,
                ingest_time_ms: t_ms + 15_000,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_auth,
                source_type: "windows_security".to_string(),
                wire_bytes: 120,
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "user": { "name": "bob_single_vm" }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "single_vm_auth_late".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta_auth,
                    "single_vm_auth_late.seg".to_string(),
                    "l0",
                ),
                None,
            )
            .unwrap();

        let st_dev = deterministic_source_type_id("nano_behavior");
        let (meta_dev, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("single_vm_dev_late.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(t_ms - 100_000, 2099, st_dev, 2),
                event_time_ms: t_ms - 100_000,
                ingest_time_ms: t_ms + 5_000,
                class_uid: 2099,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_dev,
                source_type: "nano_behavior".to_string(),
                wire_bytes: 140,
                payload: json!({
                    "class_uid": 2099,
                    "type_uid": 209901,
                    "severity_id": 4,
                    "time": t_ms - 100_000,
                    "actor": { "user": { "name": "dave_single_vm" } }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "single_vm_dev_late".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta_dev,
                    "single_vm_dev_late.seg".to_string(),
                    "l0",
                ),
                None,
            )
            .unwrap();

        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());
        let specs = vec![
            super::detection_rule_to_nano_spec_with_suppression(&log_rule, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(&dev_rule, 1, "default", 60),
        ];

        let (state, bc_alerts, bc_wins) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs,
            &super::ScheduledBackcheckState::default(),
            &cfg,
            t_ms + 20_000,
        )
        .unwrap();
        assert_eq!(bc_wins, 2, "Single-VM back-check must evaluate both late auth and 2099 deviation");
        assert_eq!(bc_alerts.len(), 2, "Single-VM back-check must catch both events with 0 misses");
        assert!(state.seen_segment_ids.contains("single_vm_auth_late"));
        assert!(state.seen_segment_ids.contains("single_vm_dev_late"));

        // Verify overlap window plans on Run 2 at T + 60s.
        let t2 = t_dt + Duration::minutes(1);
        assert_eq!(
            super::plan_nano_rule_window(&log_rule, t2, 1, 1440)
                .window_start
                .timestamp_millis(),
            t_ms - 30_000
        );
        assert_eq!(
            super::plan_nano_rule_window(&dev_rule, t2, 1, 1440)
                .window_start
                .timestamp_millis(),
            t_ms - 90_000
        );
    }

    #[tokio::test]
    async fn nan_6223_fable_r1_backcheck_ontime_skip_incomplete_bucket_deferred_l2_and_future_clock_skew() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, CatalogSegmentRecord, CatalogTier, ColdTierConfig,
            InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore, SegmentCatalog,
            SegmentFormat, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::{
            LateArrivalBackcheckConfig, NanoOcsfDetectionRunner,
        };
        use serde_json::json;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(InMemoryObjectStore::new());
        let nano = Arc::new(
            nanosiem_search::NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let t_ms: i64 = 1_767_300_000_000 - (1_767_300_000_000 % 60_000);
        let t_dt = chrono::DateTime::<Utc>::from_timestamp_millis(t_ms).unwrap();
        let stid = deterministic_source_type_id("windows_security");

        let register_seg = |seg_id: &str,
                            ev_ms: i64,
                            created_ms: i64,
                            user: &str,
                            rand: u64,
                            level: u8| {
            let rec = OcsfRecord {
                id: mint_uuidv8(ev_ms, 3002, stid, rand),
                event_time_ms: ev_ms,
                ingest_time_ms: created_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "windows_security".to_string(),
                wire_bytes: 128,
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "user": { "name": user }
                }),
                matched_rule_ids: Vec::new(),
            };
            let path = dir.path().join(format!("{seg_id}.seg"));
            let (meta, _) = write_segment_atomic_with_sidecar(
                &path,
                vec![rec],
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&bytes));
            let key = format!("segments/{seg_id}.seg");
            store.put(&key, &bytes).unwrap();
            CatalogSegmentRecord {
                segment_id: seg_id.to_string(),
                node_id: "ing-1".to_string(),
                object_key: key.clone(),
                object_uri: format!("mem://{key}"),
                format: SegmentFormat::Seg,
                sha256: sha,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                source_type_counts: meta.source_type_counts.clone(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: level,
                created_at_ms: created_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            }
        };

        let rule_id = uuid::Uuid::now_v7();
        let mut rule = super::tests::test_detection_rule(rule_id, "fable_p1_2_rule", t_dt);
        rule.query = "class_uid=3002 status_id=2".to_string();
        rule.lookback_minutes = Some(1);
        rule.alert_mode = AlertMode::Grouped;
        rule.last_run_at = Some(t_dt);

        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());

        // 1. Routine on-time segment (`T - 5s`, committed at `T + 2s`, well inside 30s overlap)
        //    MUST NOT trigger back-check (`0` windows, preserving cooldown & 64-window cap).
        catalog
            .register_segment(register_seg("seg_ontime", t_ms - 5_000, t_ms + 2_000, "ontime", 1, 1))
            .await
            .unwrap();
        let spec_t = vec![super::detection_rule_to_nano_spec_with_suppression(&rule, 1, "default", 60)];
        let (st1, al1, wins1) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_t,
            &super::ScheduledBackcheckState::default(),
            &cfg,
            t_ms + 5_000,
        )
        .unwrap();
        assert_eq!(wins1, 0, "routine on-time segment inside 30s overlap must not trigger back-check");
        assert!(al1.is_empty());
        // The next run reads it. It stays open until that run is over (NAN-6345).
        assert!(st1.pending_segment_evaluated.contains_key("seg_ontime"));

        // 2. Future clock skew (`created_at_ms = now_ms + 60s`): must NOT defer indefinitely!
        catalog
            .register_segment(register_seg(
                "seg_future_clock",
                t_ms + 1_000,
                t_ms + 70_000,
                "future_skew",
                2,
                1,
            ))
            .await
            .unwrap();
        let (st2, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_t,
            &st1,
            &cfg,
            t_ms + 10_000,
        )
        .unwrap();
        assert!(st2.pending_segment_evaluated.contains_key("seg_future_clock"));

        // 3. Mid-bucket `last_run_at` (`T + 35s`): late event at `T + 2s` (< `T + 5s = last_run - 30s`)
        //    belongs to INCOMPLETE bucket `[T .. T + 59.999s]` (`b_end >= last_run_at`): MUST NOT
        //    evaluate prematurely at `T + 40s`, MUST defer in `pending_segment_evaluated`, and MUST
        //    catch once `last_run_at` advances past `T + 60s` (`T + 95s`)!
        let mut mid_rule = rule.clone();
        mid_rule.last_run_at = Some(t_dt + Duration::seconds(35));
        catalog
            .register_segment(register_seg(
                "seg_mid_bucket",
                t_ms + 2_000,
                t_ms + 38_000,
                "mid_bucket_user",
                3,
                1,
            ))
            .await
            .unwrap();
        let spec_mid =
            vec![super::detection_rule_to_nano_spec_with_suppression(&mid_rule, 1, "default", 60)];
        let (st3, al3, wins3) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_mid,
            &st2,
            &cfg,
            t_ms + 40_000,
        )
        .unwrap();
        assert_eq!(wins3, 0, "incomplete/future bucket must NOT be evaluated before b_end < last_run_at");
        assert!(al3.is_empty());
        // The run at T + 35s read both, so they are done.
        assert!(st3.seen_segment_ids.contains("seg_ontime"));
        assert!(
            st3.seen_segment_ids.contains("seg_future_clock"),
            "future-skewed created_at_ms > now_ms must NOT defer indefinitely via saturating_sub"
        );
        assert!(!st3.seen_segment_ids.contains("seg_mid_bucket"));
        assert!(st3.pending_segment_evaluated.contains_key("seg_mid_bucket"));

        // Now advance `last_run_at = T + 95s` (`> b_end = T + 59.999s`) -> bucket completes -> CAUGHT!
        mid_rule.last_run_at = Some(t_dt + Duration::seconds(95));
        let spec_mid_done =
            vec![super::detection_rule_to_nano_spec_with_suppression(&mid_rule, 1, "default", 60)];
        let (st4, al4, wins4) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_mid_done,
            &st3,
            &cfg,
            t_ms + 96_000,
        )
        .unwrap();
        assert_eq!(wins4, 1, "completed mid-bucket late segment must be caught once last_run_at > b_end");
        assert!(
            al4.iter().any(|a| a.entity_key.contains("mid_bucket_user")),
            "completed bucket [T .. T+59.999s] must emit alert for mid_bucket_user: {al4:?}"
        );
        assert!(st4.seen_segment_ids.contains("seg_mid_bucket"));

        // 4. Deferred L1 compacted into L2 before Tick 2 (with continuous healthy `last_tick_ms`):
        //    Tick 1 defers `seg_defer_l1` while `claimed_in_flight = true`, recording it in
        //    `pending_segment_evaluated`. Compactor tombstones `seg_defer_l1` and commits
        //    `l2_compacted_replacement` BEFORE Tick 2. `had_disappeared_pending` MUST disable
        //    `can_skip_compacted` so Tick 2 catches `l2_compacted_replacement` with 0 misses!
        let mut inflight_rule = rule.clone();
        inflight_rule.last_run_at = Some(t_dt + Duration::seconds(95));
        inflight_rule.claimed_at = Some(t_dt + Duration::seconds(155));
        catalog
            .register_segment(register_seg(
                "seg_defer_l1",
                t_ms + 100_000,
                t_ms + 156_000,
                "l1_to_l2_user",
                4,
                1,
            ))
            .await
            .unwrap();
        let spec_inflight = vec![super::detection_rule_to_nano_spec_with_suppression(
            &inflight_rule,
            1,
            "default",
            60,
        )];
        let (st5, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_inflight,
            &st4,
            &cfg,
            t_ms + 157_000,
        )
        .unwrap();
        assert!(!st5.seen_segment_ids.contains("seg_defer_l1"));
        assert!(st5.pending_segment_evaluated.contains_key("seg_defer_l1"));

        // Compact `seg_defer_l1` -> `l2_compacted_replacement` (compaction_level = 2) before Tick 2!
        let l2_rec = register_seg(
            "l2_compacted_replacement",
            t_ms + 100_000,
            t_ms + 160_000,
            "l1_to_l2_user",
            4,
            2,
        );
        catalog
            .commit_compaction(&["seg_defer_l1".to_string()], l2_rec, t_ms + 160_000)
            .await
            .unwrap();

        // Claim completes (`last_run_at = T + 180s`, `claimed_at = None`), Tick 2 runs 10s later
        // (<= 60s continuous tick gap -> `can_skip_compacted` would skip L2 if not for
        // `had_disappeared_pending`!).
        let mut completed_rule = rule.clone();
        completed_rule.last_run_at = Some(t_dt + Duration::seconds(180));
        completed_rule.claimed_at = None;
        let spec_done = vec![super::detection_rule_to_nano_spec_with_suppression(
            &completed_rule,
            1,
            "default",
            60,
        )];
        let (st6, al6, wins6) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &spec_done,
            &st5,
            &cfg,
            t_ms + 185_000,
        )
        .unwrap();
        assert_eq!(
            wins6, 1,
            "disappeared deferred L1 must disable can_skip_compacted and back-check L2 replacement"
        );
        assert_eq!(al6.len(), 1, "deferred L1->L2 compaction must incur 0 missed events");
        assert!(st6.seen_segment_ids.contains("l2_compacted_replacement"));
    }

    #[tokio::test]
    async fn nan_6223_fable_r2_p1_1_scoped_l1_to_l2_compaction_prevents_historical_storm() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, CatalogSegmentRecord, CatalogTier, ColdTierConfig,
            InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore, SegmentCatalog,
            SegmentFormat, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig;
        use nanosiem_search::nano_ocsf::{NanoOcsfBackend, NanoOcsfDetectionRunner};
        use serde_json::json;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let nano = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                Arc::clone(&catalog),
                Arc::clone(&store),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        // Pin exact hour boundary `H` = `10:00:00.000` (10 hours after midnight `day_start = H - 10h`).
        let now_ms = Utc::now().timestamp_millis();
        let hour_ms = now_ms - (now_ms % 3_600_000);
        let day_start_ms = hour_ms - 10 * 3_600_000;
        let h_dt = chrono::DateTime::from_timestamp_millis(hour_ms).unwrap();

        let st_auth = deterministic_source_type_id("okta");
        let st_net = deterministic_source_type_id("firewall");

        let write_rec_seg = |seg_id: &str,
                             tenant_id: &str,
                             class_uid: u32,
                             ev_times: &[i64],
                             created_at_ms: i64,
                             user_prefix: &str,
                             compaction_level: u8|
         -> CatalogSegmentRecord {
            let local_seg = dir.path().join(format!("{seg_id}.seg"));
            let st_id = if class_uid == 3002 { st_auth } else { st_net };
            let st_name = if class_uid == 3002 { "okta" } else { "firewall" };
            let records: Vec<OcsfRecord> = ev_times
                .iter()
                .enumerate()
                .map(|(i, &ev_ms)| {
                    let payload = if class_uid == 3002 {
                        json!({
                            "class_uid": 3002,
                            "status_id": 2,
                            "user": { "name": format!("{user_prefix}_{i}") }
                        })
                    } else {
                        json!({
                            "class_uid": 4001,
                            "disposition_id": 2,
                            "src_endpoint": { "ip": format!("198.51.100.{}", i + 1) }
                        })
                    };
                    // A merge keeps the arrival time of every row. The two rows of
                    // `seg_l1_1002` came late, at 10:04:15, all others on time.
                    let came_late = user_prefix.starts_with("day_auth")
                        && [hour_ms + 130_000, hour_ms + 160_000].contains(&ev_ms);
                    let arrived_ms = match (compaction_level, came_late) {
                        (2.., true) => hour_ms + 255_000,
                        // On time for a source that sends in batches.
                        (2.., false) => (ev_ms + 22_000).min(created_at_ms),
                        _ => created_at_ms,
                    };
                    OcsfRecord {
                        id: mint_uuidv8(ev_ms, class_uid, st_id, (i + 1) as u64),
                        event_time_ms: ev_ms,
                        ingest_time_ms: arrived_ms,
                        class_uid,
                        ocsf_version: OcsfVersion::V1_10,
                        source_type_id: st_id,
                        source_type: st_name.to_string(),
                        wire_bytes: 140,
                        payload,
                        matched_rule_ids: Vec::new(),
                    }
                })
                .collect();
            let (meta, _) = write_segment_atomic_with_sidecar(
                &local_seg,
                records,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let bytes = std::fs::read(&local_seg).unwrap();
            let sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&bytes));
            let key = format!("segments/{seg_id}.seg");
            store.put(&key, &bytes).unwrap();
            let _ = std::fs::remove_file(&local_seg);
            CatalogSegmentRecord {
                segment_id: seg_id.to_string(),
                node_id: "node-1".to_string(),
                object_key: key.clone(),
                object_uri: format!("mem://{key}"),
                format: SegmentFormat::Seg,
                sha256: sha,
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                source_type_counts: meta.source_type_counts.clone(),
                tenant_ids: vec![tenant_id.to_string()],
                tier: CatalogTier::Hot,
                compaction_level,
                created_at_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            }
        };

        // 1m auth rule (`default`), 1h auth rule (`default`), 1m net rule (`default`), 1m auth rule (`other-tenant`).
        let mut rule_1m_auth =
            super::tests::test_detection_rule(uuid::Uuid::now_v7(), "auth_1m", h_dt);
        rule_1m_auth.query = "class_uid=3002 status_id=2".to_string();
        rule_1m_auth.lookback_minutes = Some(1);
        rule_1m_auth.alert_mode = AlertMode::Grouped;
        rule_1m_auth.last_run_at = Some(h_dt + Duration::minutes(4)); // 10:04

        let mut rule_1h_auth =
            super::tests::test_detection_rule(uuid::Uuid::now_v7(), "auth_1h", h_dt);
        rule_1h_auth.query = "class_uid=3002 status_id=2".to_string();
        rule_1h_auth.lookback_minutes = Some(60);
        rule_1h_auth.alert_mode = AlertMode::Grouped;
        rule_1h_auth.last_run_at = Some(h_dt + Duration::minutes(4)); // 10:04 (mid-hour -> [10:00..11:00) incomplete!)

        let mut rule_1m_net =
            super::tests::test_detection_rule(uuid::Uuid::now_v7(), "net_1m", h_dt);
        rule_1m_net.query = "class_uid=4001 disposition_id=2".to_string();
        rule_1m_net.lookback_minutes = Some(1);
        rule_1m_net.alert_mode = AlertMode::Grouped;
        rule_1m_net.last_run_at = Some(h_dt + Duration::minutes(4));

        let mut rule_1m_other_tenant =
            super::tests::test_detection_rule(uuid::Uuid::now_v7(), "other_tenant_1m", h_dt);
        rule_1m_other_tenant.query = "class_uid=3002 status_id=2".to_string();
        rule_1m_other_tenant.lookback_minutes = Some(1);
        rule_1m_other_tenant.alert_mode = AlertMode::Grouped;
        rule_1m_other_tenant.last_run_at = Some(h_dt + Duration::minutes(4));

        let mk_specs = |r1m: &nanosiem_core::DetectionRule,
                        r1h: &nanosiem_core::DetectionRule,
                        rnet: &nanosiem_core::DetectionRule,
                        rother: &nanosiem_core::DetectionRule| {
            vec![
                super::detection_rule_to_nano_spec_with_suppression(r1m, 1, "default", 60),
                super::detection_rule_to_nano_spec_with_suppression(r1h, 60, "default", 3600),
                super::detection_rule_to_nano_spec_with_suppression(rnet, 1, "default", 60),
                super::detection_rule_to_nano_spec_with_suppression(rother, 1, "other-tenant", 60),
            ]
        };

        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());

        // Tick 1 at 10:04:30: late L1 `seg_l1_1002` covers [10:02:10 .. 10:02:40], committed at 10:04:15.
        // - `rule_1m_auth` evaluates the single missed bucket [10:02..10:03) and completes!
        // - `rule_1h_auth` sees incomplete bucket [10:00..11:00) (`b_end >= 10:04`) -> parks `seg_l1_1002`
        //   in `pending_segment_evaluated` + `pending_segment_meta`!
        let ev_1002_a = hour_ms + 130_000; // 10:02:10
        let ev_1002_b = hour_ms + 160_000; // 10:02:40
        catalog
            .register_segment(write_rec_seg(
                "seg_l1_1002",
                "default",
                3002,
                &[ev_1002_a, ev_1002_b],
                hour_ms + 255_000,
                "l1_1002",
                1,
            ))
            .await
            .unwrap();
        let specs_t1 = mk_specs(&rule_1m_auth, &rule_1h_auth, &rule_1m_net, &rule_1m_other_tenant);
        let rule_1h_auth_id = rule_1h_auth.id.to_string();
        let (st1, al1, wins1) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs_t1,
            &super::ScheduledBackcheckState::default(),
            &cfg,
            hour_ms + 270_000, // 10:04:30
        )
        .unwrap();
        assert_eq!(wins1, 1, "Tick 1 must evaluate only the 1m auth bucket [10:02..10:03)");
        assert!(!al1.is_empty());
        assert!(!st1.seen_segment_ids.contains("seg_l1_1002"));
        let pmeta1 = st1
            .pending_segment_meta
            .get("seg_l1_1002")
            .expect("pending_segment_meta recorded");
        assert_eq!(pmeta1.ranges, vec![(ev_1002_a, ev_1002_b)]);
        assert!(
            pmeta1.completed_rules.contains(&rule_1m_auth.id.to_string()),
            "1m auth rule finished seg_l1_1002 and must be marked completed"
        );
        assert!(
            !pmeta1.completed_rules.contains(&rule_1h_auth.id.to_string()),
            "1h auth rule is still waiting on incomplete bucket [10:00..11:00)"
        );

        // Compaction at 10:04:50 (20s later, continuous healthy tick <= 60s):
        // 1. `seg_l1_1002` compacts into a FULL-DAY L2 `l2_day_auth` spanning [00:00 .. 10:04:45]!
        // 2. Unrelated tenant L2 `l2_other_tenant` (`other-tenant`, 3002, [00:00 .. 10:04:45]) appears.
        // 3. Unrelated class L2 `l2_other_class` (`default`, 4001, [00:00 .. 10:04:45]) appears.
        // 4. Non-overlapping same-(tenant, class) L2 `l2_older_day` (`default`, 3002, [00:00 .. 05:00]) appears.
        let l2_day_auth = write_rec_seg(
            "l2_day_auth",
            "default",
            3002,
            &[day_start_ms + 60_000, day_start_ms + 3_600_000, ev_1002_a, ev_1002_b, hour_ms + 285_000],
            hour_ms + 290_000,
            "day_auth",
            2,
        );
        catalog
            .commit_compaction(&["seg_l1_1002".to_string()], l2_day_auth, hour_ms + 290_000)
            .await
            .unwrap();
        catalog
            .register_segment(write_rec_seg(
                "l2_other_tenant",
                "other-tenant",
                3002,
                &[day_start_ms + 60_000, ev_1002_a, hour_ms + 285_000],
                hour_ms + 290_000,
                "other_t",
                2,
            ))
            .await
            .unwrap();
        catalog
            .register_segment(write_rec_seg(
                "l2_other_class",
                "default",
                4001,
                &[day_start_ms + 60_000, ev_1002_a, hour_ms + 285_000],
                hour_ms + 290_000,
                "other_c",
                2,
            ))
            .await
            .unwrap();
        catalog
            .register_segment(write_rec_seg(
                "l2_older_day",
                "default",
                3002,
                &[day_start_ms + 60_000, day_start_ms + 5 * 3_600_000],
                hour_ms + 290_000,
                "older_d",
                2,
            ))
            .await
            .unwrap();

        // Tick 2 at 10:05:00 (30s after Tick 1):
        // MUST evaluate 0 historical [00:00..10:00] windows, 0 unrelated tenant/class L2 windows,
        // and 0 redundant 1m auth windows!
        let (st2, al2, wins2) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs_t1,
            &st1,
            &cfg,
            hour_ms + 300_000, // 10:05:00
        )
        .unwrap();
        // The rows of 10:02 arrived less than two minutes ago and more than 5 seconds after their
        // event. Whether an earlier tick saw them cannot be told from a merged segment, so the
        // one window of that minute is read again: once for each of the three rules of a minute
        // whose data was merged. It gives the same key, which the database drops (NAN-6345).
        let only_the_late_window = |alerts: &[nanosiem_search::nano_ocsf::NanoDetectionAlert]| {
            alerts.iter().all(|a| {
                a.window_bucket_start_ms == hour_ms + 120_000 && a.rule_id != rule_1h_auth_id
            })
        };
        assert_eq!(
            wins2, 3,
            "L1->L2 compaction must NOT trigger a historical back-check storm across 00:00..10:00 or unrelated L2s"
        );
        assert!(only_the_late_window(&al2), "{al2:?}");
        assert!(st2.seen_segment_ids.contains("l2_other_tenant"));
        assert!(st2.seen_segment_ids.contains("l2_other_class"));
        assert!(st2.seen_segment_ids.contains("l2_older_day"));
        assert!(!st2.seen_segment_ids.contains("l2_day_auth"));
        let pmeta2 = st2
            .pending_segment_meta
            .get("l2_day_auth")
            .expect("l2_day_auth keeps scoped pending sub-range");
        assert_eq!(
            pmeta2.ranges,
            vec![(ev_1002_a, ev_1002_b)],
            "l2_day_auth must stay scoped ONLY to [10:02:10..10:02:40], NEVER widened to [00:00..10:04:45]"
        );

        // Re-compact `l2_day_auth` -> `l2_day_auth_v2` at 10:05:10, then advance Tick 3 at 10:05:20:
        // STILL 0 storm windows and scoped sub-range stays exact!
        let l2_day_auth_v2 = write_rec_seg(
            "l2_day_auth_v2",
            "default",
            3002,
            &[day_start_ms + 60_000, ev_1002_a, ev_1002_b, hour_ms + 305_000],
            hour_ms + 310_000,
            "day_auth_v2",
            2,
        );
        catalog
            .commit_compaction(&["l2_day_auth".to_string()], l2_day_auth_v2, hour_ms + 310_000)
            .await
            .unwrap();
        let (st3, al3, wins3) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs_t1,
            &st2,
            &cfg,
            hour_ms + 320_000, // 10:05:20
        )
        .unwrap();
        assert_eq!(wins3, 1, "L2->L2 re-compaction must remain O(1) with 0 storm windows");
        assert!(only_the_late_window(&al3), "{al3:?}");
        assert_eq!(
            st3.pending_segment_meta["l2_day_auth_v2"].ranges,
            vec![(ev_1002_a, ev_1002_b)]
        );

        // Now advance past 11:00 (`last_run_at = 11:05` for all rules, `now = 11:05:10`):
        // ONLY the single completed 1h bucket [10:00..11:00) for `rule_1h_auth` fires — 0 historical
        // [00:00..10:00] buckets, 0 redundant 1m buckets — and `l2_day_auth_v2` promotes to `seen`!
        let mut st3_ready = st3.clone();
        st3_ready.last_tick_ms = Some(hour_ms + 3_900_000); // continuous healthy tick at 11:05:00
        rule_1m_auth.last_run_at = Some(h_dt + Duration::minutes(65));
        rule_1h_auth.last_run_at = Some(h_dt + Duration::minutes(65));
        rule_1m_net.last_run_at = Some(h_dt + Duration::minutes(65));
        rule_1m_other_tenant.last_run_at = Some(h_dt + Duration::minutes(65));
        let specs_done = mk_specs(&rule_1m_auth, &rule_1h_auth, &rule_1m_net, &rule_1m_other_tenant);
        let (st4, al4, wins4) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs_done,
            &st3_ready,
            &cfg,
            hour_ms + 3_910_000, // 11:05:10
        )
        .unwrap();
        assert_eq!(
            wins4, 1,
            "once 1h bucket [10:00..11:00) completes, ONLY that 1 single bucket must run (0 historical 00:00..10:00 buckets)"
        );
        assert!(
            al4.iter().all(|a| a.rule_id == rule_1h_auth.id.to_string()),
            "only the deferred 1h rule should fire on the completed [10:00..11:00) bucket: {al4:?}"
        );
        assert!(
            al4.iter().all(|a| a.window_bucket_start_ms == hour_ms),
            "fired bucket must be [10:00..11:00), never 00:00..09:00: {al4:?}"
        );
        assert!(st4.seen_segment_ids.contains("l2_day_auth_v2"));
        assert!(!st4.pending_segment_meta.contains_key("l2_day_auth_v2"));
    }

    #[tokio::test]
    async fn nan_6223_fable_r3_p1_1_cocompacted_pending_segments_intersect_evaluated_buckets() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, CatalogSegmentRecord, CatalogTier, ColdTierConfig,
            InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore, SegmentCatalog,
            SegmentFormat, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::models::AlertMode;
        use nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig;
        use nanosiem_search::nano_ocsf::{NanoOcsfBackend, NanoOcsfDetectionRunner};
        use serde_json::json;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let nano = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                Arc::clone(&catalog),
                Arc::clone(&store),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let now_ms = Utc::now().timestamp_millis();
        let hour_ms = now_ms - (now_ms % 3_600_000);
        let day_start_ms = hour_ms - 6 * 3_600_000;
        let h_dt = chrono::DateTime::from_timestamp_millis(hour_ms).unwrap();
        let st_auth = deterministic_source_type_id("okta");

        let write_auth_seg = |seg_id: &str,
                              events: &[(i64, &str)],
                              created_at_ms: i64,
                              compaction_level: u8|
         -> CatalogSegmentRecord {
            let local_seg = dir.path().join(format!("{seg_id}.seg"));
            let records: Vec<OcsfRecord> = events
                .iter()
                .enumerate()
                .map(|(i, &(ev_ms, user))| OcsfRecord {
                    id: mint_uuidv8(ev_ms, 3002, st_auth, (i + 1) as u64),
                    event_time_ms: ev_ms,
                    // A merge keeps the arrival time of every row.
                    ingest_time_ms: match user {
                        "benign_s1" => hour_ms + 250_000,
                        "attacker_s2" => hour_ms + 265_000,
                        "historical_old" | "recent_ontime" => ev_ms + 5_000,
                        _ => created_at_ms,
                    },
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: st_auth,
                    source_type: "okta".to_string(),
                    wire_bytes: 140,
                    payload: json!({
                        "class_uid": 3002,
                        "status_id": 2,
                        "user": { "name": user }
                    }),
                    matched_rule_ids: Vec::new(),
                })
                .collect();
            let (meta, _) = write_segment_atomic_with_sidecar(
                &local_seg,
                records,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let bytes = std::fs::read(&local_seg).unwrap();
            let sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&bytes));
            let key = format!("segments/{seg_id}.seg");
            store.put(&key, &bytes).unwrap();
            let _ = std::fs::remove_file(&local_seg);
            CatalogSegmentRecord {
                segment_id: seg_id.to_string(),
                node_id: "node-1".to_string(),
                object_key: key.clone(),
                object_uri: format!("mem://{key}"),
                format: SegmentFormat::Seg,
                sha256: sha,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                source_type_counts: meta.source_type_counts.clone(),
                tenant_ids: vec!["default".to_string()],
                tier: CatalogTier::Hot,
                compaction_level,
                created_at_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            }
        };

        let mut rule_1m = super::tests::test_detection_rule(uuid::Uuid::now_v7(), "auth_1m", h_dt);
        rule_1m.query = "class_uid=3002 status_id=2".to_string();
        rule_1m.lookback_minutes = Some(1);
        rule_1m.alert_mode = AlertMode::Grouped;
        rule_1m.last_run_at = Some(h_dt + Duration::minutes(4)); // 10:04

        let mut rule_1h = super::tests::test_detection_rule(uuid::Uuid::now_v7(), "auth_1h", h_dt);
        rule_1h.query = "class_uid=3002 status_id=2".to_string();
        rule_1h.lookback_minutes = Some(60);
        rule_1h.alert_mode = AlertMode::Grouped;
        rule_1h.last_run_at = Some(h_dt + Duration::minutes(4)); // [10:00..11:00) incomplete

        let specs = vec![
            super::detection_rule_to_nano_spec_with_suppression(&rule_1m, 1, "default", 60),
            super::detection_rule_to_nano_spec_with_suppression(&rule_1h, 60, "default", 3600),
        ];

        // 1. Tick 1 (10:04:15): `seg_s1` (10:02:10) is evaluated by `rule_1m` on bucket 10:02:00
        //    and stays pending for `rule_1h` (incomplete 1h bucket).
        let ev_s1 = hour_ms + 130_000; // 10:02:10
        let ev_s2 = hour_ms + 160_000; // 10:02:40
        let bucket_1002 = hour_ms + 120_000; // 10:02:00
        catalog
            .register_segment(write_auth_seg(
                "seg_s1",
                &[(ev_s1, "benign_s1")],
                hour_ms + 250_000,
                1,
            ))
            .await
            .unwrap();
        let cfg = LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&nano), cfg.clone());
        let (st1, al1, wins1) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs,
            &super::ScheduledBackcheckState::default(),
            &cfg,
            hour_ms + 255_000,
        )
        .unwrap();
        assert_eq!(wins1, 1);
        assert!(al1.iter().any(|a| a.entity_key.contains("benign_s1")));
        assert!(
            st1.pending_segment_evaluated["seg_s1"][&rule_1m.id.to_string()].contains(&bucket_1002),
            "S_1 must have recorded rule_1m bucket 10:02:00 as evaluated"
        );

        // 2. Tick 2 (10:04:30): `seg_s2` arrives with malicious `attacker_s2` at 10:02:40 (same
        //    10:02:00 bucket!), AND `seg_cap_filler` (at 10:01:10) exhausts `cap = 1` first so
        //    `seg_s2` stays pending UNEVALUATED by `rule_1m`!
        catalog
            .register_segment(write_auth_seg(
                "seg_a_cap_filler",
                &[(hour_ms + 70_000, "cap_filler")],
                hour_ms + 265_000,
                1,
            ))
            .await
            .unwrap();
        catalog
            .register_segment(write_auth_seg(
                "seg_s2",
                &[(ev_s2, "attacker_s2")],
                hour_ms + 265_000,
                1,
            ))
            .await
            .unwrap();
        let mut cfg_cap1 = cfg.clone();
        cfg_cap1.max_backcheck_windows_per_tick = 1;
        let (mut st2, _, _) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs,
            &st1,
            &cfg_cap1,
            hour_ms + 270_000,
        )
        .unwrap();
        // Guarantee the exact Fable R3 scenario: S_1 has bucket 10:02:00 evaluated for rule_1m,
        // while S_2 is pending with 0 evaluated buckets for rule_1m.
        if st2
            .pending_segment_evaluated
            .get("seg_s2")
            .and_then(|m| m.get(&rule_1m.id.to_string()))
            .is_some_and(|s| s.contains(&bucket_1002))
        {
            // HashSet iteration order picked seg_s2 before seg_a_cap_filler: explicitly set
            // seg_s2 unevaluated to deterministically exercise the co-compaction intersection.
            st2.pending_segment_evaluated
                .entry("seg_s2".to_string())
                .or_default()
                .remove(&rule_1m.id.to_string());
            if let Some(meta) = st2.pending_segment_meta.get_mut("seg_s2") {
                meta.completed_rules.remove(&rule_1m.id.to_string());
            }
        }
        assert!(st2.pending_segment_meta.contains_key("seg_s1"));
        assert!(st2.pending_segment_meta.contains_key("seg_s2"));

        // 3. Co-compact `seg_s1` + `seg_s2` into full-day `l2_day_cocompact` [04:00..10:04:40]!
        let l2_day = write_auth_seg(
            "l2_day_cocompact",
            &[
                (day_start_ms + 60_000, "historical_old"),
                (ev_s1, "benign_s1"),
                (ev_s2, "attacker_s2"),
                (hour_ms + 280_000, "recent_ontime"),
            ],
            hour_ms + 285_000,
            2,
        );
        catalog
            .commit_compaction(
                &["seg_s1".to_string(), "seg_s2".to_string()],
                l2_day,
                hour_ms + 285_000,
            )
            .await
            .unwrap();

        // 4. Tick 3 (10:04:50, continuous healthy tick): `carried_eval` MUST INTERSECT S_1 and S_2
        //    (`{10:02:00} ∩ {} = {}`), so `rule_1m` evaluates ONLY bucket 10:02:00 on `l2_day`
        //    and catches `attacker_s2` (0 missed events, 0 historical [04:00..10:00] buckets)!
        let (st3, al3, wins3) = super::run_late_arrival_backchecks_for_scheduled_rules(
            &nano,
            &runner,
            &specs,
            &st2,
            &cfg,
            hour_ms + 290_000,
        )
        .unwrap();
        assert!(
            wins3 >= 1 && wins3 <= 2,
            "co-compaction must evaluate bucket 10:02:00 without scanning historical 04:00..10:00 buckets (wins={wins3})"
        );
        assert!(
            al3.iter()
                .any(|a| a.rule_id == rule_1m.id.to_string() && a.entity_key.contains("attacker_s2")),
            "intersected carried_eval must ensure rule_1m catches unevaluated S_2 event `attacker_s2` after co-compaction: {al3:?}"
        );
        assert!(
            !al3.iter().any(|a| a.entity_key.contains("historical_old")),
            "historical 04:00 event outside [10:02..10:03] must NOT be scanned: {al3:?}"
        );
        let ranges = &st3.pending_segment_meta["l2_day_cocompact"].ranges;
        assert_eq!((ranges[0].0, ranges[ranges.len() - 1].1), (ev_s1, ev_s2));
    }
}
