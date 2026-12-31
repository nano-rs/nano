// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity sync service
//!
//! Orchestrates sync operations: load config → decrypt creds → attempt delta sync
//! → fall back to full sync → bulk upsert → soft-delete absent → update status.

use std::sync::{Arc, Mutex};
use thiserror::Error;
use tracing::{error, info, instrument, warn};

use super::gate::{
    verdict, IdentityNormalizerCompiler, IdentityRecordGate, NormalizerOrigin, SyncTally,
    SyncVerdict,
};
use super::repository::{IdentityRepository, IdentityRepositoryError};
use super::sync::{
    entra::EntraIdSync, google::GoogleWorkspaceSync, okta::OktaSync, workday::WorkdaySync,
    SyncError, SyncProvider,
};
use super::types::*;
use crate::enrichment::EnrichmentLaneClient;

// =============================================================================
// Error
// =============================================================================

#[derive(Error, Debug)]
pub enum IdentityServiceError {
    #[error("Repository error: {0}")]
    Repository(#[from] IdentityRepositoryError),
    #[error("Sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("Provider not found: {0}")]
    ProviderNotFound(String),
    #[error("Invalid provider type: {0}")]
    InvalidProviderType(String),
    #[error("Sync already in progress for provider: {0}")]
    SyncInProgress(String),
    /// NAN-3483: no usable normalizer for the provider's lane source.
    #[error("No identity normalizer: {0}")]
    NoNormalizer(String),
    /// NAN-3483: the normalizer rejected every record the provider returned.
    #[error("Sync dead-lettered every record: {0}")]
    AllRecordsDeadLettered(String),
    /// G22: the provider is managed by a connector identity feed; sync it and
    /// change its credential on the feed.
    #[error("Provider {0} is managed by connector identity feed {1}; use the feed")]
    ManagedByConnectorFeed(String, String),
}

// =============================================================================
// Service
// =============================================================================

#[derive(Clone)]
pub struct IdentitySyncService {
    repo: IdentityRepository,
    /// NAN-1151: client for emitting raw provider records onto the `nano_enrich`
    /// enrichment lane. Wired now so the provider reroute (P3) can push instead
    /// of writing ClickHouse directly; the per-source normalize VRL in the
    /// parsers repo does the mapping. See [`crate::enrichment::EnrichmentLaneClient`].
    lane_client: EnrichmentLaneClient,
    /// Compiler port injected by the API layer (`nanosiem_parsers::VrlIdentityNormalizerCompiler`)
    /// so identity sync compiles enrichment VRL fail-closed without coupling core to VRL.
    normalizer_compiler: Arc<dyn IdentityNormalizerCompiler>,
}

impl IdentitySyncService {
    pub fn new(
        repo: IdentityRepository,
        lane_client: EnrichmentLaneClient,
        normalizer_compiler: Arc<dyn IdentityNormalizerCompiler>,
    ) -> Self {
        if lane_client.is_nano_ocsf() || crate::enrichment::nano_feeds::is_nano_ocsf_mode() {
            if lane_client.is_configured() {
                tracing::info!(
                    url = %lane_client.ingest_url(),
                    "identity enrichment lane client configured for nanostore"
                );
            } else {
                // NAN-6080: never emit spurious VECTOR_AUTH_TOKEN warnings in nano_ocsf mode.
                tracing::debug!(
                    url = %lane_client.ingest_url(),
                    "identity enrichment lane client targeting nanostore without static NANO_INGEST_TOKEN"
                );
            }
        } else if !lane_client.is_configured() {
            // A token-protected Vector rejects unauthenticated pushes — surface
            // the provisioning gap (NAN-1151) rather than discover it as silent
            // 401s once the providers are rerouted.
            tracing::warn!(
                "identity enrichment lane client has no VECTOR_AUTH_TOKEN; \
                 provider pushes to a token-protected Vector will be rejected"
            );
        } else {
            tracing::info!("identity enrichment lane client configured");
        }
        Self {
            repo,
            lane_client,
            normalizer_compiler,
        }
    }

    pub fn repository(&self) -> &IdentityRepository {
        &self.repo
    }

    /// The `nano_enrich` lane client used to emit raw provider records (P3).
    pub fn lane_client(&self) -> &EnrichmentLaneClient {
        &self.lane_client
    }

    // ========================================================================
    // Provider Management (delegates to repository)
    // ========================================================================

    pub async fn list_providers(&self) -> Result<Vec<IdentityProvider>, IdentityServiceError> {
        Ok(self.repo.list_providers().await?)
    }

    pub async fn get_provider(&self, id: &str) -> Result<IdentityProvider, IdentityServiceError> {
        Ok(self.repo.get_provider(id).await?)
    }

    pub async fn create_provider(
        &self,
        req: &CreateIdentityProvider,
    ) -> Result<IdentityProvider, IdentityServiceError> {
        Ok(self.repo.create_provider(req).await?)
    }

    pub async fn update_provider(
        &self,
        id: &str,
        req: &UpdateIdentityProvider,
    ) -> Result<IdentityProvider, IdentityServiceError> {
        Ok(self.repo.update_provider(id, req).await?)
    }

    pub async fn delete_provider(&self, id: &str) -> Result<(), IdentityServiceError> {
        Ok(self.repo.delete_provider(id).await?)
    }

    pub async fn update_credentials(
        &self,
        id: &str,
        credentials: &serde_json::Value,
    ) -> Result<(), IdentityServiceError> {
        Self::refuse_feed_managed(&self.repo.get_provider(id).await?)?;
        Ok(self.repo.update_credentials(id, credentials).await?)
    }

    /// G22: a provider a connector identity feed manages is synced by the
    /// connector runner with the feed's bound credential; the native sync and
    /// credential paths refuse it rather than run a second, credential-less
    /// sync against the same directory.
    fn refuse_feed_managed(provider: &IdentityProvider) -> Result<(), IdentityServiceError> {
        match provider.connector_feed_id {
            Some(feed) => Err(IdentityServiceError::ManagedByConnectorFeed(
                provider.id.clone(),
                crate::typeid::encode(crate::typeid::connector_feed::PREFIX, &feed),
            )),
            None => Ok(()),
        }
    }

    // ========================================================================
    // Sync Operations
    // ========================================================================

    /// Sync a provider: delta if possible, otherwise full.
    #[instrument(skip(self))]
    pub async fn sync_provider(
        &self,
        provider_id: &str,
    ) -> Result<IdentitySyncResult, IdentityServiceError> {
        let start = std::time::Instant::now();
        let provider = self.repo.get_provider(provider_id).await?;
        Self::refuse_feed_managed(&provider)?;

        // Check if already in progress
        if provider.sync_status.as_deref() == Some("in_progress") {
            return Err(IdentityServiceError::SyncInProgress(
                provider_id.to_string(),
            ));
        }

        // Mark as in_progress
        self.repo
            .update_sync_status(provider_id, "in_progress", None, None, None, None)
            .await?;

        // Decrypt credentials
        let credentials = match self.repo.get_decrypted_credentials(provider_id).await {
            Ok(c) => c,
            Err(e) => {
                let err_msg = e.to_string();
                self.repo
                    .update_sync_status(provider_id, "failed", Some(&err_msg), None, None, None)
                    .await?;
                return Err(IdentityServiceError::Repository(e));
            }
        };

        let config = provider
            .config
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));
        let provider_type: IdentityProviderType = provider.provider_type.parse().map_err(|_| {
            IdentityServiceError::InvalidProviderType(provider.provider_type.clone())
        })?;

        // Get the sync provider implementation
        let sync_impl: Box<dyn SyncProvider> = match provider_type {
            IdentityProviderType::EntraId => Box::new(EntraIdSync::new()),
            IdentityProviderType::GoogleWorkspace => Box::new(GoogleWorkspaceSync::new()),
            IdentityProviderType::Okta => Box::new(OktaSync::new()),
            IdentityProviderType::Workday => Box::new(WorkdaySync::new()),
            IdentityProviderType::ActiveDirectory => {
                // AD is push-based, not pull-based
                self.repo
                    .update_sync_status(provider_id, "completed", None, None, None, None)
                    .await?;
                return Ok(IdentitySyncResult {
                    provider_id: provider_id.to_string(),
                    users_synced: 0,
                    users_created: 0,
                    users_updated: 0,
                    users_disabled: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                    error: None,
                    is_delta: false,
                    records_total: 0,
                    records_dead_lettered: 0,
                });
            }
        };

        // NAN-3483: resolve the normalizer the lane runs for this source and
        // run every record through it as it is emitted, so the status can say
        // how many the lane dead-letters instead of `completed`. Records are
        // not filtered here; Vector stays the one ingest path.
        let gate = match self.identity_gate(&provider.provider_type).await {
            Ok(gate) => Arc::new(gate),
            Err(e) => {
                let err_msg = e.to_string();
                error!(provider_id, error = %err_msg, "Sync refused: no usable identity normalizer");
                self.repo
                    .finish_sync(provider_id, "failed", Some(&err_msg), None, None, None)
                    .await?;
                return Err(e);
            }
        };
        let tally = Arc::new(Mutex::new(SyncTally::default()));

        // Attempt delta sync first, fall back to full
        let result = self
            .do_sync(
                provider_id,
                &provider,
                &credentials,
                &config,
                sync_impl.as_ref(),
                &gate,
                &tally,
            )
            .await;

        let duration_ms = start.elapsed().as_millis() as u64;
        let counts = tally.lock().map(|t| t.clone()).unwrap_or_default();
        match result {
            Ok(mut sync_result) => {
                let outcome = verdict(&counts, &gate);
                sync_result.error = outcome.error().map(str::to_string);
                if outcome != SyncVerdict::Completed {
                    warn!(
                        provider_id,
                        records_total = counts.total,
                        records_dead_lettered = counts.dead_lettered,
                        status = outcome.status(),
                        "Identity sync dead-lettered records"
                    );
                }
                let user_count = self.repo.get_user_count(provider_id).await.unwrap_or(0) as i32;
                self.repo
                    .finish_sync(
                        provider_id,
                        outcome.status(),
                        outcome.error(),
                        Some(user_count),
                        Some(duration_ms as i64),
                        Some(&counts),
                    )
                    .await?;
                match outcome {
                    SyncVerdict::Failed(message) => {
                        Err(IdentityServiceError::AllRecordsDeadLettered(message))
                    }
                    _ => Ok(sync_result),
                }
            }
            Err(e) => {
                let err_msg = e.to_string();
                error!(provider_id, error = %err_msg, "Sync failed");
                self.repo
                    .finish_sync(
                        provider_id,
                        "failed",
                        Some(&err_msg),
                        None,
                        Some(duration_ms as i64),
                        Some(&counts),
                    )
                    .await?;
                Err(e)
            }
        }
    }

    fn is_nano_ocsf(&self) -> bool {
        self.lane_client.is_nano_ocsf() || crate::enrichment::nano_feeds::is_nano_ocsf_mode()
    }

    /// NAN-3483: the gate for a provider type's lane source: the imported,
    /// enabled enrichment parser for the source when there is one (what the
    /// generated lane deploys), else the built-in normalizer. A provider type
    /// with neither fails loudly — never silently into another source's VRL.
    async fn identity_gate(
        &self,
        provider_type: &str,
    ) -> Result<IdentityRecordGate, IdentityServiceError> {
        let source = Self::provider_source(provider_type).ok_or_else(|| {
            IdentityServiceError::NoNormalizer(format!(
                "provider type '{provider_type}' has no enrichment-lane source"
            ))
        })?;
        // NAN-6314 (f084): NanoStore ingest maps identity records itself and cannot deploy an
        // enrichment parser, so a saved one was approved by nobody and decides nothing there.
        let imported = if self.is_nano_ocsf() {
            None
        } else {
            self.repo.deployed_identity_normalizer(source).await?
        };
        let (origin, vrl) = match imported {
            Some((name, vrl)) => (NormalizerOrigin::Imported(name), vrl),
            None => {
                let builtin = super::normalizers::builtin_identity_normalizer(source)
                    .ok_or_else(|| {
                        IdentityServiceError::NoNormalizer(format!(
                            "source '{source}' has no built-in normalizer and no enabled enrichment parser"
                        ))
                    })?;
                (NormalizerOrigin::Builtin, builtin.normalize_vrl.to_string())
            }
        };
        IdentityRecordGate::new(source, origin, &vrl, self.normalizer_compiler.as_ref())
            .await
            .map_err(IdentityServiceError::NoNormalizer)
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_sync(
        &self,
        provider_id: &str,
        provider: &IdentityProvider,
        credentials: &serde_json::Value,
        config: &serde_json::Value,
        sync_impl: &dyn SyncProvider,
        gate: &Arc<IdentityRecordGate>,
        tally: &Arc<Mutex<SyncTally>>,
    ) -> Result<IdentitySyncResult, IdentityServiceError> {
        let start = std::time::Instant::now();
        // NAN-1151: providers now fetch RAW user objects and we emit them onto
        // the nano_enrich lane (tagged kind=identity, source=<provider>); the
        // repo-sourced per-source VRL maps them into user_registry. The lane's
        // response confirms a durable disk handoff, while deprovisioning remains
        // the staleness reconciler's job
        // (scheduler) — NOT a synchronous mark-absent here, which would race the
        // async writes and false-delete the just-emitted users.
        // NAN-3483: every record is still emitted (Vector normalizes and
        // dead-letters); `tally` counts the ones its normalizer will reject so
        // the status can say so.
        let source = Self::provider_source(&provider.provider_type).ok_or_else(|| {
            IdentityServiceError::InvalidProviderType(provider.provider_type.clone())
        })?;

        // Try delta sync first — delta results are bounded (only changed users).
        if let Some(delta_link) = &provider.delta_link {
            if let Some(delta_result) = sync_impl
                .delta_sync(credentials, config, Some(delta_link))
                .await?
            {
                if let Some(new_link) = &delta_result.new_delta_link {
                    self.repo
                        .update_sync_status(
                            provider_id,
                            "in_progress",
                            None,
                            None,
                            None,
                            Some(new_link),
                        )
                        .await?;
                }

                let records: Vec<serde_json::Value> = delta_result
                    .users
                    .into_iter()
                    .map(|u| Self::tag_enrich_value(u, source, provider_id))
                    .collect();
                let users_synced = Self::tally(gate, tally, &records).await?;
                self.lane_client.push_records(&records).await.map_err(|e| {
                    IdentityServiceError::Sync(SyncError::StorageError(e.to_string()))
                })?;

                info!(
                    provider_id,
                    users_synced,
                    is_delta = true,
                    "Delta sync emitted to enrichment lane"
                );

                return Ok(Self::sync_result(
                    provider_id,
                    users_synced,
                    start,
                    true,
                    tally,
                ));
            }
            info!(
                provider_id,
                "Delta sync unavailable, falling back to full sync"
            );
        }

        // Full sync — paged to keep memory bounded; each page is tagged,
        // tallied and emitted to the lane, then dropped.
        let lane = self.lane_client.clone();
        let pid = provider_id.to_string();
        let src = source.to_string();

        let users_synced = sync_impl
            .full_sync_paged(credentials, config, &|page: Vec<serde_json::Value>| {
                let lane = lane.clone();
                let pid = pid.clone();
                let src = src.clone();
                let gate = Arc::clone(gate);
                let tally = Arc::clone(tally);
                Box::pin(async move {
                    let records: Vec<serde_json::Value> = page
                        .into_iter()
                        .map(|u| IdentitySyncService::tag_enrich_value(u, &src, &pid))
                        .collect();
                    let count = IdentitySyncService::tally(&gate, &tally, &records).await?;
                    lane.push_records(&records)
                        .await
                        .map_err(|e| SyncError::StorageError(format!("Lane push failed: {}", e)))?;
                    Ok(count)
                })
            })
            .await?;

        info!(
            provider_id,
            users_synced, "Full sync emitted to enrichment lane"
        );

        Ok(Self::sync_result(
            provider_id,
            users_synced,
            start,
            false,
            tally,
        ))
    }

    /// Count, in `tally`, the records the lane will dead-letter (they are
    /// still all emitted: Vector is the ingest path). Returns how many the
    /// normalizer will map.
    async fn tally(
        gate: &IdentityRecordGate,
        tally: &Mutex<SyncTally>,
        records: &[serde_json::Value],
    ) -> Result<u64, SyncError> {
        let mut page = SyncTally::default();
        gate.tally(records, &mut page)
            .await
            .map_err(SyncError::Normalizer)?;
        if let Ok(mut tally) = tally.lock() {
            tally.total += page.total;
            tally.dead_lettered += page.dead_lettered;
            if tally.first_reason.is_none() {
                tally.first_reason = page.first_reason.clone();
            }
        }
        Ok(page.synced())
    }

    fn sync_result(
        provider_id: &str,
        users_synced: u64,
        start: std::time::Instant,
        is_delta: bool,
        tally: &Mutex<SyncTally>,
    ) -> IdentitySyncResult {
        let counts = tally.lock().map(|t| t.clone()).unwrap_or_default();
        IdentitySyncResult {
            provider_id: provider_id.to_string(),
            users_synced,
            users_created: 0,
            users_updated: 0,
            users_disabled: 0, // deprovisioning handled by the staleness reconciler
            duration_ms: start.elapsed().as_millis() as u64,
            error: None,
            is_delta,
            records_total: counts.total,
            records_dead_lettered: counts.dead_lettered,
        }
    }

    /// Map an identity provider_type to its enrichment-lane `source`
    /// discriminator (must match the parsers-repo `enrich_source`). NAN-1151.
    /// NAN-3483: `None` for a type with no pull source, so the caller fails
    /// loudly rather than tagging records `unknown`.
    fn provider_source(provider_type: &str) -> Option<&'static str> {
        match provider_type {
            "entra_id" => Some("entra"),
            "google_workspace" => Some("google"),
            "okta" => Some("okta"),
            "workday" => Some("workday"),
            // active_directory flows via /push (source=ad), not this pull path.
            _ => None,
        }
    }

    /// Tag a raw provider user object for the `nano_enrich` lane: add the
    /// `kind`/`source` the router keys on + the `provider_id` the VRL stamps.
    fn tag_enrich_value(
        mut value: serde_json::Value,
        source: &str,
        provider_id: &str,
    ) -> serde_json::Value {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("kind".to_string(), serde_json::Value::from("identity"));
            obj.insert("source".to_string(), serde_json::Value::from(source));
            obj.insert(
                "provider_id".to_string(),
                serde_json::Value::from(provider_id),
            );
        }
        value
    }

    // ========================================================================
    // Staleness reconciliation (NAN-1151)
    // ========================================================================

    /// Tombstone directory accounts not seen since `cutoff` — the staleness
    /// deprovisioning model that replaces synchronous per-sync mark-absent once
    /// providers emit through the asynchronous, durably handed-off enrichment lane.
    ///
    /// With synchronous writes, "absent" meant "not in THIS sync" (cutoff =
    /// sync start). Through the lane, emitted records land asynchronously, so a
    /// just-after-sync check would false-delete every active account. Instead we
    /// age out by staleness: an account still being synced keeps a recent
    /// `last_synced_at` (from prior landed syncs), so with a window of N≥2 sync
    /// intervals only genuinely-removed accounts cross `cutoff`. This mirrors how
    /// Google SecOps ages entity context out of its live window rather than
    /// tombstoning per collection. Reuses the existing argMax-safe tombstone
    /// path (`mark_absent_users_by_sync_time`).
    #[instrument(skip(self))]
    pub async fn reconcile_stale_users(
        &self,
        provider_id: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, IdentityServiceError> {
        if self.is_nano_ocsf() {
            return Ok(0);
        }
        let disabled = self
            .repo
            .mark_absent_users_by_sync_time(provider_id, cutoff)
            .await?;
        if disabled > 0 {
            info!(
                provider_id,
                disabled,
                cutoff = %cutoff,
                "Staleness reconciliation tombstoned absent accounts"
            );
        }
        Ok(disabled)
    }

    // ========================================================================
    // Test Connection
    // ========================================================================

    #[instrument(skip(self))]
    pub async fn test_connection(
        &self,
        provider_id: &str,
    ) -> Result<ConnectionTestResult, IdentityServiceError> {
        let provider = self.repo.get_provider(provider_id).await?;

        if !provider.has_credentials() {
            return Ok(ConnectionTestResult {
                success: false,
                response_time_ms: None,
                error: Some("No credentials configured".into()),
                user_count_sample: None,
            });
        }

        let credentials = self.repo.get_decrypted_credentials(provider_id).await?;
        let provider_type: IdentityProviderType = provider.provider_type.parse().map_err(|_| {
            IdentityServiceError::InvalidProviderType(provider.provider_type.clone())
        })?;

        let result = match provider_type {
            IdentityProviderType::EntraId => {
                EntraIdSync::new().test_connection(&credentials).await?
            }
            IdentityProviderType::GoogleWorkspace => {
                GoogleWorkspaceSync::new()
                    .test_connection(&credentials)
                    .await?
            }
            IdentityProviderType::Okta => OktaSync::new().test_connection(&credentials).await?,
            IdentityProviderType::Workday => {
                WorkdaySync::new().test_connection(&credentials).await?
            }
            IdentityProviderType::ActiveDirectory => {
                // AD is push-based — just verify credentials exist
                ConnectionTestResult {
                    success: true,
                    response_time_ms: Some(0),
                    error: None,
                    user_count_sample: None,
                }
            }
        };

        Ok(result)
    }

    // NAN-1151 (3d): `push_users` (the AD /push handler) is retired. AD identity
    // now flows through the nano_enrich lane via the external collector, the
    // same as the pull providers — no in-app AD ingestion path remains.

    // ========================================================================
    // User Queries
    // ========================================================================

    pub async fn lookup_user_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<UserRecord>, IdentityServiceError> {
        Ok(self.repo.lookup_user_by_identifier(identifier).await?)
    }

    pub async fn list_users(
        &self,
        params: &ListUsersParams,
    ) -> Result<UserListResponse, IdentityServiceError> {
        Ok(self.repo.list_users(params).await?)
    }

    pub async fn get_user(&self, id: &str) -> Result<UserRecord, IdentityServiceError> {
        Ok(self.repo.get_user(id).await?)
    }

    pub async fn get_stats(&self) -> Result<IdentityStats, IdentityServiceError> {
        Ok(self.repo.get_stats().await?)
    }
}

#[cfg(test)]
mod nanostore_identity_tests {
    use super::*;

    #[derive(Debug)]
    struct AcceptAll;
    #[async_trait::async_trait]
    impl crate::identity::gate::IdentityNormalizer for AcceptAll {
        async fn check(
            &self,
            _records: &[serde_json::Value],
        ) -> Result<crate::identity::gate::NormalizerCheck, String> {
            Ok(Default::default())
        }
    }

    /// Stands for the VRL worker; the tests here compile only built-in normalizers.
    struct BuiltinOnly;
    #[async_trait::async_trait]
    impl IdentityNormalizerCompiler for BuiltinOnly {
        async fn compile(
            &self,
            normalize_vrl: &str,
            _origin: &NormalizerOrigin,
        ) -> Result<Box<dyn crate::identity::gate::IdentityNormalizer>, String> {
            let builtin = crate::identity::normalizers::BUILTIN_IDENTITY_NORMALIZERS
                .iter()
                .any(|n| n.normalize_vrl == normalize_vrl);
            builtin.then(|| Box::new(AcceptAll) as _).ok_or_else(|| "not built in".to_string())
        }
    }

    fn nanostore_service() -> IdentitySyncService {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        let repo = IdentityRepository::new_with_encryption(
            pool,
            crate::crypto::EncryptionService::new(&[7u8; 32]),
        );
        let lane = EnrichmentLaneClient::from_env_values(
            Some("http://127.0.0.1:18080"),
            None,
            None,
            None,
            None,
        );
        assert!(lane.is_nano_ocsf());
        assert_eq!(lane.ingest_url(), "http://127.0.0.1:18080/ingest");

        IdentitySyncService::new(repo, lane, Arc::new(BuiltinOnly))
    }

    /// NAN-6314 (f084): the database (unreachable here) holds enrichment parsers that anybody with
    /// `log_sources:edit` can save and enable; a sync does not even read them.
    #[tokio::test]
    async fn a_saved_enrichment_parser_does_not_change_a_nanostore_sync() {
        let service = nanostore_service();
        for provider in ["entra_id", "google_workspace", "okta", "workday"] {
            let gate = service.identity_gate(provider).await.expect(provider);
            assert_eq!(*gate.origin(), NormalizerOrigin::Builtin);
        }
    }

    #[tokio::test]
    async fn identity_service_in_nanostore_mode_skips_clickhouse_reconcile_without_vector_token() {
        let disabled = nanostore_service()
            .reconcile_stale_users("okta-main", chrono::Utc::now())
            .await
            .expect("nanostore reconcile must not hit ClickHouse");
        assert_eq!(disabled, 0);
    }
}
