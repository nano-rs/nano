// SPDX-License-Identifier: AGPL-3.0-or-later

//! Install/uninstall orchestration for marketplace enrichments
//!
//! Handles the lifecycle of installing an enrichment from the catalog:
//! - For Deno backend: creates a `custom_enrichments` row and links it
//! - For native backend: enables the underlying enrichment source
//! - For identity backend: enables the underlying identity provider
//! - Manages credential encryption/storage during install

use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

use super::error::MarketplaceError;
use super::repository::MarketplaceRepository;
use super::types::*;
use crate::crypto::EncryptionService;

// Install / uninstall / sync / update of the enterprise-only backends (Deno
// custom enrichments, integration collectors, agent enrichment providers). A
// child module so the open-core mirror strip removes the source, not just the
// build (NAN-5281); the `match` arms below are thin cfg-gated wiring.
#[cfg(feature = "enterprise")]
#[path = "install_service_enterprise.rs"]
mod enterprise;

/// Service for installing/uninstalling enrichments from the marketplace
pub struct MarketplaceInstallService {
    repository: MarketplaceRepository,
    encryption: EncryptionService,
    pool: PgPool,
}

impl MarketplaceInstallService {
    pub fn new(pool: PgPool) -> Self {
        Self {
            repository: MarketplaceRepository::new(pool.clone()),
            encryption: EncryptionService::from_env(),
            pool,
        }
    }

    pub fn with_encryption(pool: PgPool, encryption: EncryptionService) -> Self {
        Self {
            repository: MarketplaceRepository::new(pool.clone()),
            encryption,
            pool,
        }
    }

    /// Install an enrichment from the catalog
    pub async fn install(
        &self,
        slug: &str,
        request: &InstallRequest,
        #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))] user_id: Uuid,
    ) -> Result<MarketplaceCatalogEntry, MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;

        // NAN-4959: IPinfo Lite, ThreatFox and Tor come only from nano's signed
        // platform feed bundle; no direct fetcher installs for them.
        // NAN-4959 (P3-6): IPinfo Lite, ThreatFox, and Tor Exit Nodes remain served
        // exclusively by nano's signed platform feed bundle (not direct BulkFeed pulls).
        if super::platform_feed::bundle_feed_for_slug(&entry.slug).is_some() {
            return Err(MarketplaceError::ProvidedByPlatformFeed(entry.slug));
        }

        if entry.installed {
            return Err(MarketplaceError::AlreadyInstalled(slug.to_string()));
        }

        // NAN-4946: content installs only from nano's first-party catalogs.
        if let Some(repo_id) = entry.repository_id {
            let repo = self.repository.get_repo(repo_id).await?;
            super::first_party::validate_first_party_repo_url(&repo.url)?;
        }

        // Backend-specific install logic
        let backend: ExecutionBackend = entry
            .execution_backend
            .parse()
            .map_err(|e: String| MarketplaceError::Internal(e))?;

        // Open edition: refuse enterprise-only backends first — ahead of the
        // credential checks, so the caller learns the entry needs the
        // enterprise edition, and before anything is enabled or marked
        // installed, so a refusal leaves no partial install.
        #[cfg(not(feature = "enterprise"))]
        self.refuse_enterprise_only_backend(&entry, backend).await?;

        // Check credential requirements
        let req: CredentialRequirement = entry
            .requires_credential
            .parse()
            .unwrap_or(CredentialRequirement::None);

        // NAN-2189: a collector's credentials belong to an *instance*, not to
        // the catalog row — one operator can connect several vendor tenants,
        // each with its own token. Installing a collector only makes it
        // available to configure, so demanding credentials here would block the
        // install of every collector that needs them.
        // BulkFeed entries may supply credentials via either inline `credentials`
        // OR a vault `connection_id` (`cloud_credentials.id`).
        if backend != ExecutionBackend::Collector
            && req == CredentialRequirement::Required
            && request.credentials.is_none()
            && !(backend == ExecutionBackend::BulkFeed && request.connection_id.is_some())
        {
            return Err(MarketplaceError::CredentialRequired);
        }

        // Same validation the update path runs, before anything is written
        // (NAN-2343, NAN-4959).
        if let Some(ref creds) = request.credentials {
            validate_credential_values(&entry, creds)?;
        }

        // Encrypt credentials if provided. NAN-5284: a lookup's key lives in
        // the credentials store, bound to its threat-intel provider by the API
        // layer; the catalog keeps no copy.
        let (ciphertext, nonce) = if backend == ExecutionBackend::Lookup {
            (None, None)
        } else if let Some(ref creds) = request.credentials {
            let (ct, n) = self.encrypt_credentials(creds)?;
            (Some(ct), Some(n))
        } else {
            (None, None)
        };

        match backend {
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Deno => {
                self.install_deno_enrichment(&entry, request, user_id)
                    .await?;
            }
            // Refused above by `refuse_enterprise_only_backend`.
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Deno => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Custom enrichments".to_string(),
                ));
            }
            ExecutionBackend::Native => {
                self.install_native_enrichment(&entry).await?;
            }
            ExecutionBackend::Identity => {
                self.install_identity_enrichment(&entry).await?;
            }
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Collector => {
                // Nothing to provision. Unlike the other backends, a collector
                // has no shadow row in a subsystem table — the catalog row
                // already carries its code and manifest config, and the
                // operator creates `integration_instances` rows afterwards.
            }
            // Refused above by `refuse_enterprise_only_backend`.
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Collector => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Integration collectors".to_string(),
                ));
            }
            // NAN-5284: the API layer configures the threat-intel provider
            // right after this marks the entry installed (and rolls the
            // install back if that fails).
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Lookup => {}
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Lookup => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Threat-intel lookups".to_string(),
                ));
            }
            ExecutionBackend::BulkFeed => {
                self.install_bulk_feed(&entry, request).await?;
            }
        }

        // Mark as installed in catalog, storing encrypted credentials
        let updated = self
            .repository
            .set_installed(slug, true, ciphertext.as_deref(), nonce.as_deref())
            .await?;

        // NAN-2343: propagate install-time credentials into the backend's own
        // table. Without this a `download_url` typed into the install dialog
        // lived only as catalog ciphertext, leaving `enrichment_sources` with a
        // NULL URL while the UI reported the enrichment as configured.
        // Runs against `updated` so `installed`/`native_source_id` reflect the
        // row we just wrote.
        if let (Some(creds), false) = (&request.credentials, backend == ExecutionBackend::Lookup) {
            self.push_native_credentials(&updated, creds).await?;
        }

        info!(slug = %slug, backend = %backend, "Installed enrichment from marketplace");
        Ok(updated)
    }

    /// Uninstall an enrichment
    pub async fn uninstall(&self, slug: &str) -> Result<MarketplaceCatalogEntry, MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;

        if !entry.installed {
            return Err(MarketplaceError::NotInstalled(slug.to_string()));
        }

        let backend: ExecutionBackend = entry
            .execution_backend
            .parse()
            .map_err(|e: String| MarketplaceError::Internal(e))?;

        match backend {
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Deno => self.uninstall_deno_enrichment(&entry).await?,
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Deno => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Custom enrichments".to_string(),
                ));
            }
            ExecutionBackend::Native => {
                if let Some(ref source_id) = entry.native_source_id {
                    #[cfg(feature = "enterprise")]
                    let rows = self.disable_agent_provider(source_id).await?;

                    #[cfg(not(feature = "enterprise"))]
                    let rows = 0;

                    if rows == 0 {
                        // A download URL carrying a provider token (IPinfo
                        // `?token=`) is a credential; a public default URL stays.
                        sqlx::query("UPDATE enrichment_sources SET enabled = false, download_url = CASE WHEN download_url ~* '[?&]token=' THEN NULL ELSE download_url END WHERE id = $1")
                            .bind(source_id)
                            .execute(&self.pool)
                            .await?;
                    }
                }
            }
            ExecutionBackend::Identity => {
                if let Some(ref provider_id) = entry.identity_provider_id {
                    sqlx::query("UPDATE identity_providers SET enabled = false, credentials_encrypted = NULL WHERE id = $1")
                        .bind(provider_id)
                        .execute(&self.pool)
                        .await?;
                }
            }
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Collector => self.uninstall_collector(&entry).await?,
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Collector => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Integration collectors".to_string(),
                ));
            }
            // NAN-5284: the API layer removed the threat-intel provider first.
            ExecutionBackend::Lookup => {}
            ExecutionBackend::BulkFeed => {
                self.uninstall_bulk_feed(&entry).await?;
            }
        }

        let updated = self
            .repository
            .set_installed(slug, false, None, None)
            .await?;
        // NAN-4946: uninstall deletes the stored credentials (set_installed
        // keeps them by COALESCE for the install / configure paths).
        let updated = self.repository.clear_credentials(&updated.slug).await?;
        info!(slug = %slug, "Uninstalled enrichment from marketplace; credentials removed");
        Ok(updated)
    }

    /// Trigger data sync for an installed enrichment
    pub async fn trigger_sync(&self, slug: &str) -> Result<(), MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;

        // NAN-4959 (P3-6): IPinfo Lite, ThreatFox, and Tor Exit Nodes remain served
        // exclusively by nano's signed platform feed bundle (not direct BulkFeed pulls).
        if super::platform_feed::bundle_feed_for_slug(&entry.slug).is_some() {
            return Err(MarketplaceError::ProvidedByPlatformFeed(entry.slug));
        }

        if !entry.installed {
            return Err(MarketplaceError::NotInstalled(slug.to_string()));
        }

        let backend: ExecutionBackend = entry
            .execution_backend
            .parse()
            .map_err(|e: String| MarketplaceError::Internal(e))?;

        match backend {
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Deno => self.trigger_deno_sync(&entry).await?,
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Deno => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Custom enrichments".to_string(),
                ));
            }
            ExecutionBackend::Native => {
                // Native enrichments are synced via the enrichment scheduler,
                // which reads from enrichment_sources (not marketplace_catalog).
                // Set status to 'pending' which the scheduler treats as an
                // immediate sync request, bypassing auto_sync_enabled and interval checks.
                if let Some(ref source_id) = entry.native_source_id {
                    sqlx::query(
                        "UPDATE enrichment_sources SET last_sync_status = 'pending', updated_at = NOW() WHERE id = $1"
                    )
                        .bind(source_id)
                        .execute(&self.pool)
                        .await?;
                }
            }
            ExecutionBackend::Identity => {
                if let Some(ref provider_id) = entry.identity_provider_id {
                    sqlx::query(
                        "UPDATE identity_providers SET sync_status = 'pending' WHERE id = $1",
                    )
                    .bind(provider_id)
                    .execute(&self.pool)
                    .await?;
                }
            }
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Collector => self.trigger_collector_sync(&entry).await?,
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Collector => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Integration collectors".to_string(),
                ));
            }
            // NAN-5284: an on-demand lookup has nothing to sync.
            ExecutionBackend::Lookup => {
                return Err(MarketplaceError::Internal(
                    "on-demand threat-intel lookups have nothing to sync".to_string(),
                ));
            }
            ExecutionBackend::BulkFeed => {
                self.trigger_bulk_feed_sync(&entry).await?;
            }
        }

        Ok(())
    }

    /// Update an installed enrichment to the latest manifest version
    pub async fn update(&self, slug: &str) -> Result<MarketplaceCatalogEntry, MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;

        if !entry.installed {
            return Err(MarketplaceError::NotInstalled(slug.to_string()));
        }

        let backend: ExecutionBackend = entry
            .execution_backend
            .parse()
            .map_err(|e: String| MarketplaceError::Internal(e))?;

        match backend {
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Deno => self.update_deno_enrichment(&entry).await?,
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Deno => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Custom enrichments".to_string(),
                ));
            }
            ExecutionBackend::Native | ExecutionBackend::Identity | ExecutionBackend::Lookup => {
                // Native/identity enrichments and official lookups (the spec
                // ships in the binary) have no deployable code to update.
            }
            ExecutionBackend::BulkFeed => {
                self.update_bulk_feed(&entry).await?;
            }
            #[cfg(feature = "enterprise")]
            ExecutionBackend::Collector => {
                // The runtime reads code and manifest config straight off the
                // catalog row at run time, so repo sync has already applied the
                // update. Instances keep their credentials, config and cursors
                // across a version bump — which is the point of storing them
                // separately.
            }
            #[cfg(not(feature = "enterprise"))]
            ExecutionBackend::Collector => {
                return Err(MarketplaceError::EnterpriseRequired(
                    "Integration collectors".to_string(),
                ));
            }
        }

        // Bump installed_version to match manifest_version
        let updated = self.repository.update_installed_version(slug).await?;

        info!(slug = %slug, version = updated.manifest_version, "Updated enrichment to latest version");
        Ok(updated)
    }

    /// Update credentials for an installed enrichment.
    ///
    /// Returns early without writing if the request body contains no real
    /// credential material — i.e. every string value is empty or a masked
    /// sentinel placeholder like `***` or `••••••••`. NAN-1107: this guards
    /// against the configure flow re-POSTing the form (after an unrelated
    /// click such as Apply/Activate) with the masked-display value populated,
    /// which would otherwise re-encrypt the placeholder and silently destroy
    /// the previously saved real key. The frontend should never send those
    /// values, but pinning the contract here makes the data-loss class
    /// impossible to reintroduce via any future frontend regression.
    pub async fn update_credentials(
        &self,
        slug: &str,
        credentials: &serde_json::Value,
    ) -> Result<(), MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;

        // Validate BEFORE anything is persisted (NAN-2343), and ahead of the
        // masked/empty shortcut so `{"download_url": ""}` is refused rather
        // than reported saved (NAN-4959: native entries take no download URL).
        validate_credential_values(&entry, credentials)?;

        // NAN-4959: a bundle-provided feed takes no credentials (no direct pull).
        if super::platform_feed::bundle_feed_for_slug(&entry.slug).is_some()
            && !credentials_payload_is_masked_or_empty(credentials)
        {
            return Err(MarketplaceError::ProvidedByPlatformFeed(entry.slug));
        }

        if credentials_payload_is_masked_or_empty(credentials) {
            // Promoted from info! — under correct frontend operation the
            // handler skips calling us when no credentials field is in the
            // request. Reaching this branch means a frontend round-tripped
            // its stale masked-display state, which is the same upstream
            // bug class NAN-1107 was filed for. Worth a warn-level
            // breadcrumb so the next regression is loud, not silent.
            tracing::warn!(
                slug = %slug,
                "Skipping credential update — payload contains only empty values or masked placeholders (NAN-1107)"
            );
            return Ok(());
        }

        // NAN-5284: a lookup's credentials belong to its threat-intel
        // provider; the API layer routes them there and never reaches this.
        if entry.execution_backend == "lookup" {
            return Err(MarketplaceError::Internal(
                "threat-intel lookup credentials are configured on the provider".to_string(),
            ));
        }

        // Open edition: refuse before anything is persisted when the entry's
        // backend table is enterprise-only.
        #[cfg(not(feature = "enterprise"))]
        {
            let backend: ExecutionBackend = entry
                .execution_backend
                .parse()
                .map_err(|e: String| MarketplaceError::Internal(e))?;
            self.refuse_enterprise_only_backend(&entry, backend).await?;
        }

        // Encrypt and store on marketplace_catalog
        let (ciphertext, nonce) = self.encrypt_credentials(credentials)?;
        self.repository
            .update_catalog_config(slug, None, None, Some(&ciphertext), Some(&nonce))
            .await?;

        self.push_native_credentials(&entry, credentials).await?;

        // For identity providers, push credentials to identity_providers table
        if entry.execution_backend == "identity" {
            if let Some(ref provider_id) = entry.identity_provider_id {
                let identity_repo = crate::identity::IdentityRepository::new(self.pool.clone());
                identity_repo
                    .update_credentials(provider_id, credentials)
                    .await
                    .map_err(|e| {
                        MarketplaceError::Internal(format!(
                            "Failed to update identity credentials: {}",
                            e
                        ))
                    })?;
            }
        }

        Ok(())
    }

    // =========================================================================
    // Private helpers
    // =========================================================================

    /// Open core: the only backend table `push_native_credentials` writes
    /// (`agent_enrichment_providers`) is enterprise-only, and entries backed by
    /// it are refused up front by [`Self::refuse_enterprise_only_backend`], so
    /// there is nothing to push.
    #[cfg(not(feature = "enterprise"))]
    async fn push_native_credentials(
        &self,
        _entry: &MarketplaceCatalogEntry,
        _credentials: &serde_json::Value,
    ) -> Result<(), MarketplaceError> {
        Ok(())
    }

    /// Open core: refuse catalog entries whose backend lives in an
    /// enterprise-only table — Deno custom enrichments, integration
    /// collectors, and native entries backed by an agent enrichment provider
    /// (any native source that is not an `enrichment_sources` row). The web
    /// UI hides these entries in the open edition; this is the server-side
    /// guarantee. Called once per install / credential update, before any
    /// write.
    #[cfg(not(feature = "enterprise"))]
    async fn refuse_enterprise_only_backend(
        &self,
        entry: &MarketplaceCatalogEntry,
        backend: ExecutionBackend,
    ) -> Result<(), MarketplaceError> {
        let surface = match backend {
            ExecutionBackend::Deno => Some("Custom enrichments"),
            ExecutionBackend::Collector => Some("Integration collectors"),
            ExecutionBackend::Lookup => Some("Threat-intel lookups"),
            ExecutionBackend::Identity | ExecutionBackend::BulkFeed => None,
            ExecutionBackend::Native => match entry.native_source_id.as_deref() {
                None => None,
                Some(source_id) => {
                    let open_source: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM enrichment_sources WHERE id = $1)",
                    )
                    .bind(source_id)
                    .fetch_one(&self.pool)
                    .await?;
                    (!open_source).then_some("Agent enrichment providers")
                }
            },
        };
        match surface {
            Some(surface) => Err(MarketplaceError::EnterpriseRequired(surface.to_string())),
            None => Ok(()),
        }
    }

    /// Encrypt credentials JSON and return (ciphertext_bytes, nonce_string)
    fn encrypt_credentials(
        &self,
        credentials: &serde_json::Value,
    ) -> Result<(Vec<u8>, String), MarketplaceError> {
        let plaintext = serde_json::to_vec(credentials).map_err(|e| {
            MarketplaceError::Internal(format!("Failed to serialize credentials: {}", e))
        })?;
        let encrypted = self
            .encryption
            .encrypt(&plaintext)
            .map_err(|e| MarketplaceError::Internal(format!("Encryption failed: {}", e)))?;

        // Decode base64 ciphertext to raw bytes for bytea column
        let ciphertext_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &encrypted.ciphertext,
        )
        .map_err(|e| MarketplaceError::Internal(format!("Base64 decode failed: {}", e)))?;

        Ok((ciphertext_bytes, encrypted.nonce))
    }

    #[cfg(not(feature = "enterprise"))]
    async fn install_native_enrichment(
        &self,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        if let Some(ref source_id) = entry.native_source_id {
            let rows = sqlx::query(
                "UPDATE enrichment_sources SET enabled = true, last_sync_status = NULL, updated_at = NOW() WHERE id = $1",
            )
            .bind(source_id)
            .execute(&self.pool)
            .await?
            .rows_affected();
            if rows == 0 {
                return Err(MarketplaceError::Internal(format!(
                    "No enrichment source found with id '{}'",
                    source_id
                )));
            }
        }
        Ok(())
    }

    /// Install an identity-backed enrichment by enabling the provider
    async fn install_identity_enrichment(
        &self,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        if let Some(ref provider_id) = entry.identity_provider_id {
            sqlx::query("UPDATE identity_providers SET enabled = true WHERE id = $1")
                .bind(provider_id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    // =========================================================================
    // Unified Declarative `BulkFeed` Lifecycle
    // =========================================================================

    /// Extract and validate the declarative `BulkFeedSpec` from a catalog entry's `config`.
    fn extract_bulk_feed_yaml_and_spec(
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(String, crate::enrichment::bulk_feed::BulkFeedSpec), MarketplaceError> {
        let yaml = if let Some(raw) = entry
            .config
            .0
            .get("bulk_feed_yaml")
            .and_then(|v| v.as_str())
        {
            raw.to_string()
        } else if let Some(spec_val) = entry.config.0.get("bulk_feed_spec") {
            serde_yaml::to_string(spec_val).map_err(|e| {
                MarketplaceError::Internal(format!("serialize bulk_feed_spec to YAML: {e}"))
            })?
        } else {
            return Err(MarketplaceError::Internal(format!(
                "catalog entry '{}' has execution_backend = 'bulk_feed' but no bulk_feed_yaml",
                entry.slug
            )));
        };

        let spec = crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(&yaml).map_err(|e| {
            MarketplaceError::Internal(format!("invalid BulkFeedSpec for '{}': {e}", entry.slug))
        })?;
        // P2-14: enforce manifest slug == BulkFeedSpec slug so packs can never overwrite
        // sibling feed artifacts or orphan files on uninstall.
        if spec.slug != entry.slug {
            return Err(MarketplaceError::ManifestParseError(format!(
                "BulkFeedSpec slug '{}' does not match catalog entry slug '{}'",
                spec.slug, entry.slug
            )));
        }
        Ok((yaml, spec))
    }

    /// Return the conflicting installed bulk-feed slug if another enabled feed already
    /// claims `replaces_slot` (or owns the primary `ip_geo` slot when claiming `ip_geo`,
    /// P2-14 + R3-8).
    pub async fn find_slot_override_conflict(
        pool: &PgPool,
        slug: &str,
        replaces_slot: &str,
    ) -> Result<Option<String>, MarketplaceError> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT slug FROM bulk_feed_installs \
             WHERE enabled = true \
               AND (replaces_slot = $1 OR ($1 = 'ip_geo' AND slot = 'ip_geo')) \
               AND slug != $2 \
             LIMIT 1",
        )
        .bind(replaces_slot)
        .bind(slug)
        .fetch_optional(pool)
        .await?;
        Ok(existing.map(|(s,)| s))
    }

    /// Return the slug of another **enabled** `bulk_feed_installs` row that currently
    /// claims the shared `ip_geo` slot (via `replaces_slot = 'ip_geo'` or `slot = 'ip_geo'`,
    /// Fable R3-8).
    pub async fn find_active_ip_geo_owner(
        pool: &PgPool,
        exclude_slug: &str,
    ) -> Result<Option<String>, MarketplaceError> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT slug FROM bulk_feed_installs \
             WHERE enabled = true \
               AND (slot = 'ip_geo' OR replaces_slot = 'ip_geo') \
               AND slug != $1 \
             LIMIT 1",
        )
        .bind(exclude_slug)
        .fetch_optional(pool)
        .await?;
        Ok(existing.map(|(s,)| s))
    }

    /// Verify a vault `connection_id` exists AND belongs to an HTTP-compatible provider in
    /// [`crate::credentials::CONNECTOR_CREDENTIAL_PROVIDERS`] (Fable R3-10), rejecting SMTP,
    /// cloud-storage, ClickHouse, or database credentials with 422 `InvalidCredential`.
    async fn validate_bulk_feed_connection_id(&self, cid: Uuid) -> Result<(), MarketplaceError> {
        let cred_repo = crate::credentials::CredentialRepository::with_crypto(
            self.pool.clone(),
            self.encryption.clone(),
        );
        let cred = match cred_repo.get(cid).await {
            Ok(c) => c,
            Err(crate::credentials::CredentialRepositoryError::NotFound(_)) => {
                return Err(MarketplaceError::InvalidCredential {
                    field: "connection_id".to_string(),
                    reason: format!("Credential '{cid}' not found"),
                });
            }
            Err(e) => {
                return Err(MarketplaceError::Internal(format!(
                    "verify connection_id '{cid}': {e}"
                )));
            }
        };
        validate_bulk_feed_credential_provider(&cred.provider)
    }

    /// Execute a computed [`BulkFeedWithdrawPlan`] against NanoStore, ClickHouse,
    /// or the managed lookup table store (R2-9 + R3-8 + NAN-6430).
    async fn execute_bulk_feed_withdraw_plan(
        &self,
        slug: &str,
        slot: &str,
        lookup_table_name: Option<&str>,
        plan: BulkFeedWithdrawPlan,
        context: &str,
    ) -> Result<(), MarketplaceError> {
        if !plan.withdraw_own_slot && !plan.withdraw_ip_geo {
            return Ok(());
        }

        // NAN-6430: `lookup_table` BulkFeeds store rows in the lookup table store
        // (Postgres / ClickHouse), NEVER in NanoStore enrichment snaps or `ip_geo`.
        // P0-1: Only drop the lookup table when `lookup_tables_registry` explicitly
        // confirms `managed_by_bulk_feed_slug == Some(slug)`.
        if slot == "lookup_table" {
            if plan.withdraw_own_slot {
                if let Some(table_name) = lookup_table_name {
                    let owner = self.fetch_lookup_table_bulk_feed_owner(table_name).await?;
                    if !should_drop_managed_lookup_table(slug, owner.as_ref().map(|o| o.as_deref()))
                    {
                        info!(
                            slug = %slug,
                            table_name = %table_name,
                            "Skipping lookup table drop during bulk feed withdraw: table absent or not owned by this bulk feed"
                        );
                        return Ok(());
                    }
                    let lookup_service = self
                        .lookup_service_from_env()
                        .map_err(MarketplaceError::Internal)?;
                    match lookup_service.drop_table(table_name).await {
                        Ok(()) | Err(crate::lookup::LookupError::TableNotFound(_)) => {}
                        Err(crate::lookup::LookupError::TableInUse(_)) => {
                            // P2-3: Return 409 Conflict without leaking detection rule names.
                            return Err(MarketplaceError::Conflict(format!(
                                "Cannot {context} lookup_table bulk feed '{slug}': lookup table '{table_name}' is referenced by active detection rules"
                            )));
                        }
                        Err(e) => {
                            return Err(MarketplaceError::Internal(format!(
                                "failed deleting lookup table '{table_name}' for {context} bulk feed '{slug}': {e}"
                            )));
                        }
                    }
                }
            }
            return Ok(());
        }

        if plan.withdraw_own_slot {
            crate::enrichment::nano_feeds::remove_bulk_feed_nanostore(
                &self.pool,
                None,
                None,
                slug,
                plan.withdraw_ip_geo,
            )
            .await
            .map_err(|e| {
                MarketplaceError::Internal(format!(
                    "failed removing NanoStore artifacts for {context} bulk feed '{slug}': {e}"
                ))
            })?;
            if !crate::enrichment::nano_feeds::is_nano_ocsf_mode() {
                if let Some(loader) = Self::clickhouse_loader_from_env() {
                    let gen = chrono::Utc::now().timestamp_millis().max(1) as u64;
                    loader
                        .withdraw_bulk_feed_slot(
                            &self.pool,
                            slug,
                            slot,
                            plan.withdraw_ip_geo.then_some("ip_geo"),
                            gen,
                        )
                        .await
                        .map_err(|e| {
                            MarketplaceError::Internal(format!(
                                "failed withdrawing ClickHouse slot for {context} bulk feed '{slug}': {e}"
                            ))
                        })?;
                }
            }
        } else if plan.withdraw_ip_geo {
            crate::enrichment::nano_feeds::remove_bulk_ip_geo_override_nanostore(
                &self.pool,
                None,
                None,
                slug,
            )
            .await
            .map_err(|e| {
                MarketplaceError::Internal(format!(
                    "failed withdrawing NanoStore ip_geo override for {context} bulk feed '{slug}': {e}"
                ))
            })?;
            if !crate::enrichment::nano_feeds::is_nano_ocsf_mode() {
                if let Some(loader) = Self::clickhouse_loader_from_env() {
                    let gen = chrono::Utc::now().timestamp_millis().max(1) as u64;
                    loader
                        .withdraw_bulk_ip_geo_override(&self.pool, slug, gen)
                        .await
                        .map_err(|e| {
                            MarketplaceError::Internal(format!(
                                "failed withdrawing ClickHouse ip_geo override for {context} bulk feed '{slug}': {e}"
                            ))
                        })?;
                }
            }
        }
        Ok(())
    }

    /// Best-effort compensating DB cleanup when a PostgreSQL row mutation fails AFTER
    /// ClickHouse/NanoStore artifacts or the `ip_geo` override were already withdrawn (R3-14).
    /// Clears any stale `replaces_slot` claim and surfaces the partial failure cleanly.
    async fn compensate_post_withdraw_db_failure(
        &self,
        slug: &str,
        plan: BulkFeedWithdrawPlan,
        disable_row: bool,
        context: &str,
        db_err: &sqlx::Error,
    ) -> MarketplaceError {
        let reason = format!(
            "bulk feed '{slug}' {context} withdrew artifacts (own_slot={}, ip_geo={}) \
             before PostgreSQL update failed: {db_err}",
            plan.withdraw_own_slot, plan.withdraw_ip_geo
        );
        tracing::error!(
            slug = %slug,
            context,
            withdraw_own_slot = plan.withdraw_own_slot,
            withdraw_ip_geo = plan.withdraw_ip_geo,
            error = %db_err,
            "Post-withdraw DB mutation failed; attempting compensating cleanup to clear stale override claim"
        );
        let sql = if disable_row {
            COMPENSATE_POST_WITHDRAW_DISABLE_SQL
        } else {
            COMPENSATE_POST_WITHDRAW_CLEAR_SLOT_SQL
        };
        if let Err(comp_err) = sqlx::query(sql)
            .bind(slug)
            .bind(&reason)
            .execute(&self.pool)
            .await
        {
            tracing::error!(
                slug = %slug,
                context,
                error = %comp_err,
                "Compensating DB cleanup after bulk feed withdraw also failed"
            );
            return MarketplaceError::Internal(format!(
                "{reason} (compensating DB cleanup also failed: {comp_err})"
            ));
        }
        MarketplaceError::Internal(reason)
    }

    /// Return `true` when an installed `bulk_feed` has a bound vault `connection_id` AND
    /// the latest catalog entry's `bulk_feed_yaml` differs from the installed `spec_yaml`
    /// (P3-5: triggers re-verification of `credentials:use` on `update_enrichment`).
    pub async fn bulk_feed_spec_changed_with_connection(
        pool: &PgPool,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<bool, MarketplaceError> {
        let row: Option<(Option<Uuid>, String)> = sqlx::query_as(
            "SELECT connection_id, spec_yaml FROM bulk_feed_installs WHERE slug = $1",
        )
        .bind(&entry.slug)
        .fetch_optional(pool)
        .await?;
        let Some((Some(_cid), installed_yaml)) = row else {
            return Ok(false);
        };
        let next_yaml = entry
            .config
            .0
            .get("bulk_feed_yaml")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(!next_yaml.is_empty() && next_yaml != installed_yaml)
    }

    /// Hydrate `bulk_feed_install` state and sync status onto a slice of catalog entries
    /// in a single batched query (P2-25).
    pub async fn hydrate_bulk_feed_install_states(
        pool: &PgPool,
        entries: &mut [MarketplaceCatalogEntry],
    ) -> Result<(), MarketplaceError> {
        let slugs: Vec<String> = entries
            .iter()
            .filter(|e| e.execution_backend == "bulk_feed")
            .map(|e| e.slug.clone())
            .collect();
        if slugs.is_empty() {
            return Ok(());
        }
        let rows: Vec<BulkFeedInstallState> = sqlx::query_as(
            "SELECT slug, connection_id, slot, replaces_slot, enabled, \
                    last_sync_at, last_sync_status, last_sync_error, last_record_count \
             FROM bulk_feed_installs WHERE slug = ANY($1)",
        )
        .bind(&slugs)
        .fetch_all(pool)
        .await?;
        let by_slug: std::collections::HashMap<String, BulkFeedInstallState> =
            rows.into_iter().map(|r| (r.slug.clone(), r)).collect();
        for e in entries.iter_mut() {
            if e.execution_backend != "bulk_feed" {
                continue;
            }
            if let Some(state) = by_slug.get(&e.slug) {
                e.is_syncing = state.last_sync_status.as_deref() == Some("running");
                e.last_sync_at = state.last_sync_at;
                e.last_sync_status = state.last_sync_status.clone();
                e.last_error = state.last_sync_error.clone();
                e.record_count = state.last_record_count;
                e.bulk_feed_install = Some(state.clone());
            } else {
                e.bulk_feed_install = None;
            }
        }
        Ok(())
    }

    /// Single-entry variant of [`Self::hydrate_bulk_feed_install_states`] (P2-25).
    pub async fn hydrate_bulk_feed_install_state(
        pool: &PgPool,
        entry: &mut MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        Self::hydrate_bulk_feed_install_states(pool, std::slice::from_mut(entry)).await
    }

    /// True when a newly installed `bulk_feed` has all required auth available to kick
    /// off an initial sync immediately on install (P1-7).
    pub fn should_auto_sync_bulk_feed_on_install(
        entry: &MarketplaceCatalogEntry,
        request: &InstallRequest,
    ) -> bool {
        if entry.execution_backend != "bulk_feed" {
            return false;
        }
        if request.connection_id.is_some() || request.credentials.is_some() {
            return true;
        }
        Self::extract_bulk_feed_yaml_and_spec(entry)
            .map(|(_, spec)| matches!(spec.auth, crate::enrichment::bulk_feed::BulkFeedAuth::None))
            .unwrap_or(false)
    }

    /// Install a declarative `BulkFeed` into `bulk_feed_installs`, supporting optional
    /// vault `connection_id` and explicit opt-in `replaces_slot` override.
    ///
    /// P2-27: `replaces_slot` ALWAYS defaults to `None` on install unless the caller
    /// explicitly supplies a non-empty `request.replaces_slot`.
    async fn install_bulk_feed(
        &self,
        entry: &MarketplaceCatalogEntry,
        request: &InstallRequest,
    ) -> Result<(), MarketplaceError> {
        let (yaml, mut spec) = Self::extract_bulk_feed_yaml_and_spec(entry)?;

        if let Some(cid) = request.connection_id {
            self.validate_bulk_feed_connection_id(cid).await?;
        }

        // P2-27: Never silently inherit `replaces_slot` from pack YAML on install;
        // require explicit caller opt-in.
        spec.replaces_slot = None;
        if let Some(ref rep_raw) = request.replaces_slot {
            let trimmed = rep_raw.trim();
            if !trimmed.is_empty() {
                let parsed = crate::enrichment::bulk_feed::BulkFeedSlot::from_str_opt(trimmed)
                    .ok_or_else(|| MarketplaceError::InvalidCredential {
                        field: "replaces_slot".to_string(),
                        reason: format!(
                            "unsupported slot '{trimmed}' (expected ip_geo, ip_context, or ioc)"
                        ),
                    })?;
                spec.replaces_slot = Some(parsed);
            }
            spec.validate().map_err(|e| MarketplaceError::InvalidCredential {
                field: "replaces_slot".to_string(),
                reason: e.to_string(),
            })?;
        }

        let replaces_slot_str = spec.replaces_slot.map(|s| s.as_str().to_string());
        if spec.kind == crate::enrichment::bulk_feed::BulkFeedKind::LookupTable {
            if let Some(ref lt) = spec.lookup_table {
                self.check_lookup_table_ownership_conflict(&entry.slug, &lt.table_name)
                    .await?;
            }
        }
        if bulk_feed_claims_ip_geo(spec.slot.as_str(), replaces_slot_str.as_deref()) {
            let other_owner = Self::find_active_ip_geo_owner(&self.pool, &entry.slug).await?;
            check_ip_geo_owner_conflict(
                spec.slot.as_str(),
                replaces_slot_str.as_deref(),
                other_owner.as_deref(),
            )?;
        }
        if let Some(ref rep) = replaces_slot_str {
            if rep != "ip_geo" {
                if let Some(owner) =
                    Self::find_slot_override_conflict(&self.pool, &entry.slug, rep).await?
                {
                    return Err(MarketplaceError::AlreadyInstalled(format!(
                        "slot '{rep}' is already replaced by enabled bulk feed '{owner}'"
                    )));
                }
            }
        }

        let ready_for_initial_sync = Self::should_auto_sync_bulk_feed_on_install(entry, request);
        let initial_status: Option<&str> = ready_for_initial_sync.then_some("pending");
        let initial_next_sync: Option<chrono::DateTime<chrono::Utc>> =
            ready_for_initial_sync.then(chrono::Utc::now);

        let res = sqlx::query(
            r#"
            INSERT INTO bulk_feed_installs (
                slug, catalog_id, spec_yaml, connection_id, slot, replaces_slot, enabled,
                last_sync_status, next_sync_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, NOW())
            ON CONFLICT (slug) DO UPDATE SET
                catalog_id = EXCLUDED.catalog_id,
                spec_yaml = EXCLUDED.spec_yaml,
                connection_id = EXCLUDED.connection_id,
                slot = EXCLUDED.slot,
                replaces_slot = EXCLUDED.replaces_slot,
                enabled = true,
                last_sync_status = EXCLUDED.last_sync_status,
                next_sync_at = EXCLUDED.next_sync_at,
                updated_at = NOW()
            "#,
        )
        .bind(&entry.slug)
        .bind(entry.id)
        .bind(&yaml)
        .bind(request.connection_id)
        .bind(spec.slot.as_str())
        .bind(&replaces_slot_str)
        .bind(initial_status)
        .bind(initial_next_sync)
        .execute(&self.pool)
        .await;

        if let Err(err) = res {
            if is_unique_slot_override_violation(&err) {
                return Err(MarketplaceError::AlreadyInstalled(format!(
                    "slot '{}' is already owned by another enabled bulk feed",
                    replaces_slot_str
                        .as_deref()
                        .unwrap_or(spec.slot.as_str())
                )));
            }
            return Err(err.into());
        }

        Ok(())
    }

    /// Acquire the per-slug PostgreSQL advisory lock (`bulk_feed_slug_lock_id`) used to
    /// serialize sync, configure/disable, and uninstall for a single BulkFeed (P1-8, R2-9).
    /// Always acquired BEFORE ClickHouse `INSTALL_LOCK_ID` to maintain strict lock order.
    async fn acquire_bulk_feed_slug_lock(
        &self,
        slug: &str,
        entry_id: Uuid,
    ) -> Result<crate::platform_enrichment::consumer::InstallLease, MarketplaceError> {
        let lock_id = bulk_feed_slug_lock_id(slug);
        match crate::platform_enrichment::consumer::InstallLease::acquire_lock(
            &self.pool,
            lock_id,
        )
        .await
        {
            Ok(lease) => Ok(lease),
            Err(crate::platform_enrichment::consumer::ConsumerError::Busy) => {
                Err(MarketplaceError::SyncInProgress(entry_id))
            }
            Err(err) => Err(MarketplaceError::Internal(format!(
                "failed acquiring bulk feed sync lock for '{slug}': {err}"
            ))),
        }
    }

    /// Update `connection_id`, `clear_connection_id`, `replaces_slot`, or `enabled` for
    /// an installed `bulk_feed` (P2-14, P2-17, P2-25, R2-9).
    ///
    /// - Acquires the per-slug advisory lock so an in-flight sync cannot race and
    ///   re-publish artifacts after disable or `replaces_slot` change.
    /// - Withdraws ClickHouse/NanoStore overrides BEFORE mutating `bulk_feed_installs`
    ///   and propagates withdraw errors so a failed withdraw leaves the DB row intact
    ///   and retryable instead of orphaned in ClickHouse.
    /// - `replaces_slot == None` (omitted): preserves existing `replaces_slot` unchanged.
    /// - `replaces_slot == Some(None)` or `Some(Some(""))`: clears `replaces_slot`.
    /// - `replaces_slot == Some(Some(slot))`: validates & claims the slot (409 on conflict).
    /// - Toggling ONLY `replaces_slot` off withdraws ONLY the `ip_geo` override and keeps
    ///   the feed's own `ip_context` / `ioc` data intact (P2-17).
    pub async fn configure_bulk_feed(
        &self,
        slug: &str,
        connection_id: Option<Uuid>,
        clear_connection_id: bool,
        replaces_slot: Option<Option<&str>>,
        enabled: Option<bool>,
    ) -> Result<(), MarketplaceError> {
        let lease = self.acquire_bulk_feed_slug_lock(slug, Uuid::nil()).await?;
        let outcome = async {
            let existing: Option<(String, String, Option<String>, Option<Uuid>, bool)> = sqlx::query_as(
                "SELECT spec_yaml, slot, replaces_slot, connection_id, enabled FROM bulk_feed_installs WHERE slug = $1",
            )
            .bind(slug)
            .fetch_optional(&self.pool)
            .await?;

            let Some((spec_yaml, current_slot, current_replaces, current_conn, current_enabled)) = existing else {
                return Ok(());
            };

            if !clear_connection_id {
                if let Some(cid) = connection_id {
                    self.validate_bulk_feed_connection_id(cid).await?;
                }
            }

            let mut requested_replaces = current_replaces.clone();
            if let Some(rep_opt) = replaces_slot {
                let mut spec = crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(&spec_yaml)
                    .map_err(|e| MarketplaceError::Internal(format!("parse BulkFeedSpec: {e}")))?;
                spec.replaces_slot = match rep_opt.map(str::trim).filter(|s| !s.is_empty()) {
                    None => None,
                    Some(trimmed) => {
                        let parsed = crate::enrichment::bulk_feed::BulkFeedSlot::from_str_opt(trimmed)
                            .ok_or_else(|| MarketplaceError::InvalidCredential {
                                field: "replaces_slot".to_string(),
                                reason: format!("unsupported slot '{trimmed}'"),
                            })?;
                        Some(parsed)
                    }
                };
                spec.validate().map_err(|e| MarketplaceError::InvalidCredential {
                    field: "replaces_slot".to_string(),
                    reason: e.to_string(),
                })?;
                requested_replaces = spec.replaces_slot.map(|s| s.as_str().to_string());
            }

            let next_conn = if clear_connection_id {
                None
            } else {
                connection_id.or(current_conn)
            };
            let next_enabled = enabled.unwrap_or(current_enabled);

            // R3-8: Check whether another enabled row currently owns `ip_geo` so disabling or
            // editing a disabled/non-owning feed NEVER withdraws another enabled feed's active
            // `ip_geo` override. Disabling also always clears `replaces_slot` (`NULL`).
            let other_enabled_ip_geo_owner =
                Self::find_active_ip_geo_owner(&self.pool, slug).await?;
            let (next_replaces, withdraw_plan) = plan_bulk_feed_configure_withdraw(
                current_enabled,
                &current_slot,
                current_replaces.as_deref(),
                next_enabled,
                requested_replaces.as_deref(),
                other_enabled_ip_geo_owner.as_deref(),
            );

            if next_enabled {
                check_ip_geo_owner_conflict(
                    &current_slot,
                    next_replaces.as_deref(),
                    other_enabled_ip_geo_owner.as_deref(),
                )?;
                if let Some(ref rep) = next_replaces {
                    if rep != "ip_geo" {
                        if let Some(owner) =
                            Self::find_slot_override_conflict(&self.pool, slug, rep).await?
                        {
                            return Err(MarketplaceError::AlreadyInstalled(format!(
                                "slot '{rep}' is already replaced by enabled bulk feed '{owner}'"
                            )));
                        }
                    }
                }
            }

            // R2-9 + R3-8: Withdraw artifacts BEFORE mutating `bulk_feed_installs` and propagate
            // errors so a failed withdraw leaves the row intact and cleanly retryable.
            self.execute_bulk_feed_withdraw_plan(
                slug,
                &current_slot,
                None,
                withdraw_plan,
                "configure",
            )
            .await?;

            let enabled_override_or_conn = next_enabled
                && ((current_replaces.as_deref() != Some("ip_geo")
                    && next_replaces.as_deref() == Some("ip_geo"))
                    || (next_conn.is_some() && next_conn != current_conn)
                    || (!current_enabled && next_enabled));

            let res = if enabled_override_or_conn {
                sqlx::query(
                    "UPDATE bulk_feed_installs \
                     SET connection_id = $2, replaces_slot = $3, enabled = $4, \
                         next_sync_at = NOW(), updated_at = NOW() \
                     WHERE slug = $1",
                )
                .bind(slug)
                .bind(next_conn)
                .bind(&next_replaces)
                .bind(next_enabled)
                .execute(&self.pool)
                .await
            } else if !next_enabled {
                sqlx::query(
                    "UPDATE bulk_feed_installs \
                     SET connection_id = $2, replaces_slot = $3, enabled = $4, \
                         last_sync_status = CASE WHEN last_sync_status IN ('running', 'pending') \
                                                 THEN NULL ELSE last_sync_status END, \
                         updated_at = NOW() \
                     WHERE slug = $1",
                )
                .bind(slug)
                .bind(next_conn)
                .bind(&next_replaces)
                .bind(next_enabled)
                .execute(&self.pool)
                .await
            } else {
                sqlx::query(
                    "UPDATE bulk_feed_installs \
                     SET connection_id = $2, replaces_slot = $3, enabled = $4, updated_at = NOW() \
                     WHERE slug = $1",
                )
                .bind(slug)
                .bind(next_conn)
                .bind(&next_replaces)
                .bind(next_enabled)
                .execute(&self.pool)
                .await
            };

            if let Err(err) = res {
                if is_unique_slot_override_violation(&err) {
                    return Err(MarketplaceError::AlreadyInstalled(format!(
                        "slot '{}' is already owned by another enabled bulk feed",
                        next_replaces.as_deref().unwrap_or(&current_slot)
                    )));
                }
                if withdraw_plan.withdraw_ip_geo || withdraw_plan.withdraw_own_slot {
                    return Err(self
                        .compensate_post_withdraw_db_failure(
                            slug,
                            withdraw_plan,
                            !next_enabled,
                            "configure",
                            &err,
                        )
                        .await);
                }
                return Err(err.into());
            }

            if withdraw_plan.refresh_other_ip_geo_owner {
                if let Some(ref owner) = other_enabled_ip_geo_owner {
                    self.refresh_other_ip_geo_owner_next_sync(owner).await;
                }
            }

            Ok(())
        }
        .await;
        lease.release().await;
        outcome
    }

    /// Uninstall a declarative `BulkFeed`, removing NanoStore and ClickHouse artifacts
    /// and reverting the `ip_geo` slot back to `ipinfo_lite` if it was overridden.
    ///
    /// R2-9: Acquires the per-slug advisory lock so an in-flight sync cannot race and
    /// re-publish artifacts after removal, and withdraws artifacts BEFORE deleting the
    /// `bulk_feed_installs` row so a failed withdraw remains retryable.
    async fn uninstall_bulk_feed(
        &self,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        let lease = self
            .acquire_bulk_feed_slug_lock(&entry.slug, entry.id)
            .await?;
        let outcome = async {
            let row: Option<(String, Option<String>, String)> = sqlx::query_as(
                "SELECT slot, replaces_slot, spec_yaml FROM bulk_feed_installs WHERE slug = $1",
            )
            .bind(&entry.slug)
            .fetch_optional(&self.pool)
            .await?;

            let (slot, replaces_slot, spec_yaml) = match row {
                Some((s, r, y)) => (s, r, Some(y)),
                None => ("ip_context".to_string(), None, None),
            };
            let lookup_table_name = if slot == "lookup_table" {
                spec_yaml
                    .as_deref()
                    .and_then(|y| crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(y).ok())
                    .or_else(|| {
                        Self::extract_bulk_feed_yaml_and_spec(entry)
                            .ok()
                            .map(|(_, s)| s)
                    })
                    .and_then(|s| s.lookup_table.map(|lt| lt.table_name))
            } else {
                None
            };
            let other_enabled_ip_geo_owner =
                Self::find_active_ip_geo_owner(&self.pool, &entry.slug).await?;
            let withdraw_plan = plan_bulk_feed_uninstall_withdraw(
                &slot,
                replaces_slot.as_deref(),
                other_enabled_ip_geo_owner.as_deref(),
            );

            self.execute_bulk_feed_withdraw_plan(
                &entry.slug,
                &slot,
                lookup_table_name.as_deref(),
                withdraw_plan,
                "uninstall",
            )
            .await?;

            if let Err(err) = sqlx::query("DELETE FROM bulk_feed_installs WHERE slug = $1")
                .bind(&entry.slug)
                .execute(&self.pool)
                .await
            {
                if withdraw_plan.withdraw_ip_geo || withdraw_plan.withdraw_own_slot {
                    return Err(self
                        .compensate_post_withdraw_db_failure(
                            &entry.slug,
                            withdraw_plan,
                            true,
                            "uninstall",
                            &err,
                        )
                        .await);
                }
                return Err(err.into());
            }

            if withdraw_plan.refresh_other_ip_geo_owner {
                if let Some(ref owner) = other_enabled_ip_geo_owner {
                    self.refresh_other_ip_geo_owner_next_sync(owner).await;
                }
            }

            Ok(())
        }
        .await;
        lease.release().await;
        outcome
    }

    /// Best-effort prompt refresh of another enabled `ip_geo` owner whose shared `ip_geo`
    /// override was preserved when a disabling/uninstalling feed skipped withdrawal (P2-5 / R3-8).
    async fn refresh_other_ip_geo_owner_next_sync(&self, owner_slug: &str) {
        if let Err(err) = sqlx::query(REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL)
            .bind(owner_slug)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(
                owner_slug = %owner_slug,
                error = %err,
                "Failed scheduling prompt next_sync_at refresh for remaining enabled ip_geo owner"
            );
        }
    }

    /// Refresh an installed `bulk_feed_installs` spec from the latest synced catalog entry.
    async fn update_bulk_feed(
        &self,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        let (yaml, spec) = Self::extract_bulk_feed_yaml_and_spec(entry)?;
        if spec.kind == crate::enrichment::bulk_feed::BulkFeedKind::LookupTable {
            if let Some(ref lt) = spec.lookup_table {
                self.check_lookup_table_ownership_conflict(&entry.slug, &lt.table_name)
                    .await?;
            }
        }
        let res = sqlx::query(
            "UPDATE bulk_feed_installs SET spec_yaml = $2, slot = $3, updated_at = NOW() WHERE slug = $1",
        )
        .bind(&entry.slug)
        .bind(&yaml)
        .bind(spec.slot.as_str())
        .execute(&self.pool)
        .await;
        if let Err(err) = res {
            if is_unique_slot_override_violation(&err) {
                return Err(MarketplaceError::AlreadyInstalled(format!(
                    "slot '{}' is already owned by another enabled bulk feed",
                    spec.slot.as_str()
                )));
            }
            return Err(err.into());
        }
        Ok(())
    }

    /// Atomically claim a `bulk_feed_installs` row for sync (`last_sync_status = 'running'`),
    /// preventing concurrent clicks / scheduler runs from multiplying RAM (P1-8).
    ///
    /// Returns `Ok(Some(claimed_at))` with the exact `updated_at` lease timestamp when claimed,
    /// or `Ok(None)` when another sync is already running (within the 30-minute stale-run
    /// recovery window). Passing `claimed_at` to [`Self::run_claimed_bulk_feed_sync`] ensures
    /// a lock-busy reset can only clear the specific lease we just claimed (P3-11).
    pub async fn try_claim_bulk_feed_sync(
        &self,
        slug: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, MarketplaceError> {
        let row: Option<(bool,)> =
            sqlx::query_as("SELECT enabled FROM bulk_feed_installs WHERE slug = $1")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await?;
        let Some((enabled,)) = row else {
            return Err(MarketplaceError::NotInstalled(slug.to_string()));
        };
        if !enabled {
            return Err(MarketplaceError::Internal(format!(
                "BulkFeed '{slug}' is disabled"
            )));
        }

        let claimed: Option<(chrono::DateTime<chrono::Utc>,)> = sqlx::query_as(
            "UPDATE bulk_feed_installs \
             SET last_sync_status = 'running', last_sync_error = NULL, updated_at = NOW() \
             WHERE slug = $1 \
               AND enabled = true \
               AND (COALESCE(last_sync_status, '') != 'running' \
                    OR updated_at < NOW() - INTERVAL '30 minutes') \
             RETURNING updated_at",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        Ok(claimed.map(|(ts,)| ts))
    }

    /// Execute a full streaming fetch -> compile -> distribute cycle for an installed `BulkFeed`,
    /// claiming the row atomically first (returning `SyncInProgress` if already running).
    async fn trigger_bulk_feed_sync(
        &self,
        entry: &MarketplaceCatalogEntry,
    ) -> Result<(), MarketplaceError> {
        let Some(claimed_at) = self.try_claim_bulk_feed_sync(&entry.slug).await? else {
            return Err(MarketplaceError::SyncInProgress(entry.id));
        };
        self.run_claimed_bulk_feed_sync(&entry.slug, claimed_at).await
    }

    /// Execute a BulkFeed sync after the caller has already atomically claimed
    /// `last_sync_status = 'running'` via [`Self::try_claim_bulk_feed_sync`].
    ///
    /// Acquires a per-slug PostgreSQL advisory lock, computes hard expiry
    /// (`now + max(3 * schedule_period, 7 days)`), and guarantees that EVERY error
    /// path transitions `last_sync_status` to `'failed'` with `next_sync_at` updated.
    pub async fn run_claimed_bulk_feed_sync(
        &self,
        slug: &str,
        claimed_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), MarketplaceError> {
        let lock_id = bulk_feed_slug_lock_id(slug);
        let lease = match crate::platform_enrichment::consumer::InstallLease::acquire_lock(
            &self.pool,
            lock_id,
        )
        .await
        {
            Ok(lease) => lease,
            Err(crate::platform_enrichment::consumer::ConsumerError::Busy) => {
                // R3-14 + P3-11: Caller already claimed `last_sync_status = 'running'` at
                // `claimed_at`. Only reset the exact lease we just claimed (matching `updated_at`),
                // with a bounded backoff on `next_sync_at` so a genuinely running long sync
                // holding the advisory lock is never hot-looped or clobbered.
                self.reset_claimed_bulk_feed_sync_on_lock_busy(slug, claimed_at)
                    .await;
                return Err(MarketplaceError::SyncInProgress(Uuid::nil()));
            }
            Err(err) => {
                let msg = format!("failed acquiring bulk feed sync lock for '{slug}': {err}");
                self.record_bulk_feed_sync_failure(slug, &msg, None).await;
                return Err(MarketplaceError::Internal(msg));
            }
        };

        let outcome = self.execute_claimed_bulk_feed_sync_inner(slug).await;
        if let Err(ref err) = outcome {
            // R3-14 defense-in-depth: if an early DB error returned before `record_bulk_feed_sync_failure`,
            // ensure `last_sync_status` is never stranded at `'running'` for 30 minutes.
            let _ = sqlx::query(
                "UPDATE bulk_feed_installs \
                 SET last_sync_at = NOW(), last_sync_status = 'failed', last_sync_error = $2, \
                     next_sync_at = COALESCE(next_sync_at, NOW() + INTERVAL '15 minutes'), \
                     updated_at = NOW() \
                 WHERE slug = $1 AND last_sync_status = 'running'",
            )
            .bind(slug)
            .bind(err.to_string())
            .execute(&self.pool)
            .await;
        }
        lease.release().await;
        outcome
    }

    async fn reset_claimed_bulk_feed_sync_on_lock_busy(
        &self,
        slug: &str,
        claimed_at: chrono::DateTime<chrono::Utc>,
    ) {
        if let Err(err) = sqlx::query(RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL)
            .bind(slug)
            .bind(claimed_at)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(
                slug = %slug,
                error = %err,
                "Failed resetting claimed BulkFeed 'running' state after losing per-slug lock"
            );
        }
    }

    async fn record_bulk_feed_sync_failure(
        &self,
        slug: &str,
        msg: &str,
        next_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        let _ = sqlx::query(
            "UPDATE bulk_feed_installs \
             SET last_sync_at = NOW(), last_sync_status = 'failed', last_sync_error = $2, \
                 next_sync_at = COALESCE($3, NOW() + INTERVAL '15 minutes'), updated_at = NOW() \
             WHERE slug = $1",
        )
        .bind(slug)
        .bind(msg)
        .bind(next_sync_at)
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "UPDATE marketplace_catalog \
             SET last_sync_at = NOW(), last_sync_status = 'failed', last_error = $2, updated_at = NOW() \
             WHERE slug = $1",
        )
        .bind(slug)
        .bind(msg)
        .execute(&self.pool)
        .await;
    }

    async fn execute_claimed_bulk_feed_sync_inner(&self, slug: &str) -> Result<(), MarketplaceError> {
        let entry = self.repository.get_catalog_entry(slug).await?;
        let row: Option<(String, Option<Uuid>, Option<String>, bool)> = sqlx::query_as(
            "SELECT spec_yaml, connection_id, replaces_slot, enabled FROM bulk_feed_installs WHERE slug = $1",
        )
        .bind(&entry.slug)
        .fetch_optional(&self.pool)
        .await?;

        let Some((spec_yaml, connection_id, replaces_slot_db, enabled)) = row else {
            return Err(MarketplaceError::NotInstalled(entry.slug.clone()));
        };
        if !enabled {
            let msg = format!("BulkFeed '{}' is disabled", entry.slug);
            self.record_bulk_feed_sync_failure(&entry.slug, &msg, None).await;
            return Err(MarketplaceError::Internal(msg));
        }

        let mut spec = match crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(&spec_yaml) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("invalid BulkFeedSpec: {e}");
                self.record_bulk_feed_sync_failure(&entry.slug, &msg, None).await;
                return Err(MarketplaceError::Internal(msg));
            }
        };
        spec.replaces_slot = replaces_slot_db
            .as_deref()
            .and_then(crate::enrichment::bulk_feed::BulkFeedSlot::from_str_opt);

        let now = chrono::Utc::now();
        let next_sync_at = crate::enrichment::bulk_feed::next_bulk_feed_sync_after(&spec.schedule, now);
        let failure_retry_at = Some(
            next_sync_at
                .map(|t| t.max(now + chrono::Duration::minutes(15)))
                .unwrap_or_else(|| now + chrono::Duration::minutes(15)),
        );

        // Resolve credentials: connection_id (fail-closed) > marketplace_catalog encrypted credentials.
        let mut creds = std::collections::HashMap::<String, String>::new();
        if let Some(cid) = connection_id {
            let cred_repo = crate::credentials::CredentialRepository::with_crypto(
                self.pool.clone(),
                self.encryption.clone(),
            );
            // R3-10 defense-in-depth: re-verify provider allow-list before decrypting.
            let cred_meta = match cred_repo.get(cid).await {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!(
                        "failed loading linked vault credential '{cid}' for bulk feed '{}': {e}",
                        entry.slug
                    );
                    self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                        .await;
                    return Err(MarketplaceError::Internal(msg));
                }
            };
            if let Err(err) = validate_bulk_feed_credential_provider(&cred_meta.provider) {
                let msg = err.to_string();
                self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                    .await;
                return Err(err);
            }
            let raw_val = match cred_repo.get_decrypted(cid).await {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!(
                        "failed decrypting linked vault credential '{cid}' for bulk feed '{}': {e}",
                        entry.slug
                    );
                    self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                        .await;
                    return Err(MarketplaceError::Internal(msg));
                }
            };
            let _ = cred_repo.mark_used(cid).await;
            if let Some(obj) = raw_val.as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        creds.insert(k.clone(), s.to_string());
                    }
                }
            }
        } else if let (Some(ct), Some(nonce)) = (
            entry.credentials_encrypted.as_deref(),
            entry.credentials_nonce.as_deref(),
        ) {
            creds = match self.encryption.decrypt_credentials_bytea(ct, nonce) {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!(
                        "failed decrypting catalog credentials for '{}': {e}",
                        entry.slug
                    );
                    self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                        .await;
                    return Err(MarketplaceError::Internal(msg));
                }
            };
        }

        // P1-7: always stamp hard expiry = now + max(3 * schedule_period, 7 days).
        let hard_expiry = spec.compute_hard_expiry(now);
        let compiled = match crate::enrichment::bulk_feed::fetch_and_compile_bulk_feed(
            &spec,
            &creds,
            now,
            Some(hard_expiry),
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                let msg = err.to_string();
                self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                    .await;
                return Err(MarketplaceError::Internal(msg));
            }
        };

        // R2-9: Re-check `bulk_feed_installs` immediately before publishing artifacts so an
        // in-flight sync never publishes for a feed that was uninstalled, disabled, or had its
        // `replaces_slot` modified mid-download.
        let pre_publish_row: Option<(bool, Option<String>)> = sqlx::query_as(
            "SELECT enabled, replaces_slot FROM bulk_feed_installs WHERE slug = $1",
        )
        .bind(&entry.slug)
        .fetch_optional(&self.pool)
        .await?;
        let pre_publish_view = pre_publish_row
            .as_ref()
            .map(|(en, rep)| (*en, rep.as_deref()));
        match evaluate_pre_publish_install_state(pre_publish_view, replaces_slot_db.as_deref()) {
            PrePublishAction::Proceed => {}
            PrePublishAction::AbortUninstalled => {
                info!(
                    slug = %entry.slug,
                    "Aborting BulkFeed publish: feed was uninstalled mid-download"
                );
                return Ok(());
            }
            PrePublishAction::AbortDisabled => {
                info!(
                    slug = %entry.slug,
                    "Aborting BulkFeed publish: feed was disabled mid-download"
                );
                let _ = sqlx::query(
                    "UPDATE bulk_feed_installs \
                     SET last_sync_status = NULL, updated_at = NOW() \
                     WHERE slug = $1 AND enabled = false AND last_sync_status = 'running'",
                )
                .bind(&entry.slug)
                .execute(&self.pool)
                .await;
                return Ok(());
            }
            PrePublishAction::AbortReplacesSlotChanged => {
                info!(
                    slug = %entry.slug,
                    expected_replaces_slot = ?replaces_slot_db,
                    actual_replaces_slot = ?pre_publish_row.as_ref().and_then(|(_, r)| r.as_ref()),
                    "Aborting BulkFeed publish: replaces_slot changed mid-download; rescheduling"
                );
                let _ = sqlx::query(
                    "UPDATE bulk_feed_installs \
                     SET last_sync_status = 'pending', next_sync_at = NOW(), updated_at = NOW() \
                     WHERE slug = $1 AND enabled = true AND last_sync_status = 'running'",
                )
                .bind(&entry.slug)
                .execute(&self.pool)
                .await;
                return Ok(());
            }
        }

        let generation = now.timestamp_millis().max(1) as u64;
        let distribute_res: Result<(i64, String), String> = match compiled {
            crate::enrichment::bulk_feed::CompiledBulkFeed::IpCidr {
                snap,
                zstd_bytes,
                record_count,
                sha256,
            } => {
                let write_ip_geo = spec.slot == crate::enrichment::bulk_feed::BulkFeedSlot::IpGeo
                    || spec.replaces_slot
                        == Some(crate::enrichment::bulk_feed::BulkFeedSlot::IpGeo);
                let write_ip_context =
                    spec.slot == crate::enrichment::bulk_feed::BulkFeedSlot::IpContext;

                async {
                    crate::enrichment::nano_feeds::publish_bulk_ip_snap_nanostore(
                        &self.pool,
                        None,
                        None,
                        &spec.slug,
                        write_ip_geo,
                        write_ip_context,
                        zstd_bytes,
                    )
                    .await?;

                    if !crate::enrichment::nano_feeds::is_nano_ocsf_mode() {
                        if let Some(loader) = Self::clickhouse_loader_from_env() {
                            let rep_str = spec.replaces_slot.map(|s| s.as_str());
                            if write_ip_context {
                                loader
                                    .load_bulk_ip_context_snap(
                                        &self.pool,
                                        &snap,
                                        &spec.slug,
                                        generation,
                                        rep_str,
                                    )
                                    .await
                                    .map_err(|e| format!("ClickHouse ip_context load failed: {e}"))?;
                            }
                            if write_ip_geo {
                                loader
                                    .load_bulk_ip_geo_snap(
                                        &self.pool,
                                        &snap,
                                        &spec.slug,
                                        generation,
                                        rep_str,
                                    )
                                    .await
                                    .map_err(|e| format!("ClickHouse ip_geo load failed: {e}"))?;
                            }
                        }
                    }
                    Ok((record_count as i64, sha256))
                }
                .await
            }
            crate::enrichment::bulk_feed::CompiledBulkFeed::Ioc {
                doc,
                record_count,
                sha256,
                ..
            } => {
                async {
                    crate::enrichment::nano_feeds::publish_bulk_ioc_feed_nanostore(
                        &self.pool,
                        None,
                        None,
                        &spec.slug,
                        &doc,
                    )
                    .await?;

                    if !crate::enrichment::nano_feeds::is_nano_ocsf_mode() {
                        if let Some(loader) = Self::clickhouse_loader_from_env() {
                            loader
                                .load_bulk_ioc_doc(
                                    &self.pool,
                                    &doc,
                                    &spec.slug,
                                    generation,
                                    Some(hard_expiry),
                                )
                                .await
                                .map_err(|e| format!("ClickHouse bulk IOC load failed: {e}"))?;
                        }
                    }
                    Ok((record_count as i64, sha256))
                }
                .await
            }
            crate::enrichment::bulk_feed::CompiledBulkFeed::LookupTable {
                table_name,
                description,
                columns: declared_columns,
                rows,
                sha256,
                record_count,
            } => {
                let primary_key = spec
                    .lookup_table
                    .as_ref()
                    .and_then(|lt| lt.primary_key.clone());
                async {
                    let lookup_service = self.lookup_service_from_env()?;
                    let detected = crate::lookup::LookupService::detect_column_types(&rows, None);
                    // P2-2: Project strictly `declared_columns` in declared order when present
                    // (never appending extra undeclared columns).
                    let mut by_name: std::collections::HashMap<String, crate::lookup::LookupColumn> =
                        detected.into_iter().map(|c| (c.name.clone(), c)).collect();
                    let ordered_columns: Vec<crate::lookup::LookupColumn> =
                        if !declared_columns.is_empty() {
                            declared_columns
                                .iter()
                                .map(|col| {
                                    by_name
                                        .remove(col)
                                        .unwrap_or_else(|| crate::lookup::LookupColumn::text(col, true))
                                })
                                .collect()
                        } else {
                            let mut cols: Vec<crate::lookup::LookupColumn> =
                                by_name.into_values().collect();
                            cols.sort_by(|a, b| a.name.cmp(&b.name));
                            cols
                        };

                    let effective_pk = primary_key
                        .filter(|pk| ordered_columns.iter().any(|c| &c.name == pk));

                    let new_table = crate::lookup::NewLookupTable {
                        name: table_name.clone(),
                        description,
                        columns: ordered_columns,
                        primary_key: effective_pk,
                    };

                    let exists = lookup_service
                        .table_exists(&table_name)
                        .await
                        .map_err(|e| format!("check lookup table '{table_name}': {e}"))?;

                    if exists {
                        // P0-1: Assert this BulkFeed owns the existing registry row before
                        // replacing so we can NEVER overwrite a user-managed or sibling table.
                        let owner = self
                            .fetch_lookup_table_bulk_feed_owner(&table_name)
                            .await
                            .map_err(|e| format!("check lookup table ownership for '{table_name}': {e}"))?;
                        if !should_drop_managed_lookup_table(
                            &spec.slug,
                            owner.as_ref().map(|o| o.as_deref()),
                        ) {
                            return Err(format!(
                                "refusing to replace lookup table '{table_name}': table is not owned by bulk feed '{}'",
                                spec.slug
                            ));
                        }
                        // Atomic staging + swap: searches never observe an empty table during refresh.
                        lookup_service
                            .replace_table(new_table, rows)
                            .await
                            .map_err(|e| format!("replace lookup table '{table_name}': {e}"))?;
                        self.stamp_lookup_table_bulk_feed_owner(&table_name, &spec.slug)
                            .await?;
                    } else {
                        match lookup_service.create_table(new_table.clone(), None).await {
                            Ok(_) => {
                                // P0-1: Stamp ownership immediately after creating the registry row.
                                if let Err(e) = self
                                    .stamp_lookup_table_bulk_feed_owner(&table_name, &spec.slug)
                                    .await
                                {
                                    // Best-effort cleanup so an unowned empty table is never stranded.
                                    let _ = lookup_service.drop_table(&table_name).await;
                                    return Err(e);
                                }
                                if let Err(e) = lookup_service.insert_records(&table_name, rows).await {
                                    // Best-effort cleanup so a failed first load never leaves an empty table behind.
                                    let _ = lookup_service.drop_table(&table_name).await;
                                    return Err(format!(
                                        "populate lookup table '{table_name}': {e}"
                                    ));
                                }
                            }
                            Err(crate::lookup::LookupError::TableAlreadyExists(_)) => {
                                // Concurrent creation race: verify ownership BEFORE replacing.
                                let owner = self
                                    .fetch_lookup_table_bulk_feed_owner(&table_name)
                                    .await
                                    .map_err(|e| {
                                        format!("check lookup table ownership for '{table_name}': {e}")
                                    })?;
                                if !should_drop_managed_lookup_table(
                                    &spec.slug,
                                    owner.as_ref().map(|o| o.as_deref()),
                                ) {
                                    return Err(format!(
                                        "refusing to replace lookup table '{table_name}': table is not owned by bulk feed '{}'",
                                        spec.slug
                                    ));
                                }
                                lookup_service
                                    .replace_table(new_table, rows)
                                    .await
                                    .map_err(|e| {
                                        format!("replace lookup table '{table_name}': {e}")
                                    })?;
                                self.stamp_lookup_table_bulk_feed_owner(&table_name, &spec.slug)
                                    .await?;
                            }
                            Err(e) => {
                                return Err(format!("create lookup table '{table_name}': {e}"));
                            }
                        }
                    }

                    Ok((record_count as i64, sha256))
                }
                .await
            }
        };

        let (record_count, sha256) = match distribute_res {
            Ok(pair) => pair,
            Err(msg) => {
                self.record_bulk_feed_sync_failure(&entry.slug, &msg, failure_retry_at)
                    .await;
                return Err(MarketplaceError::Internal(msg));
            }
        };

        sqlx::query(
            "UPDATE bulk_feed_installs \
             SET last_sync_at = NOW(), last_sync_status = 'success', last_sync_error = NULL, \
                 last_record_count = $2, last_artifact_sha256 = $3, next_sync_at = $4, updated_at = NOW() \
             WHERE slug = $1",
        )
        .bind(&entry.slug)
        .bind(record_count)
        .bind(&sha256)
        .bind(next_sync_at)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "UPDATE marketplace_catalog \
             SET last_sync_at = NOW(), last_sync_status = 'success', last_error = NULL, \
                 record_count = $2, updated_at = NOW() \
             WHERE slug = $1",
        )
        .bind(&entry.slug)
        .bind(record_count)
        .execute(&self.pool)
        .await?;

        info!(
            slug = %entry.slug,
            record_count,
            sha256 = %sha256,
            hard_expiry = %hard_expiry.to_rfc3339(),
            next_sync_at = ?next_sync_at,
            "Declarative BulkFeed sync completed"
        );
        Ok(())
    }

    /// Leader-elected periodic scheduler tick for `nanosiem-jobs` (P1-7):
    /// polls `bulk_feed_installs` for enabled feeds that are pending or due per their
    /// cron `schedule` and executes them sequentially under atomic claims.
    pub async fn run_due_bulk_feed_syncs(&self, airgap: bool) -> Result<usize, MarketplaceError> {
        if airgap {
            return Ok(0);
        }
        #[derive(sqlx::FromRow)]
        struct DueCandidate {
            slug: String,
            spec_yaml: String,
            last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
            last_sync_status: Option<String>,
            next_sync_at: Option<chrono::DateTime<chrono::Utc>>,
        }

        let candidates: Vec<DueCandidate> = sqlx::query_as(
            "SELECT slug, spec_yaml, last_sync_at, last_sync_status, next_sync_at \
             FROM bulk_feed_installs \
             WHERE enabled = true \
             ORDER BY COALESCE(next_sync_at, last_sync_at, created_at) ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let now = chrono::Utc::now();
        let mut synced = 0usize;
        for cand in candidates {
            let due = is_bulk_feed_candidate_due(
                cand.last_sync_status.as_deref(),
                cand.next_sync_at,
                cand.last_sync_at,
                &cand.spec_yaml,
                &cand.slug,
                now,
            );
            if !due {
                continue;
            }
            match self.try_claim_bulk_feed_sync(&cand.slug).await {
                Ok(Some(claimed_at)) => {
                    if let Err(err) = self
                        .run_claimed_bulk_feed_sync(&cand.slug, claimed_at)
                        .await
                    {
                        tracing::warn!(
                            slug = %cand.slug,
                            error = %err,
                            "Scheduled BulkFeed sync failed"
                        );
                    } else {
                        synced += 1;
                    }
                }
                Ok(None) => {
                    tracing::debug!(
                        slug = %cand.slug,
                        "Skipping scheduled BulkFeed sync: already running"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        slug = %cand.slug,
                        error = %err,
                        "Failed claiming scheduled BulkFeed sync"
                    );
                }
            }
        }
        Ok(synced)
    }

    /// Build a `clickhouse::Client` from standard ClickHouse environment variables
    /// (`None` if `CLICKHOUSE_URL` is unset).
    fn clickhouse_client_from_env() -> Option<clickhouse::Client> {
        let url = std::env::var("CLICKHOUSE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let db = std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "nanosiem".to_string());
        let user = std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "nanosiem".to_string());
        let password = std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default();
        let mut ch = crate::db::clickhouse_transport::client()
            .with_url(&url)
            .with_database(&db)
            .with_user(&user);
        if !password.is_empty() {
            ch = ch.with_password(&password);
        }
        Some(ch)
    }

    /// Query `lookup_tables_registry.managed_by_bulk_feed_slug` for `table_name`.
    /// Returns `None` if no registry row exists, `Some(None)` if user-managed, or
    /// `Some(Some(slug))` if managed by a BulkFeed (NAN-6430 P0-1).
    async fn fetch_lookup_table_bulk_feed_owner(
        &self,
        table_name: &str,
    ) -> Result<Option<Option<String>>, MarketplaceError> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT managed_by_bulk_feed_slug FROM lookup_tables_registry WHERE name = $1",
        )
        .bind(table_name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(owner,)| owner))
    }

    /// Find another installed `lookup_table` BulkFeed (`slug != $1`) whose spec targets
    /// `table_name` (NAN-6430 P0-1).
    async fn find_sibling_lookup_table_claimant(
        &self,
        slug: &str,
        table_name: &str,
    ) -> Result<Option<String>, MarketplaceError> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT slug, spec_yaml FROM bulk_feed_installs WHERE slot = 'lookup_table' AND slug != $1",
        )
        .bind(slug)
        .fetch_all(&self.pool)
        .await?;
        for (other_slug, yaml) in rows {
            if let Ok(other_spec) = crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(&yaml) {
                if other_spec
                    .lookup_table
                    .as_ref()
                    .is_some_and(|lt| lt.table_name == table_name)
                {
                    return Ok(Some(other_slug));
                }
            }
        }
        Ok(None)
    }

    /// Fail closed with `409 Conflict` if `table_name` is already owned by a user or
    /// claimed by another `lookup_table` BulkFeed (NAN-6430 P0-1).
    async fn check_lookup_table_ownership_conflict(
        &self,
        slug: &str,
        table_name: &str,
    ) -> Result<(), MarketplaceError> {
        let registry_owner = self.fetch_lookup_table_bulk_feed_owner(table_name).await?;
        let sibling = self
            .find_sibling_lookup_table_claimant(slug, table_name)
            .await?;
        check_lookup_table_owner(
            slug,
            table_name,
            registry_owner.as_ref().map(|o| o.as_deref()),
            sibling.as_deref(),
        )
    }

    /// Stamp `managed_by_bulk_feed_slug = slug` on `lookup_tables_registry`, failing
    /// closed if another owner holds the row (NAN-6430 P0-1).
    async fn stamp_lookup_table_bulk_feed_owner(
        &self,
        table_name: &str,
        slug: &str,
    ) -> Result<(), String> {
        let res = sqlx::query(STAMP_LOOKUP_TABLE_BULK_FEED_OWNER_SQL)
            .bind(table_name)
            .bind(slug)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("stamp managed_by_bulk_feed_slug on '{table_name}': {e}"))?;
        if res.rows_affected() != 1 {
            return Err(format!(
                "refusing to claim lookup table '{table_name}' for bulk feed '{slug}': table missing or owned by another principal"
            ));
        }
        Ok(())
    }

    /// Resolve the effective [`LookupService`] using the exact same mode-aware backend
    /// selection (`LookupStorageBackend::from_env_for_mode(is_nano_ocsf_mode())`):
    /// PostgreSQL on `nano/spool`, ClickHouse/PostgreSQL on dual-mode.
    fn lookup_service_from_env(&self) -> Result<crate::lookup::LookupService, String> {
        let backend = crate::lookup::LookupStorageBackend::from_env_for_mode(
            crate::enrichment::nano_feeds::is_nano_ocsf_mode(),
        );
        match backend {
            crate::lookup::LookupStorageBackend::Postgres => Ok(crate::lookup::LookupService::new(
                crate::lookup::LookupRepository::new(self.pool.clone()),
            )),
            crate::lookup::LookupStorageBackend::ClickHouse => {
                let ch = Self::clickhouse_client_from_env().ok_or_else(|| {
                    "CLICKHOUSE_URL is not configured for ClickHouse lookup storage backend"
                        .to_string()
                })?;
                Ok(crate::lookup::LookupService::with_backend(
                    crate::lookup::LookupStorageBackend::ClickHouse,
                    self.pool.clone(),
                    ch,
                ))
            }
        }
    }

    /// Build a `ClickHouseLoader` from standard ClickHouse environment variables when
    /// running in ClickHouse mode (`None` if `CLICKHOUSE_URL` is unset).
    fn clickhouse_loader_from_env() -> Option<crate::platform_enrichment::loader::ClickHouseLoader> {
        let ch = Self::clickhouse_client_from_env()?;
        let url = std::env::var("CLICKHOUSE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let db = std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "nanosiem".to_string());
        let ch_admin = match (
            std::env::var("CLICKHOUSE_ADMIN_USER").ok(),
            std::env::var("CLICKHOUSE_ADMIN_PASSWORD").ok(),
        ) {
            (Some(au), Some(ap)) if !au.trim().is_empty() => {
                let mut c = crate::db::clickhouse_transport::client()
                    .with_url(&url)
                    .with_database(&db)
                    .with_user(au);
                if !ap.is_empty() {
                    c = c.with_password(ap);
                }
                c
            }
            _ => ch.clone(),
        };
        Some(crate::platform_enrichment::loader::ClickHouseLoader::new(
            ch, ch_admin,
        ))
    }
}

/// Characters that frontend secret fields use to render "a secret is already
/// configured" without revealing the real value. A string is considered a
/// masked placeholder when it is non-empty and consists *only* of these
/// characters. The character-class check is intentionally length-agnostic so
/// any future UI that masks by typed-length (e.g., one `•` per character)
/// still routes through the skip. Common examples actually shipped today:
/// `••••••••` (8 bullets, used by MarketplaceDrawer + ThreatFoxProvider),
/// `***`, `****`. Real credentials almost never consist solely of these
/// characters, so false-positive risk is negligible.
const MASK_CHARS: &[char] = &['*', '•', '●'];

fn is_masked_sentinel(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed.chars().all(|c| MASK_CHARS.contains(&c))
}

/// Returns true when the credentials payload contains no real material — i.e.
/// every string value is empty, whitespace-only, null, or consists only of
/// masking characters (see [`MASK_CHARS`]). Non-string, non-null values
/// (numbers, bools, nested objects) are treated as real data so legitimate
/// non-string config isn't silently dropped.
fn credentials_payload_is_masked_or_empty(credentials: &serde_json::Value) -> bool {
    let Some(obj) = credentials.as_object() else {
        // A non-object payload is unusual; let the caller's existing
        // encrypt path handle it rather than silently swallowing.
        return false;
    };

    if obj.is_empty() {
        return true;
    }

    obj.values().all(|v| match v {
        serde_json::Value::String(s) => s.trim().is_empty() || is_masked_sentinel(s),
        serde_json::Value::Null => true,
        // Non-string, non-null values count as real material.
        _ => false,
    })
}

/// Refuse credential values no backend may store.
///
/// NAN-4959: IPinfo Lite is served only from nano's signed platform feed
/// bundle, so a native entry has no bring-your-own `download_url` (an IPinfo
/// token URL). Any non-null value is refused with a 422 naming the field, so
/// no client can reintroduce one through the configure or install path; the
/// catalog entry no longer declares the field (migration 311). Null reads as
/// absent and masked sentinels keep the NAN-1107 silent no-op.
///
/// Scoped to `native` entries: `download_url` is not a reserved name, and a
/// first-party Deno or collector manifest may legitimately use it.
fn validate_credential_values(
    entry: &MarketplaceCatalogEntry,
    credentials: &serde_json::Value,
) -> Result<(), MarketplaceError> {
    if entry.execution_backend != "native" {
        return Ok(());
    }
    match credentials.get("download_url") {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::String(s)) if is_masked_sentinel(s) => Ok(()),
        Some(_) => Err(MarketplaceError::InvalidCredential {
            field: "download_url".to_string(),
            reason: "IPinfo Lite comes from nano's signed platform feed bundle; \
                     there is no download URL to configure"
                .to_string(),
        }),
    }
}

fn is_unique_slot_override_violation(err: &sqlx::Error) -> bool {
    let Some(db_err) = err.as_database_error() else {
        return false;
    };
    is_unique_slot_override_constraint(db_err.code().as_deref(), db_err.constraint())
}

pub(crate) fn is_unique_slot_override_constraint(
    sqlstate: Option<&str>,
    constraint: Option<&str>,
) -> bool {
    sqlstate == Some("23505")
        && matches!(
            constraint,
            Some(
                "idx_bulk_feed_installs_unique_ip_geo"
                    | "idx_bulk_feed_installs_single_active_ip_geo"
            )
        )
}

/// Returns `true` when a `bulk_feed_installs` row claims the shared `ip_geo` slot
/// either as its primary slot (`slot = 'ip_geo'`) or as an explicit override
/// (`replaces_slot = 'ip_geo'`, P2-5 / R3-8).
pub(crate) fn bulk_feed_claims_ip_geo(slot: &str, replaces_slot: Option<&str>) -> bool {
    slot == "ip_geo" || replaces_slot == Some("ip_geo")
}

/// Reject installing or enabling a second active `ip_geo` owner with `409 Conflict`
/// (`MarketplaceError::AlreadyInstalled`, P2-5 / R3-8).
pub(crate) fn check_ip_geo_owner_conflict(
    slot: &str,
    replaces_slot: Option<&str>,
    other_enabled_ip_geo_owner: Option<&str>,
) -> Result<(), MarketplaceError> {
    if bulk_feed_claims_ip_geo(slot, replaces_slot) {
        if let Some(owner) = other_enabled_ip_geo_owner {
            return Err(MarketplaceError::AlreadyInstalled(format!(
                "slot 'ip_geo' is already owned by enabled bulk feed '{owner}'"
            )));
        }
    }
    Ok(())
}

/// Determine whether an enabled `bulk_feed_installs` row is due for scheduled sync,
/// honoring future `next_sync_at` backoffs even when `last_sync_status == 'pending'`
/// so lock-busy backoff never hot-loops against a genuinely running sync (P3-11).
pub(crate) fn is_bulk_feed_candidate_due(
    last_sync_status: Option<&str>,
    next_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    spec_yaml: &str,
    slug: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if last_sync_status == Some("pending") {
        return next_sync_at.map_or(true, |next_at| next_at <= now);
    }
    if let Some(next_at) = next_sync_at {
        return next_at <= now;
    }
    match crate::enrichment::bulk_feed::BulkFeedSpec::from_yaml(spec_yaml) {
        Ok(spec) => crate::enrichment::bulk_feed::is_bulk_feed_sync_due(
            &spec.schedule,
            last_sync_at,
            now,
        ),
        Err(err) => {
            tracing::warn!(
                slug = %slug,
                error = %err,
                "Skipping scheduled bulk feed with unparseable spec_yaml"
            );
            false
        }
    }
}

/// SQL that stamps `managed_by_bulk_feed_slug` on a BulkFeed-created/replaced lookup
/// table only if unowned or already owned by the same BulkFeed slug (NAN-6430 P0-1).
const STAMP_LOOKUP_TABLE_BULK_FEED_OWNER_SQL: &str = r#"
    UPDATE lookup_tables_registry
    SET managed_by_bulk_feed_slug = $2
    WHERE name = $1
      AND (managed_by_bulk_feed_slug IS NULL OR managed_by_bulk_feed_slug = $2)
"#;

/// Validate that a `lookup_table` BulkFeed `slug` may claim `table_name` (NAN-6430 P0-1).
///
/// Fails closed with `409 Conflict` (`MarketplaceError::Conflict`) if:
/// - `lookup_tables_registry` already has a row for `table_name` owned by a user (`Some(None)`)
///   or by another BulkFeed (`Some(Some(other))` where `other != slug`), OR
/// - another installed `bulk_feed_installs` row (`sibling_claimant`) targets `table_name`.
pub(crate) fn check_lookup_table_owner(
    slug: &str,
    table_name: &str,
    registry_owner: Option<Option<&str>>,
    sibling_claimant: Option<&str>,
) -> Result<(), MarketplaceError> {
    if let Some(owner_opt) = registry_owner {
        match owner_opt {
            Some(owner) if owner == slug => {}
            Some(other) => {
                return Err(MarketplaceError::Conflict(format!(
                    "Lookup table '{table_name}' is already managed by bulk feed '{other}'"
                )));
            }
            None => {
                return Err(MarketplaceError::Conflict(format!(
                    "Lookup table '{table_name}' already exists as a user-managed table and cannot be claimed by bulk feed '{slug}'"
                )));
            }
        }
    }
    if let Some(sibling) = sibling_claimant {
        if sibling != slug {
            return Err(MarketplaceError::Conflict(format!(
                "Lookup table '{table_name}' is already claimed by installed bulk feed '{sibling}'"
            )));
        }
    }
    Ok(())
}

/// Return `true` ONLY when `lookup_tables_registry` confirms `table_name` exists and
/// is explicitly owned by `slug` (`managed_by_bulk_feed_slug == Some(slug)`).
///
/// Prevents uninstalling an unsynced or conflicting `lookup_table` BulkFeed from ever
/// deleting a user-created table or another feed's table (NAN-6430 P0-1).
pub(crate) fn should_drop_managed_lookup_table(
    slug: &str,
    registry_owner: Option<Option<&str>>,
) -> bool {
    matches!(registry_owner, Some(Some(owner)) if owner == slug)
}

/// SQL that prompts a remaining enabled `ip_geo` owner to refresh immediately when a
/// disabling/uninstalling feed skips `ip_geo` withdrawal because another owner exists (P2-5 / R3-8).
const REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL: &str = r#"
    UPDATE bulk_feed_installs
    SET next_sync_at = NOW(),
        updated_at = NOW()
    WHERE slug = $1
      AND enabled = true
"#;

/// SQL that resets ONLY the specific freshly claimed `bulk_feed_installs` lease
/// (`WHERE slug = $1 AND last_sync_status = 'running' AND updated_at = $2`) when
/// `run_claimed_bulk_feed_sync` loses the per-slug advisory lock (Fable R3-14 + P3-11).
/// Applies a 60-second backoff on `next_sync_at` so a genuinely running sync holding
/// the advisory lock is never hot-looped or clobbered.
const RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL: &str = r#"
    UPDATE bulk_feed_installs
    SET last_sync_status = CASE WHEN enabled THEN 'pending' ELSE NULL END,
        next_sync_at = CASE WHEN enabled THEN GREATEST(COALESCE(next_sync_at, NOW()), NOW() + INTERVAL '60 seconds') ELSE next_sync_at END,
        updated_at = NOW()
    WHERE slug = $1
      AND last_sync_status = 'running'
      AND updated_at = $2
"#;

/// Compensating SQL clearing a withdrawn `replaces_slot` claim if the primary DB update
/// fails after `ip_geo` withdrawal already succeeded (Fable R3-14).
const COMPENSATE_POST_WITHDRAW_CLEAR_SLOT_SQL: &str = r#"
    UPDATE bulk_feed_installs
    SET replaces_slot = NULL,
        last_sync_status = 'failed',
        last_sync_error = $2,
        updated_at = NOW()
    WHERE slug = $1
"#;

/// Compensating SQL disabling a row and clearing its `replaces_slot` claim if the primary
/// DB disable/delete fails after artifacts were already withdrawn (Fable R3-14).
const COMPENSATE_POST_WITHDRAW_DISABLE_SQL: &str = r#"
    UPDATE bulk_feed_installs
    SET enabled = false,
        replaces_slot = NULL,
        last_sync_status = 'failed',
        last_sync_error = $2,
        updated_at = NOW()
    WHERE slug = $1
"#;

/// Validate that a vault credential's `provider` is in the positive HTTP allow-list
/// ([`crate::credentials::CONNECTOR_CREDENTIAL_PROVIDERS`], Fable R3-10), preventing SMTP,
/// cloud-storage, ClickHouse, or database credentials from being bound to a BulkFeed.
pub(crate) fn validate_bulk_feed_credential_provider(provider: &str) -> Result<(), MarketplaceError> {
    if crate::credentials::CONNECTOR_CREDENTIAL_PROVIDERS.contains(&provider) {
        return Ok(());
    }
    Err(MarketplaceError::InvalidCredential {
        field: "connection_id".to_string(),
        reason: format!(
            "Vault connection provider '{provider}' cannot be used for BulkFeed ingestion (allowed: {})",
            crate::credentials::CONNECTOR_CREDENTIAL_PROVIDERS.join(", ")
        ),
    })
}

/// Artifact withdrawal actions for BulkFeed configure/disable/uninstall (Fable R3-8 + P2-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BulkFeedWithdrawPlan {
    /// Remove the feed's own slot (`ip_context` / `ioc`) artifacts in NanoStore & ClickHouse.
    pub withdraw_own_slot: bool,
    /// Withdraw the shared `ip_geo` slot override (`ip_geo.snap` + ClickHouse `ip_geo` commit).
    /// Always `false` when another enabled `bulk_feed_installs` row currently claims `ip_geo`.
    pub withdraw_ip_geo: bool,
    /// Schedule an immediate refresh (`next_sync_at = NOW()`) on the remaining enabled `ip_geo`
    /// owner when `withdraw_ip_geo` was skipped because another enabled `ip_geo` owner exists.
    pub refresh_other_ip_geo_owner: bool,
}

/// Compute the effective `next_replaces` column value and withdrawal plan for
/// `configure_bulk_feed` (Fable R3-8 + P2-5 + P3-11):
/// - Actively disabling an enabled feed (`current_enabled && !next_enabled`) ALWAYS clears
///   `replaces_slot` (`None`) and withdraws artifacts (skipping `ip_geo` withdraw + refreshing
///   the remaining owner if another enabled `ip_geo` owner exists).
/// - Editing an already-disabled feed (`!current_enabled && !next_enabled`) preserves its
///   stored `replaces_slot` unless explicitly changed/cleared by the caller, and does not
///   withdraw live artifacts.
/// - Withdrawing `ip_geo` is permitted ONLY when `other_enabled_ip_geo_owner` is `None`.
pub(crate) fn plan_bulk_feed_configure_withdraw(
    current_enabled: bool,
    current_slot: &str,
    current_replaces: Option<&str>,
    next_enabled: bool,
    requested_replaces: Option<&str>,
    other_enabled_ip_geo_owner: Option<&str>,
) -> (Option<String>, BulkFeedWithdrawPlan) {
    if !next_enabled {
        if current_enabled {
            // Disabling an enabled feed: clear `replaces_slot` and withdraw live artifacts.
            // Pausing a `lookup_table` feed pauses scheduled refreshes without dropping the
            // lookup table itself (uninstall drops the managed table).
            let row_claimed_ip_geo = bulk_feed_claims_ip_geo(current_slot, current_replaces);
            return (
                None,
                BulkFeedWithdrawPlan {
                    withdraw_own_slot: current_slot != "ip_geo" && current_slot != "lookup_table",
                    withdraw_ip_geo: row_claimed_ip_geo && other_enabled_ip_geo_owner.is_none(),
                    refresh_other_ip_geo_owner: row_claimed_ip_geo
                        && other_enabled_ip_geo_owner.is_some(),
                },
            );
        }
        // P3-11: Editing an already-disabled feed preserves `replaces_slot` unless the
        // caller explicitly updated/cleared it, and touches no live artifacts.
        return (
            requested_replaces.map(str::to_string),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            },
        );
    }

    let effective_next_replaces = requested_replaces.map(str::to_string);
    let only_cleared_ip_geo = current_enabled
        && current_replaces == Some("ip_geo")
        && effective_next_replaces.as_deref() != Some("ip_geo")
        && current_slot != "ip_geo";

    (
        effective_next_replaces,
        BulkFeedWithdrawPlan {
            withdraw_own_slot: false,
            withdraw_ip_geo: only_cleared_ip_geo && other_enabled_ip_geo_owner.is_none(),
            refresh_other_ip_geo_owner: only_cleared_ip_geo
                && other_enabled_ip_geo_owner.is_some(),
        },
    )
}

/// Compute the withdrawal plan for `uninstall_bulk_feed` (Fable R3-8 + P2-5):
/// never withdraws the shared `ip_geo` override when another enabled row claims `ip_geo`,
/// and schedules a prompt refresh on that remaining owner instead.
pub(crate) fn plan_bulk_feed_uninstall_withdraw(
    slot: &str,
    replaces_slot: Option<&str>,
    other_enabled_ip_geo_owner: Option<&str>,
) -> BulkFeedWithdrawPlan {
    let row_claimed_ip_geo = bulk_feed_claims_ip_geo(slot, replaces_slot);
    BulkFeedWithdrawPlan {
        withdraw_own_slot: slot != "ip_geo",
        withdraw_ip_geo: row_claimed_ip_geo && other_enabled_ip_geo_owner.is_none(),
        refresh_other_ip_geo_owner: row_claimed_ip_geo && other_enabled_ip_geo_owner.is_some(),
    }
}

/// Deterministic 64-bit PostgreSQL session advisory lock key per BulkFeed slug (P1-8).
pub(crate) fn bulk_feed_slug_lock_id(slug: &str) -> i64 {
    let key = format!("nano/bulk_feed_sync/{slug}");
    xxhash_rust::xxh3::xxh3_64(key.as_bytes()) as i64
}

/// Decision for the pre-publish `bulk_feed_installs` re-check (R2-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrePublishAction {
    Proceed,
    AbortUninstalled,
    AbortDisabled,
    AbortReplacesSlotChanged,
}

/// Evaluate whether an in-flight BulkFeed sync may publish its compiled artifacts based
/// on the live `(enabled, replaces_slot)` DB state immediately prior to publish (R2-9).
pub(crate) fn evaluate_pre_publish_install_state(
    current: Option<(bool, Option<&str>)>,
    expected_replaces_slot: Option<&str>,
) -> PrePublishAction {
    let Some((enabled, actual_replaces)) = current else {
        return PrePublishAction::AbortUninstalled;
    };
    if !enabled {
        return PrePublishAction::AbortDisabled;
    }
    if actual_replaces != expected_replaces_slot {
        return PrePublishAction::AbortReplacesSlotChanged;
    }
    PrePublishAction::Proceed
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bulk_feed_r2_tests {
    use super::*;

    #[test]
    fn pre_publish_check_aborts_on_uninstall_disable_or_replaces_slot_drift() {
        assert_eq!(
            evaluate_pre_publish_install_state(Some((true, None)), None),
            PrePublishAction::Proceed
        );
        assert_eq!(
            evaluate_pre_publish_install_state(Some((true, Some("ip_geo"))), Some("ip_geo")),
            PrePublishAction::Proceed
        );
        assert_eq!(
            evaluate_pre_publish_install_state(None, None),
            PrePublishAction::AbortUninstalled
        );
        assert_eq!(
            evaluate_pre_publish_install_state(Some((false, None)), None),
            PrePublishAction::AbortDisabled
        );
        assert_eq!(
            evaluate_pre_publish_install_state(Some((false, Some("ip_geo"))), Some("ip_geo")),
            PrePublishAction::AbortDisabled
        );
        assert_eq!(
            evaluate_pre_publish_install_state(Some((true, None)), Some("ip_geo")),
            PrePublishAction::AbortReplacesSlotChanged
        );
        assert_eq!(
            evaluate_pre_publish_install_state(Some((true, Some("ip_geo"))), None),
            PrePublishAction::AbortReplacesSlotChanged
        );
    }

    #[test]
    fn bulk_feed_slug_lock_ids_are_distinct_from_platform_install_lock() {
        let a = bulk_feed_slug_lock_id("spur_anon_res");
        let b = bulk_feed_slug_lock_id("maxmind_geo");
        assert_ne!(a, b);
        assert_ne!(a, crate::platform_enrichment::consumer::INSTALL_LOCK_ID);
        assert_ne!(b, crate::platform_enrichment::consumer::INSTALL_LOCK_ID);
    }

    #[test]
    fn fable_r3_8_disabled_or_uninstalled_feed_never_withdraws_another_enabled_ip_geo_owner() {
        // 1. Disabling enabled feed A (owns ip_geo, no other owner) clears replaces_slot & withdraws both.
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            true,
            "ip_context",
            Some("ip_geo"),
            false,
            Some("ip_geo"),
            None,
        );
        assert_eq!(next_rep, None, "R3-8: disabling MUST clear replaces_slot");
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: true,
                withdraw_ip_geo: true,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 1b. Disabling enabled feed A (owns ip_geo) while enabled feed B ALSO claims ip_geo:
        //     skips ip_geo withdraw AND triggers a prompt refresh on B (P2-5 / R3-8).
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            true,
            "ip_geo",
            None,
            false,
            None,
            Some("feed_b"),
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: true,
            }
        );

        // 2. P3-11: Editing already-disabled feed A (omitting replaces_slot) MUST NOT silently
        //    clear replaces_slot AND MUST NOT withdraw B's active ip_geo override!
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            false,
            "ip_context",
            Some("ip_geo"),
            false,
            Some("ip_geo"),
            Some("feed_b"),
        );
        assert_eq!(
            next_rep.as_deref(),
            Some("ip_geo"),
            "P3-11: editing a disabled feed must preserve replaces_slot unless explicitly cleared"
        );
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 2b. Explicitly clearing replaces_slot on an already-disabled feed clears it without
        //     touching live artifacts.
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            false,
            "ip_context",
            Some("ip_geo"),
            false,
            None,
            Some("feed_b"),
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 3. Editing disabled primary ip_geo feed A while enabled feed B owns ip_geo:
        //    MUST NOT withdraw anything (neither own slot nor ip_geo)!
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            false,
            "ip_geo",
            None,
            false,
            None,
            Some("feed_b"),
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 4. Re-enabling disabled feed A while clearing its stale replaces_slot=ip_geo when
        //    enabled feed B owns ip_geo MUST NOT withdraw B's override!
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            false,
            "ip_context",
            Some("ip_geo"),
            true,
            None,
            Some("feed_b"),
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 5. Enabled feed A toggling replaces_slot off (no other owner) withdraws ONLY ip_geo,
        //    keeping A's own ip_context data intact (P2-17 preserved).
        let (next_rep, plan) = plan_bulk_feed_configure_withdraw(
            true,
            "ip_context",
            Some("ip_geo"),
            true,
            None,
            None,
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: true,
                refresh_other_ip_geo_owner: false,
            }
        );

        // 6. Uninstalling feed A (replaces_slot=ip_geo or slot=ip_geo) while enabled
        //    feed B claims ip_geo MUST NOT withdraw B's ip_geo override AND MUST schedule
        //    a prompt refresh on B (P2-5)!
        assert_eq!(
            plan_bulk_feed_uninstall_withdraw("ip_context", Some("ip_geo"), Some("feed_b")),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: true,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: true,
            }
        );
        assert_eq!(
            plan_bulk_feed_uninstall_withdraw("ip_geo", None, Some("feed_b")),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: true,
            }
        );

        // 7. Uninstalling sole ip_geo owner withdraws ip_geo cleanly without extra refresh.
        assert_eq!(
            plan_bulk_feed_uninstall_withdraw("ip_context", Some("ip_geo"), None),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: true,
                withdraw_ip_geo: true,
                refresh_other_ip_geo_owner: false,
            }
        );
        assert_eq!(
            plan_bulk_feed_uninstall_withdraw("ip_geo", None, None),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: true,
                refresh_other_ip_geo_owner: false,
            }
        );
    }

    #[test]
    fn p2_5_single_active_ip_geo_owner_conflict_and_unique_index_mapping() {
        // Primary `slot = "ip_geo"` conflicts with any other enabled ip_geo owner (primary or override).
        let err = check_ip_geo_owner_conflict("ip_geo", None, Some("ipinfo_override"))
            .expect_err("enabling a primary ip_geo feed while another ip_geo owner exists must 409");
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, MarketplaceError::AlreadyInstalled(ref m) if m.contains("ipinfo_override")));

        // Override `replaces_slot = Some("ip_geo")` conflicts with any other enabled ip_geo owner.
        let err = check_ip_geo_owner_conflict("ip_context", Some("ip_geo"), Some("maxmind_geo"))
            .expect_err("enabling an ip_geo override while another ip_geo owner exists must 409");
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, MarketplaceError::AlreadyInstalled(ref m) if m.contains("maxmind_geo")));

        // Non-ip_geo feed does not conflict with an active ip_geo owner.
        check_ip_geo_owner_conflict("ip_context", None, Some("maxmind_geo"))
            .expect("non-ip_geo feed must coexist with an ip_geo owner");
        check_ip_geo_owner_conflict("ioc", None, Some("maxmind_geo"))
            .expect("ioc feed must coexist with an ip_geo owner");

        // Sole ip_geo owner (no other enabled owner) is allowed.
        check_ip_geo_owner_conflict("ip_geo", None, None).expect("sole primary ip_geo allowed");
        check_ip_geo_owner_conflict("ip_context", Some("ip_geo"), None)
            .expect("sole override ip_geo allowed");

        // Both the legacy migration-430 index and new migration-431 single-active-ip_geo index map to 409.
        assert!(is_unique_slot_override_constraint(
            Some("23505"),
            Some("idx_bulk_feed_installs_single_active_ip_geo")
        ));
        assert!(is_unique_slot_override_constraint(
            Some("23505"),
            Some("idx_bulk_feed_installs_unique_ip_geo")
        ));
        assert!(!is_unique_slot_override_constraint(
            Some("23505"),
            Some("bulk_feed_installs_slug_key")
        ));
        assert!(!is_unique_slot_override_constraint(
            Some("23503"),
            Some("idx_bulk_feed_installs_single_active_ip_geo")
        ));

        // Refresh-other-owner SQL bumps `next_sync_at = NOW()` for enabled owners only.
        assert!(
            REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL.contains("next_sync_at = NOW()")
                && REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL.contains("WHERE slug = $1")
                && REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL.contains("enabled = true"),
            "P2-5 refresh SQL must schedule immediate sync for remaining enabled owner: {REFRESH_OTHER_IP_GEO_OWNER_NEXT_SYNC_SQL}"
        );
    }

    #[test]
    fn fable_r3_10_bulk_feed_credential_provider_enforces_http_allowlist() {
        for allowed in crate::credentials::CONNECTOR_CREDENTIAL_PROVIDERS {
            assert!(
                validate_bulk_feed_credential_provider(allowed).is_ok(),
                "expected CONNECTOR_CREDENTIAL_PROVIDERS entry '{allowed}' to be accepted"
            );
        }

        for denied in [
            "smtp",
            "aws_s3",
            "gcp_pubsub",
            "azure_event_hubs",
            "kafka",
            "clickhouse",
            "postgres",
            "azure_blob",
            "splunk_hec",
            "",
        ] {
            let err = validate_bulk_feed_credential_provider(denied)
                .expect_err(&format!("non-HTTP provider '{denied}' MUST be rejected"));
            assert!(
                matches!(
                    err,
                    MarketplaceError::InvalidCredential { ref field, .. } if field == "connection_id"
                ),
                "R3-10 rejection must return InvalidCredential (422) on connection_id, got: {err:?}"
            );
        }
    }

    #[test]
    fn fable_r3_14_lock_busy_reset_and_post_withdraw_compensation_sql_contracts() {
        // P3-11 + R3-14: Lock-busy reset ONLY updates the specific freshly claimed lease
        // (`updated_at = $2`) and backs off `next_sync_at` by 60s so a genuinely running
        // sync holding the advisory lock is never hot-looped or clobbered.
        assert!(
            RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL.contains("WHERE slug = $1")
                && RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL.contains("last_sync_status = 'running'")
                && RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL.contains("updated_at = $2")
                && RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL.contains("INTERVAL '60 seconds'")
                && RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL
                    .contains("CASE WHEN enabled THEN 'pending' ELSE NULL END"),
            "R3-14/P3-11 lock-busy reset SQL must guard updated_at and back off next_sync_at: {RESET_CLAIMED_BULK_FEED_ON_LOCK_BUSY_SQL}"
        );

        // P3-11: Scheduler due check must respect future `next_sync_at` even when `pending`.
        let now = chrono::Utc::now();
        let future = now + chrono::Duration::seconds(60);
        let past = now - chrono::Duration::seconds(1);
        assert!(
            !is_bulk_feed_candidate_due(Some("pending"), Some(future), None, "", "f", now),
            "pending row with future next_sync_at backoff must NOT hot-loop"
        );
        assert!(
            is_bulk_feed_candidate_due(Some("pending"), Some(past), None, "", "f", now),
            "pending row with past next_sync_at must run"
        );
        assert!(
            is_bulk_feed_candidate_due(Some("pending"), None, None, "", "f", now),
            "pending row with NULL next_sync_at must run immediately"
        );

        // Post-withdraw DB failure compensating cleanup clears replaces_slot and marks failed.
        assert!(
            COMPENSATE_POST_WITHDRAW_CLEAR_SLOT_SQL.contains("replaces_slot = NULL")
                && COMPENSATE_POST_WITHDRAW_CLEAR_SLOT_SQL.contains("last_sync_status = 'failed'"),
            "R3-14 compensating clear-slot SQL must clear replaces_slot: {COMPENSATE_POST_WITHDRAW_CLEAR_SLOT_SQL}"
        );
        assert!(
            COMPENSATE_POST_WITHDRAW_DISABLE_SQL.contains("enabled = false")
                && COMPENSATE_POST_WITHDRAW_DISABLE_SQL.contains("replaces_slot = NULL")
                && COMPENSATE_POST_WITHDRAW_DISABLE_SQL.contains("last_sync_status = 'failed'"),
            "R3-14 compensating disable SQL must disable and clear replaces_slot: {COMPENSATE_POST_WITHDRAW_DISABLE_SQL}"
        );
    }

    #[test]
    fn nan_6430_lookup_table_slot_withdraw_plans_never_touch_ip_geo_and_drop_only_on_uninstall() {
        // Disabling a lookup_table bulk feed pauses refreshes without dropping the table or touching ip_geo.
        let (next_rep, disable_plan) = plan_bulk_feed_configure_withdraw(
            true,
            "lookup_table",
            None,
            false,
            None,
            Some("spur_ip_context"),
        );
        assert_eq!(next_rep, None);
        assert_eq!(
            disable_plan,
            BulkFeedWithdrawPlan {
                withdraw_own_slot: false,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );

        // Uninstalling a lookup_table bulk feed withdraws ONLY its own managed lookup table,
        // never touching ip_geo or refreshing any ip_geo owner.
        assert_eq!(
            plan_bulk_feed_uninstall_withdraw("lookup_table", None, Some("spur_ip_context")),
            BulkFeedWithdrawPlan {
                withdraw_own_slot: true,
                withdraw_ip_geo: false,
                refresh_other_ip_geo_owner: false,
            }
        );
        assert!(!bulk_feed_claims_ip_geo("lookup_table", None));
        check_ip_geo_owner_conflict("lookup_table", None, Some("spur_ip_context"))
            .expect("lookup_table feed must coexist with an active ip_geo owner");
    }

    #[test]
    fn nan_6430_p0_1_lookup_table_ownership_conflict_and_drop_gating() {
        // Fresh table (no registry row, no sibling) -> allowed.
        check_lookup_table_owner("tranco_top_domains", "tranco_top_domains", None, None)
            .expect("unclaimed table must be allowed");

        // Table already owned by the SAME slug -> allowed (re-install / update).
        check_lookup_table_owner(
            "tranco_top_domains",
            "tranco_top_domains",
            Some(Some("tranco_top_domains")),
            None,
        )
        .expect("re-claiming own table must be allowed");

        // Existing user-created table (`managed_by_bulk_feed_slug IS NULL`) -> 409 Conflict.
        let user_err = check_lookup_table_owner(
            "tranco_top_domains",
            "tranco_top_domains",
            Some(None),
            None,
        )
        .expect_err("must refuse claiming user-managed table");
        assert_eq!(user_err.status_code(), 409);
        assert!(matches!(user_err, MarketplaceError::Conflict(_)));

        // Existing table owned by a DIFFERENT BulkFeed -> 409 Conflict.
        let other_err = check_lookup_table_owner(
            "pack_b",
            "shared_domains",
            Some(Some("pack_a")),
            None,
        )
        .expect_err("must refuse claiming another pack's table");
        assert_eq!(other_err.status_code(), 409);
        assert!(matches!(other_err, MarketplaceError::Conflict(ref m) if m.contains("pack_a")));

        // No registry row yet, but a sibling installed BulkFeed already targets the same table -> 409 Conflict.
        let sibling_err = check_lookup_table_owner(
            "pack_b",
            "shared_domains",
            None,
            Some("pack_a"),
        )
        .expect_err("must refuse conflicting with installed sibling bulk feed");
        assert_eq!(sibling_err.status_code(), 409);
        assert!(matches!(sibling_err, MarketplaceError::Conflict(ref m) if m.contains("pack_a")));

        // Uninstall/replace ownership gate: ONLY `Some(Some(slug))` returns true.
        assert!(!should_drop_managed_lookup_table("tranco_top_domains", None));
        assert!(!should_drop_managed_lookup_table("tranco_top_domains", Some(None)));
        assert!(!should_drop_managed_lookup_table(
            "tranco_top_domains",
            Some(Some("other_feed"))
        ));
        assert!(should_drop_managed_lookup_table(
            "tranco_top_domains",
            Some(Some("tranco_top_domains"))
        ));

        // Stamp SQL must refuse hijacking a row owned by another BulkFeed.
        assert!(
            STAMP_LOOKUP_TABLE_BULK_FEED_OWNER_SQL
                .contains("WHERE name = $1")
                && STAMP_LOOKUP_TABLE_BULK_FEED_OWNER_SQL
                    .contains("managed_by_bulk_feed_slug IS NULL OR managed_by_bulk_feed_slug = $2"),
            "stamp SQL must guard ownership: {STAMP_LOOKUP_TABLE_BULK_FEED_OWNER_SQL}"
        );
    }
}
