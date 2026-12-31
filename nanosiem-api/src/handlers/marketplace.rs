// SPDX-License-Identifier: AGPL-3.0-or-later

//! Enrichment Marketplace endpoint handlers
//!
//! Unified catalog for data enrichments, agent enrichments, custom enrichments,
//! and identity providers. Includes GitHub repository sync for community content.

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use std::collections::BTreeSet;
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, MARKETPLACE_CONFIGURED, MARKETPLACE_INSTALLED,
    MARKETPLACE_REPO_CREATED, MARKETPLACE_REPO_DELETED, MARKETPLACE_REPO_SYNCED,
    MARKETPLACE_REPO_UPDATED, MARKETPLACE_SYNC_TRIGGERED, MARKETPLACE_UNINSTALLED,
    MARKETPLACE_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::marketplace::{
    load_covered_provider_slugs, partition_recommended_providers, ArtifactCoverage,
    BulkFeedInstallState, CatalogFilter, CatalogStats, CollectorManifestFields, ConfigureRequest,
    CoverageState, CreateMarketplaceRepo, CredentialFieldDef, EnrichmentMarketplaceRepo,
    EnrichmentStatus, InstallRequest, MarketplaceCatalogEntry, MarketplaceCoverage,
    MarketplaceCoverageService, MarketplaceInstallService, MarketplaceManifest,
    MarketplaceRepository, MarketplaceSyncService, RepoBrowseEntry, UpdateMarketplaceRepo,
};
use nanosiem_core::typeid::TypeIdParam;
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};

// The deno-sandbox preview (`POST /api/marketplace/catalog/{slug}/preview`)
// is enterprise-only (Phase 3.3 of NAN-744 lifted custom_enrichment to the
// enterprise crate). It lives in its own file so the open-core mirror strip
// removes its source, not just its build (NAN-5281). Catalog list / install /
// uninstall / repo sync stay open since they only touch PG.
#[cfg(feature = "enterprise")]
#[path = "marketplace_preview.rs"]
mod preview;
#[cfg(feature = "enterprise")]
pub use preview::{preview_enrichment, MarketplacePreviewApiDoc, PreviewRequest, PreviewResponse};

use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Marketplace source follows the same composite read boundary as custom
/// enrichment source (NAN-2129).
fn may_return_marketplace_code(auth: &AuthContext) -> bool {
    auth.has_permission(permissions::ENRICHMENTS_VIEW)
        && auth.has_permission(permissions::ENRICHMENTS_CODE)
}

fn require_marketplace_code_read(auth: &AuthContext) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::ENRICHMENTS_VIEW)?;
    ensure_permission(auth, permissions::ENRICHMENTS_CODE)
}

/// R3-10: Binding a vault `connection_id` on BulkFeed install or configure requires
/// `credentials:edit` (plus `credentials:use`) in addition to `enrichments:configure`,
/// matching Lookup Table ingestion's vault-binding security rule (`403 Forbidden` if missing).
fn ensure_bulk_feed_connection_bind_permission(
    auth: &AuthContext,
    connection_id: Option<uuid::Uuid>,
) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::ENRICHMENTS_CONFIGURE)?;
    if connection_id.is_some() {
        ensure_permission(auth, permissions::CREDENTIALS_USE)?;
        ensure_permission(auth, permissions::CREDENTIALS_EDIT)?;
    }
    Ok(())
}

/// NAN-5223: sending stored credentials to new code or hosts needs
/// credential-owner rights (`credentials:edit`), the same bar as repointing a
/// bound source credential (NAN-5147).
pub(crate) fn ensure_credential_retarget(
    destination_changed: bool,
    has_stored_credentials: bool,
    can_edit_credentials: bool,
) -> Result<(), ApiError> {
    if destination_changed && has_stored_credentials && !can_edit_credentials {
        return Err(ApiError::Forbidden(format!(
            "Changing this integration's code, allowed domains or auth settings would send its \
             connections' stored credentials to new code or hosts; that requires the {} \
             permission. Ask a credential owner, or remove the connections' credentials first.",
            permissions::CREDENTIALS_EDIT
        )));
    }
    Ok(())
}

/// Top-level catalog config keys that only say how much and how often to
/// fetch. Everything else (allowed host suffixes, auth and token URL, feed
/// download spec, ...) can decide where stored credentials are sent, so an
/// unknown key counts as a destination.
const NON_DESTINATION_CONFIG_KEYS: &[&str] = &[
    "poll_schedule",
    "max_run_secs",
    "max_events_per_emit",
    "max_events_per_run",
    "max_bytes_per_run",
];

/// Whether replacing the stored catalog config by `incoming` changes where
/// credentials can be sent. A secret echoed back masked is not a change.
fn config_destination_changed(stored: &serde_json::Value, incoming: &serde_json::Value) -> bool {
    let destination = |config: &serde_json::Value| {
        let mut config = config.clone();
        if let Some(object) = config.as_object_mut() {
            object.retain(|key, _| !NON_DESTINATION_CONFIG_KEYS.contains(&key.as_str()));
        }
        config
    };
    let merged =
        nanosiem_core::config_secrets::merge_config_secrets(incoming.clone(), Some(stored));
    destination(stored) != destination(&merged)
}

/// Whether anything holds credentials that this entry's config sends out: the
/// entry itself, its config, its bulk feed connection, or a collector connection.
async fn entry_has_stored_credentials(
    pool: &sqlx::PgPool,
    entry: &MarketplaceCatalogEntry,
) -> Result<bool, ApiError> {
    // The config itself can hold a secret, which a masked write keeps.
    let mut masked = entry.config.0.clone();
    nanosiem_core::config_secrets::redact_config_secrets(&mut masked);
    if entry.credentials_encrypted.is_some() || entry.has_credentials || masked != entry.config.0 {
        return Ok(true);
    }
    if entry.execution_backend == "bulk_feed" {
        let mut entry = entry.clone();
        MarketplaceInstallService::hydrate_bulk_feed_install_state(pool, &mut entry).await?;
        return Ok(entry.bulk_feed_install.is_some_and(|install| install.connection_id.is_some()));
    }
    #[cfg(feature = "enterprise")]
    if entry.execution_backend == "collector" {
        return Ok(nanosiem_enterprise::integrations::IntegrationRepository::new(pool.clone())
            .list_instances(Some(entry.id))
            .await?
            .iter()
            .any(|instance| instance.has_credentials()));
    }
    Ok(false)
}

/// R2-33: Sensitive `bulk_feed_install` fields (`connection_id`, `last_sync_error`)
/// must not be disclosed to plain `enrichments:view` callers; restrict them to
/// principals who can configure bulk feeds (`enrichments:configure`) or view
/// vault credentials (`credentials:view`).
fn may_view_bulk_feed_sensitive_state(auth: &AuthContext) -> bool {
    auth.has_permission(permissions::ENRICHMENTS_CONFIGURE)
        || auth.has_permission(permissions::CREDENTIALS_VIEW)
}

fn redact_catalog_entry_for_caller(
    auth: &AuthContext,
    entry: MarketplaceCatalogEntry,
) -> MarketplaceCatalogEntry {
    let mut entry = entry.redacted_with_code_access(may_return_marketplace_code(auth));
    if !may_view_bulk_feed_sensitive_state(auth) {
        if let Some(ref mut install) = entry.bulk_feed_install {
            install.connection_id = None;
            install.last_sync_error = None;
        }
        if entry.execution_backend == "bulk_feed" {
            entry.last_error = None;
        }
    }
    entry
}

// =============================================================================
// Response Types
// =============================================================================

#[derive(Debug, Serialize, ToSchema)]
pub struct ListCatalogResponse {
    pub entries: Vec<MarketplaceCatalogEntry>,
    pub total: i64,
    pub stats: CatalogStats,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListReposResponse {
    pub repos: Vec<EnrichmentMarketplaceRepo>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BrowseRepoResponse {
    pub entries: Vec<RepoBrowseEntry>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MessageResponse {
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExportResponse {
    /// The enrichment slug (used as directory name)
    pub slug: String,
    /// Suggested directory path in repo (e.g. "enrichments/agent/my-enrichment/")
    pub directory: String,
    /// manifest.yaml content
    pub manifest_yaml: String,
    /// code.ts content
    pub code: String,
}

// =============================================================================
// Catalog Handlers
// =============================================================================

/// List marketplace catalog entries with filtering
#[utoipa::path(
    get,
    path = "/api/marketplace/catalog",
    tag = "marketplace",
    params(CatalogFilter),
    responses(
        (status = 200, description = "Catalog entries retrieved", body = ListCatalogResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_catalog(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(filter): Query<CatalogFilter>,
) -> Result<Json<ListCatalogResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let mut entries = repo.list_catalog(&filter).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_states(&state.pool, &mut entries).await?;
    let stats = repo.get_catalog_stats().await?;

    // NAN-2069 + R2-33: mask secret config, conditionally strip source code, and
    // redact `bulk_feed_install.{connection_id, last_sync_error}` unless caller can
    // configure bulk feeds or view credentials.
    let entries: Vec<MarketplaceCatalogEntry> = entries
        .into_iter()
        .map(|entry| redact_catalog_entry_for_caller(&auth, entry))
        .collect();

    Ok(Json(ListCatalogResponse {
        total: entries.len() as i64,
        entries,
        stats,
    }))
}

/// Get a single catalog entry by slug
#[utoipa::path(
    get,
    path = "/api/marketplace/catalog/{slug}",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Catalog entry retrieved", body = MarketplaceCatalogEntry),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_catalog_entry(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(slug): Path<String>,
) -> Result<Json<MarketplaceCatalogEntry>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let mut entry = repo.get_catalog_entry(&slug).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;
    Ok(Json(redact_catalog_entry_for_caller(&auth, entry)))
}

/// Install an enrichment from the catalog
#[utoipa::path(
    post,
    path = "/api/marketplace/catalog/{slug}/install",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    request_body = InstallRequest,
    responses(
        (status = 200, description = "Enrichment installed", body = MarketplaceCatalogEntry),
        (status = 403, description = "Forbidden"),
        // NAN-2343: both of these are ApiError::ValidationError, which renders
        // 422 — "Credential required" was documented as 400 and never was.
        (status = 422, description = "Credential required, or a credential value failed validation"),
        (status = 409, description = "Already installed, or provided by nano's signed platform feed bundle (NAN-4959)"),
    ),
    security(("api_key" = []))
)]
pub async fn install_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
    Json(request): Json<InstallRequest>,
) -> Result<Json<MarketplaceCatalogEntry>, ApiError> {
    ensure_bulk_feed_connection_bind_permission(&auth, request.connection_id)?;

    let service = MarketplaceInstallService::new(state.pool.clone());
    let mut entry = service.install(&slug, &request, auth.user_id()).await?;

    // NAN-5284: an official lookup installs as its threat-intel provider
    // (credentials into the credentials store, same checks and audit as the
    // threat-intel settings). On failure the catalog install is undone so no
    // half-installed entry remains. The open edition refused it above.
    #[cfg(feature = "enterprise")]
    if entry.execution_backend == "lookup" {
        if let Err(e) = nanosiem_enterprise::handlers::threat_intel::configure_from_marketplace(
            state.clone(),
            auth.clone(),
            client.clone(),
            &entry.slug,
            request.credentials.as_ref(),
            Some(true),
        )
        .await
        {
            if let Err(undo) = service.uninstall(&slug).await {
                tracing::warn!(slug = %slug, error = %undo, "Failed to undo a lookup install whose provider was refused");
            }
            return Err(e);
        }
        entry = MarketplaceRepository::new(state.pool.clone()).get_catalog_entry(&slug).await?;
    }

    // P1-7: kick off an initial sync automatically on install for BulkFeeds when
    // credentials are provided or auth is `none` (skipped in air-gap mode).
    if entry.execution_backend == "bulk_feed"
        && !state.config.airgap
        && MarketplaceInstallService::should_auto_sync_bulk_feed_on_install(&entry, &request)
    {
        match service.try_claim_bulk_feed_sync(&entry.slug).await {
            Ok(Some(claimed_at)) => {
                let install_service = MarketplaceInstallService::new(state.pool.clone());
                let slug_spawn = entry.slug.clone();
                tokio::spawn(async move {
                    if let Err(e) = install_service
                        .run_claimed_bulk_feed_sync(&slug_spawn, claimed_at)
                        .await
                    {
                        tracing::error!(
                            slug = %slug_spawn,
                            error = %e,
                            "Initial BulkFeed sync on install failed"
                        );
                    }
                });
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    slug = %entry.slug,
                    error = %e,
                    "Could not claim initial BulkFeed sync on install; scheduler will pick it up"
                );
            }
        }
    }
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_INSTALLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", Some(entry.id), Some(entry.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_catalog_entry_for_caller(&auth, entry)))
}

/// Uninstall an enrichment
#[utoipa::path(
    post,
    path = "/api/marketplace/catalog/{slug}/uninstall",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Enrichment uninstalled", body = MarketplaceCatalogEntry),
        (status = 400, description = "Not installed"),
        (status = 409, description = "Conflict — a sync is currently in progress for this enrichment"),
    ),
    security(("api_key" = []))
)]
pub async fn uninstall_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
) -> Result<Json<MarketplaceCatalogEntry>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    // NAN-5284: an official lookup's provider (and its managed credential) is
    // removed first, so a failure leaves the entry installed and retryable.
    #[cfg(feature = "enterprise")]
    {
        let current = MarketplaceRepository::new(state.pool.clone()).get_catalog_entry(&slug).await?;
        if current.installed && current.execution_backend == "lookup" {
            nanosiem_enterprise::handlers::threat_intel::uninstall_from_marketplace(
                state.clone(),
                auth.clone(),
                client.clone(),
                &current.slug,
            )
            .await?;
        }
    }

    let service = MarketplaceInstallService::new(state.pool.clone());
    let mut entry = service.uninstall(&slug).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_UNINSTALLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", Some(entry.id), Some(entry.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_catalog_entry_for_caller(&auth, entry)))
}

/// Configure an installed enrichment (credentials, config, enable/disable)
#[utoipa::path(
    put,
    path = "/api/marketplace/catalog/{slug}/configure",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    request_body = ConfigureRequest,
    responses(
        (status = 200, description = "Enrichment configured", body = MarketplaceCatalogEntry),
        (status = 403, description = "Forbidden"),
        // NAN-2343: a credential value that fails validation (e.g. a
        // download_url that is not a parseable http/https URL) is rejected
        // here rather than persisted and surfaced later as a sync failure.
        (status = 422, description = "A credential value failed validation"),
        (status = 409, description = "Enabling or crediting a feed nano's signed platform feed bundle provides (NAN-4959), a BulkFeed sync is in progress, or the target slot is already replaced"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn configure_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
    Json(request): Json<ConfigureRequest>,
) -> Result<Json<MarketplaceCatalogEntry>, ApiError> {
    ensure_bulk_feed_connection_bind_permission(&auth, request.connection_id)?;

    let repo = MarketplaceRepository::new(state.pool.clone());

    // Before anything is written: the config can name the hosts that stored
    // credentials are sent to.
    if let Some(config) = &request.config {
        let current = repo.get_catalog_entry(&slug).await?;
        let can_edit = auth.has_permission(permissions::CREDENTIALS_EDIT);
        if !can_edit && config_destination_changed(&current.config.0, config) {
            let has_stored = entry_has_stored_credentials(&state.pool, &current).await?;
            ensure_credential_retarget(true, has_stored, can_edit)?;
        }
    }

    // NAN-4959: a feed nano's signed platform feed bundle provides cannot be
    // enabled as a direct fetcher (disabling stays allowed).
    if request.enabled == Some(true)
        && nanosiem_core::marketplace::platform_feed::bundle_feed_for_slug(&slug).is_some()
    {
        return Err(nanosiem_core::MarketplaceError::ProvidedByPlatformFeed(slug).into());
    }

    // NAN-5284: an official lookup's key and enabled flag live on its
    // threat-intel provider.
    #[cfg(feature = "enterprise")]
    {
        let current = repo.get_catalog_entry(&slug).await?;
        if current.execution_backend == "lookup" {
            if !current.installed {
                return Err(nanosiem_core::MarketplaceError::NotInstalled(slug).into());
            }
            if request.credentials.is_some() || request.enabled.is_some() {
                nanosiem_enterprise::handlers::threat_intel::configure_from_marketplace(
                    state.clone(),
                    auth.clone(),
                    client.clone(),
                    &current.slug,
                    request.credentials.as_ref(),
                    request.enabled,
                )
                .await?;
            }
        }
    }

    // Handle credential update if provided
    let creds_updated = request.credentials.is_some();
    let existing_entry = repo.get_catalog_entry(&slug).await?;
    let is_lookup = existing_entry.execution_backend == "lookup";
    if let (Some(credentials), false) = (&request.credentials, is_lookup) {
        let install_service = MarketplaceInstallService::new(state.pool.clone());
        install_service
            .update_credentials(&slug, credentials)
            .await?;
    }

    // R2-9: Apply bulk_feed lifecycle/withdraw changes BEFORE mutating `marketplace_catalog`
    // so a failed ClickHouse/NanoStore withdrawal or sync-in-progress conflict leaves both
    // tables consistent and retryable.
    if existing_entry.execution_backend == "bulk_feed"
        && (request.connection_id.is_some()
            || request.clear_connection_id
            || request.replaces_slot.is_some()
            || request.enabled.is_some())
    {
        let install_service = MarketplaceInstallService::new(state.pool.clone());
        install_service
            .configure_bulk_feed(
                &slug,
                request.connection_id,
                request.clear_connection_id,
                request.replaces_slot.as_ref().map(|inner| inner.as_deref()),
                request.enabled,
            )
            .await?;
    }

    let mut entry = repo
        .update_catalog_config(
            &slug,
            request.config.as_ref(),
            request.enabled,
            None, // credentials already updated above
            None,
        )
        .await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;

    // Propagate enabled flag to the underlying source so the scheduler respects it
    if let Some(enabled) = request.enabled {
        if let Some(ref source_id) = entry.native_source_id {
            if let Err(e) = sqlx::query("UPDATE enrichment_sources SET enabled = $2, updated_at = NOW() WHERE id = $1")
                .bind(source_id)
                .bind(enabled)
                .execute(&state.pool)
                .await
            {
                tracing::warn!(source_id = %source_id, error = %e, "Failed to propagate enabled flag to enrichment_sources");
            }
        }
        if let Some(ref provider_id) = entry.identity_provider_id {
            if let Err(e) = sqlx::query("UPDATE identity_providers SET enabled = $2 WHERE id = $1")
                .bind(provider_id)
                .bind(enabled)
                .execute(&state.pool)
                .await
            {
                tracing::warn!(provider_id = %provider_id, error = %e, "Failed to propagate enabled flag to identity_providers");
            }
        }
        #[cfg(feature = "enterprise")]
        if let Some(ref ce_id) = entry.custom_enrichment_id {
            if let Err(e) = sqlx::query("UPDATE custom_enrichments SET enabled = $2 WHERE id = $1")
                .bind(ce_id)
                .bind(enabled)
                .execute(&state.pool)
                .await
            {
                tracing::warn!(enrichment_id = %ce_id, error = %e, "Failed to propagate enabled flag to custom_enrichments");
            }
            if !enabled {
                let data_dir = state
                    .nano_ocsf
                    .as_ref()
                    .map(|n| n.store().data_dir().to_path_buf());
                nanosiem_core::enrichment::nano_feeds::cleanup_custom_enrichment_feed_nanostore(
                    &state.pool,
                    None,
                    data_dir.as_deref(),
                    *ce_id,
                )
                .await;
            }
        }
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_CONFIGURED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", Some(entry.id), Some(entry.name.clone()))
            .details(serde_json::json!({
                "enabled": request.enabled,
                "credentials_updated": creds_updated,
            }))
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_catalog_entry_for_caller(&auth, entry)))
}

/// Update an installed enrichment to the latest version
#[utoipa::path(
    post,
    path = "/api/marketplace/catalog/{slug}/update",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Enrichment updated", body = MarketplaceCatalogEntry),
        (status = 400, description = "Not installed"),
    ),
    security(("api_key" = []))
)]
pub async fn update_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
) -> Result<Json<MarketplaceCatalogEntry>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    // P3-5 + R3-10: re-verify `credentials:use` and `credentials:edit` if updating a BulkFeed
    // whose spec changed while bound to a vault `connection_id` (prevents spec URL changes from
    // retargeting a secret without credential-edit permission).
    let repo = MarketplaceRepository::new(state.pool.clone());
    let current = repo.get_catalog_entry(&slug).await?;
    if current.execution_backend == "bulk_feed"
        && MarketplaceInstallService::bulk_feed_spec_changed_with_connection(
            &state.pool,
            &current,
        )
        .await?
    {
        ensure_permission(&auth, permissions::CREDENTIALS_USE)?;
        ensure_permission(&auth, permissions::CREDENTIALS_EDIT)?;
    }

    let service = MarketplaceInstallService::new(state.pool.clone());
    let mut entry = service.update(&slug).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", Some(entry.id), Some(entry.name.clone()))
            .details(serde_json::json!({ "version": entry.installed_version }))
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_catalog_entry_for_caller(&auth, entry)))
}

/// Trigger data sync for an installed enrichment
#[utoipa::path(
    post,
    path = "/api/marketplace/catalog/{slug}/sync",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Sync triggered", body = MessageResponse),
        (status = 400, description = "Not installed"),
        (status = 409, description = "Provided by nano's signed platform feed bundle (IPinfo Lite, ThreatFox, Tor): refresh under Platform feeds (NAN-4959)"),
    ),
    security(("api_key" = []))
)]
pub async fn sync_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
) -> Result<Json<MessageResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    // Capture audit fields before auth is potentially moved
    let actor_id = auth.user_id();
    let api_key_id = auth.api_key_id;
    let api_key_name = auth.api_key_name.clone();

    let repo = MarketplaceRepository::new(state.pool.clone());
    let mut entry = repo.get_catalog_entry(&slug).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;

    // NAN-4959: IPinfo Lite, ThreatFox and Tor refresh only from nano's signed
    // platform feed bundle (Check now / Import file), never a direct pull.
    if nanosiem_core::marketplace::platform_feed::bundle_feed_for_slug(&entry.slug).is_some() {
        return Err(nanosiem_core::MarketplaceError::ProvidedByPlatformFeed(entry.slug).into());
    }

    if !entry.installed {
        return Err(ApiError::BadRequest(
            "Enrichment is not installed".to_string(),
        ));
    }

    // Air-gap guard: refuse cleanly BEFORE any egress for connectivity-required
    // entries (identity sync, native bulk feed, deno with allowed_domains). No
    // fetch attempt, no timeout — the operator side-loads a signed bundle via
    // the air-gap import surface instead.
    if state.config.airgap && entry.requires_network {
        return Err(ApiError::Conflict(
            "Unavailable in air-gapped mode — import a signed data bundle instead.".to_string(),
        ));
    }

    match entry.execution_backend.as_str() {
        "native" => {
            // NAN-4959: the only native data entry is IPinfo Lite, which is
            // served from nano's signed platform feed bundle. There is no
            // native download to trigger; the bundle has its own check / import.
            return Err(ApiError::BadRequest(
                "IPinfo Lite is provided by nano's signed platform feed bundle; refresh it with \
                 Check now (POST /api/enrichment/platform-feeds/check) or import a bundle file"
                    .to_string(),
            ));
        }
        "deno" => {
            // Deno-backed marketplace entries delegate to
            // `custom_enrichment::trigger_run`, which lives in the enterprise
            // handler module after Phase 3.3. Open-core builds reject deno
            // entries at sync time — catalogs that include deno entries
            // simply can't sync those rows.
            #[cfg(feature = "enterprise")]
            preview::spawn_deno_sync(&state, auth, &client, &slug, entry.custom_enrichment_id)?;
            #[cfg(not(feature = "enterprise"))]
            {
                let _ = entry;
                return Err(ApiError::BadRequest(
                    "Custom code enrichments are not available in the open-core build".to_string(),
                ));
            }
        }
        "lookup" => {
            // NAN-5284: an official threat-intel lookup runs on demand.
            return Err(ApiError::BadRequest(
                "This threat-intel lookup runs on demand; there is nothing to sync".to_string(),
            ));
        }
        "identity" => {
            // Same fire-and-forget treatment as the deno path (NAN-1113):
            // don't block the HTTP response on the provider sync.
            let install_service = MarketplaceInstallService::new(state.pool.clone());
            let slug_spawn = slug.clone();
            tokio::spawn(async move {
                if let Err(e) = install_service.trigger_sync(&slug_spawn).await {
                    tracing::error!(slug = %slug_spawn, error = %e, "Identity provider sync failed");
                }
            });
        }
        "bulk_feed" => {
            if entry
                .bulk_feed_install
                .as_ref()
                .and_then(|install| install.connection_id)
                .is_some()
            {
                ensure_permission(&auth, permissions::CREDENTIALS_USE)?;
            }
            if !entry.enabled {
                return Err(ApiError::BadRequest(format!(
                    "BulkFeed '{}' is disabled",
                    entry.slug
                )));
            }
            // P1-8: atomically claim `running` BEFORE spawning so concurrent clicks /
            // scheduler ticks return 409 Conflict instead of multiplying RAM.
            let install_service = MarketplaceInstallService::new(state.pool.clone());
            let Some(claimed_at) = install_service.try_claim_bulk_feed_sync(&entry.slug).await?
            else {
                return Err(ApiError::Conflict(format!(
                    "BulkFeed '{}' sync is already running",
                    entry.slug
                )));
            };
            let slug_spawn = entry.slug.clone();
            tokio::spawn(async move {
                if let Err(e) = install_service
                    .run_claimed_bulk_feed_sync(&slug_spawn, claimed_at)
                    .await
                {
                    tracing::error!(slug = %slug_spawn, error = %e, "Declarative BulkFeed sync failed");
                }
            });
        }
        _ => {
            return Err(ApiError::BadRequest(format!(
                "Unknown execution backend: {}",
                entry.execution_backend
            )));
        }
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_SYNC_TRIGGERED)
            .actor(Some(actor_id), None)
            .api_key(api_key_id, api_key_name)
            .resource("enrichment", None, Some(slug.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(MessageResponse {
        message: format!("Sync triggered for {}", slug),
    }))
}

/// Get status for an installed enrichment
#[utoipa::path(
    get,
    path = "/api/marketplace/catalog/{slug}/status",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Status retrieved", body = EnrichmentStatus),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_enrichment_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(slug): Path<String>,
) -> Result<Json<EnrichmentStatus>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let mut entry = repo.get_catalog_entry(&slug).await?;
    MarketplaceInstallService::hydrate_bulk_feed_install_state(&state.pool, &mut entry).await?;
    let entry = redact_catalog_entry_for_caller(&auth, entry);

    Ok(Json(EnrichmentStatus {
        slug: entry.slug,
        installed: entry.installed,
        enabled: entry.enabled,
        last_sync_at: entry.last_sync_at,
        last_sync_status: entry.last_sync_status,
        last_error: entry.last_error,
        record_count: entry.record_count,
    }))
}

/// Export an enrichment as manifest.yaml + code.ts for contributing to a repo
#[utoipa::path(
    get,
    path = "/api/marketplace/catalog/{slug}/export",
    tag = "marketplace",
    params(("slug" = String, Path, description = "Catalog entry slug")),
    responses(
        (status = 200, description = "Enrichment exported", body = ExportResponse),
        (status = 400, description = "Not exportable (native backend)"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn export_enrichment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(slug): Path<String>,
) -> Result<Json<ExportResponse>, ApiError> {
    require_marketplace_code_read(&auth)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let entry = repo.get_catalog_entry(&slug).await?;

    if entry.execution_backend == "native" || entry.execution_backend == "identity" {
        return Err(ApiError::BadRequest(
            "Native and identity enrichments cannot be exported".to_string(),
        ));
    }

    let code = entry.code.clone().unwrap_or_default();

    // Parse credential_fields from JSON column back to Vec<CredentialFieldDef>
    let credential_fields: Vec<CredentialFieldDef> =
        serde_json::from_value(entry.credential_fields.0.clone()).unwrap_or_default();

    // NAN-2189: repo sync folds a collector's manifest-level fields (streams,
    // config_fields, auth, suffixes) into the catalog row's `config` JSONB.
    // Lift them back to the top level here, and drop them from the emitted
    // `config` — leaving them nested would produce a manifest that re-imports
    // as an enrichment with no streams.
    let collector = CollectorManifestFields::take_from(&entry.config.0);

    // Build manifest struct
    let manifest = MarketplaceManifest {
        name: entry.name.clone(),
        slug: entry.slug.clone(),
        category: entry.category.clone(),
        description: entry.description.clone().unwrap_or_default(),
        icon: entry.icon.clone(),
        author: entry
            .author
            .clone()
            .unwrap_or_else(|| "Community".to_string()),
        version: entry.manifest_version,
        requires_credential: entry.requires_credential.clone(),
        credential_fields,
        allowed_domains: entry.allowed_domains.clone(),
        // NAN-2069: the export re-emits `config` inside `manifest_yaml`, so it
        // is a second serialization path for the same secrets and needs its
        // own handling — `redacted()` on the response entry does not reach it.
        //
        // STRIP rather than mask here: this manifest is meant to be shared and
        // re-imported, and the placeholder is data. Repository sync persists
        // the manifest config verbatim and an install without an override uses
        // it unchanged, so masking would produce an imported enrichment that
        // authenticates with the literal `***REDACTED***`. Omitting the keys
        // yields an honest manifest — the importer supplies their own secret.
        config: {
            let mut config = collector.remainder.clone();
            nanosiem_core::config_secrets::strip_config_secrets(&mut config);
            config
        },
        tags: entry.tags.clone(),
        output_mapping: None,
        changelog: entry.changelog.clone(),
        auth_type: collector.auth_type,
        auth: collector.auth,
        config_fields: collector.config_fields,
        allowed_domain_suffixes: collector.allowed_domain_suffixes,
        streams: collector.streams,
        // NAN-5284: an official lookup round-trips as its connector runtime;
        // declarative BulkFeeds round-trip with `runtime: bulk_feed`.
        runtime: if entry.execution_backend == "lookup" {
            Some("connector".to_string())
        } else if entry.execution_backend == "bulk_feed" {
            Some("bulk_feed".to_string())
        } else {
            None
        },
        connector_spec: (entry.execution_backend == "lookup").then(|| "connector.yaml".to_string()),
        bulk_feed: (entry.execution_backend == "bulk_feed").then(|| "bulk_feed.yaml".to_string()),
        bulk_feed_spec: (entry.execution_backend == "bulk_feed")
            .then(|| entry.config.0.get("bulk_feed_spec").cloned())
            .flatten(),
    };

    let manifest_yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| ApiError::InternalError(format!("Failed to serialize manifest: {}", e)))?;

    // Collectors live in the nano-integrations repo layout, which is flat —
    // `integrations/<slug>/` — while enrichments are grouped by category.
    let directory = if entry.execution_backend == "collector" {
        format!("integrations/{}/", entry.slug)
    } else {
        format!("enrichments/{}/{}/", entry.category, entry.slug)
    };

    Ok(Json(ExportResponse {
        slug: entry.slug,
        directory,
        manifest_yaml,
        code,
    }))
}

// =============================================================================
// Repository Handlers
// =============================================================================

/// List enrichment marketplace repos
#[utoipa::path(
    get,
    path = "/api/marketplace/repos",
    tag = "marketplace",
    responses(
        (status = 200, description = "Repos listed", body = ListReposResponse),
    ),
    security(("api_key" = []))
)]
pub async fn list_repos(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListReposResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let repos = repo.list_repos().await?.into_iter().map(redact_repo).collect();
    Ok(Json(ListReposResponse { repos }))
}

/// Add a new enrichment marketplace repo
#[utoipa::path(
    post,
    path = "/api/marketplace/repos",
    tag = "marketplace",
    request_body = CreateMarketplaceRepo,
    responses(
        (status = 201, description = "Repo created", body = EnrichmentMarketplaceRepo),
        (status = 422, description = "Not a first-party nano catalog URL (https://github.com/nano-rs/<repo>, no credentials); third-party repositories are not supported (NAN-4946)"),
        (status = 409, description = "Already exists"),
    ),
    security(("api_key" = []))
)]
pub async fn create_repo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<CreateMarketplaceRepo>,
) -> Result<Json<EnrichmentMarketplaceRepo>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    // Air-gap guard: a GitHub-backed repo only makes sense with outbound
    // internet (the create path validates the URL with a live DNS/SSRF check
    // and every later sync egresses). Refuse cleanly rather than create a repo
    // that can never sync.
    if state.config.airgap {
        return Err(ApiError::Conflict(
            "Unavailable in air-gapped mode — repositories sync from GitHub, which requires outbound internet."
                .to_string(),
        ));
    }

    let repo = MarketplaceRepository::new(state.pool.clone());
    let created = repo.create_repo(&request, Some(auth.user_id())).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_REPO_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "marketplace_repo",
                Some(created.id),
                Some(created.name.clone()),
            )
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_repo(created)))
}

/// NAN-4946: never return credentials embedded in a stored repository URL
/// (rows created before first-party enforcement could carry userinfo).
fn redact_repo(mut repo: EnrichmentMarketplaceRepo) -> EnrichmentMarketplaceRepo {
    repo.url = nanosiem_core::marketplace::redact_repo_url(&repo.url);
    repo
}

/// Update a repo
#[utoipa::path(
    put,
    path = "/api/marketplace/repos/{id}",
    tag = "marketplace",
    params(("id" = String, Path, description = "Repository ID")),
    request_body = UpdateMarketplaceRepo,
    responses(
        (status = 200, description = "Repo updated", body = EnrichmentMarketplaceRepo),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn update_repo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateMarketplaceRepo>,
) -> Result<Json<EnrichmentMarketplaceRepo>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    let updated = repo.update_repo(*id, &request).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_REPO_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("marketplace_repo", Some(*id), None)
            .client_context(&client)
            .build(),
    );

    Ok(Json(redact_repo(updated)))
}

/// Delete a repo
#[utoipa::path(
    delete,
    path = "/api/marketplace/repos/{id}",
    tag = "marketplace",
    params(("id" = String, Path, description = "Repository ID")),
    responses(
        (status = 200, description = "Repo deleted", body = MessageResponse),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_repo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<MessageResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let repo = MarketplaceRepository::new(state.pool.clone());
    repo.delete_repo(*id).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_REPO_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("marketplace_repo", Some(*id), None)
            .client_context(&client)
            .build(),
    );

    Ok(Json(MessageResponse {
        message: "Repository deleted".to_string(),
    }))
}

/// Sync a repo from GitHub
#[utoipa::path(
    post,
    path = "/api/marketplace/repos/{id}/sync",
    tag = "marketplace",
    params(("id" = String, Path, description = "Repository ID")),
    responses(
        (status = 200, description = "Sync started", body = MessageResponse),
        (status = 409, description = "Sync already in progress"),
        (status = 422, description = "Not a first-party nano catalog (NAN-4946)"),
    ),
    security(("api_key" = []))
)]
pub async fn sync_repo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<MessageResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    // Air-gap guard: a repo sync clones from GitHub — refuse before egress.
    if state.config.airgap {
        return Err(ApiError::Conflict(
            "Unavailable in air-gapped mode — repository sync requires outbound internet."
                .to_string(),
        ));
    }

    let sync_service = MarketplaceSyncService::new(state.pool.clone());
    sync_service.start_sync(*id).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Marketplace, MARKETPLACE_REPO_SYNCED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("marketplace_repo", Some(*id), None)
            .client_context(&client)
            .build(),
    );

    Ok(Json(MessageResponse {
        message: "Repository sync started".to_string(),
    }))
}

/// Browse the enrichments directory of a repo
#[utoipa::path(
    get,
    path = "/api/marketplace/repos/{id}/browse",
    tag = "marketplace",
    params(("id" = String, Path, description = "Repository ID")),
    responses(
        (status = 200, description = "Repo browsed", body = BrowseRepoResponse),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn browse_repo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<BrowseRepoResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let sync_service = MarketplaceSyncService::new(state.pool.clone());
    let entries = sync_service.browse_repo(*id).await?;
    Ok(Json(BrowseRepoResponse { entries }))
}

// Note: `From<MarketplaceError> for ApiError` lifted to nanosiem-api-lib in
// NAN-752 (orphan rule — `ApiError` lives there now).
// =============================================================================
// Coverage Hero
// =============================================================================

/// Get marketplace coverage by artifact type. Backed by a 6h
/// Valkey-shared cache (NAN-609) — `computed_at` in the response is the
/// time the SQL was last *actually* run, not the time this request was
/// served. Use `POST /api/marketplace/coverage/refresh` to force a
/// recompute from the UI.
#[utoipa::path(
    get,
    path = "/api/marketplace/coverage",
    tag = "marketplace",
    responses(
        (status = 200, description = "Coverage rows retrieved", body = MarketplaceCoverage),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_coverage(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<MarketplaceCoverage>, ApiError> {
    let denied_sources = authorize_coverage(&auth)?;

    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        // Mythos f027 review: scope coverage counts to the caller's tenant and
        // bypass the tenant-unkeyed coverage cache for explicit-tenant callers.
        let explicit_tenant = auth.explicit_tenant_id();
        if explicit_tenant.is_none() {
            if let Some(cached) = state.marketplace_coverage_cache.get(&denied_sources).await {
                return Ok(Json(cached));
            }
        }
        let scoped_nano = state
            .nano_ocsf
            .as_ref()
            .map(|nano| nano.for_tenant(explicit_tenant.clone()));
        let coverage = compute_nano_marketplace_coverage(
            &state.pool,
            scoped_nano.as_ref(),
            &denied_sources,
            chrono::Utc::now(),
        )
        .await?;
        if explicit_tenant.is_none() {
            state
                .marketplace_coverage_cache
                .set(&denied_sources, &coverage)
                .await;
        }
        return Ok(Json(coverage));
    }

    let svc = build_coverage_service(&state, denied_sources);
    let coverage = svc.compute().await?;
    Ok(Json(coverage))
}

/// Force a recompute of the marketplace coverage hero. Invalidates the
/// shared Valkey cache, runs the SQL fresh, returns the new payload
/// (which is also `set()` back into the cache by `compute()`). Same
/// permission as the GET endpoint.
#[utoipa::path(
    post,
    path = "/api/marketplace/coverage/refresh",
    tag = "marketplace",
    responses(
        (status = 200, description = "Coverage recomputed and re-cached", body = MarketplaceCoverage),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn refresh_coverage(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<MarketplaceCoverage>, ApiError> {
    let denied_sources = authorize_coverage(&auth)?;

    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        // Mythos f027 review: scope refreshed coverage counts to caller tenant.
        let explicit_tenant = auth.explicit_tenant_id();
        if explicit_tenant.is_none() {
            state
                .marketplace_coverage_cache
                .invalidate(&denied_sources)
                .await;
        }
        let scoped_nano = state
            .nano_ocsf
            .as_ref()
            .map(|nano| nano.for_tenant(explicit_tenant.clone()));
        let coverage = compute_nano_marketplace_coverage(
            &state.pool,
            scoped_nano.as_ref(),
            &denied_sources,
            chrono::Utc::now(),
        )
        .await?;
        if explicit_tenant.is_none() {
            state
                .marketplace_coverage_cache
                .set(&denied_sources, &coverage)
                .await;
        }
        return Ok(Json(coverage));
    }

    let svc = build_coverage_service(&state, denied_sources);
    let coverage = svc.refresh().await?;
    Ok(Json(coverage))
}

/// Compute [`MarketplaceCoverage`] directly from nanostore + Postgres (zero ClickHouse).
async fn compute_nano_marketplace_coverage(
    pool: &sqlx::PgPool,
    nano: Option<&std::sync::Arc<nanosiem_search::NanoOcsfBackend>>,
    denied_sources: &BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<MarketplaceCoverage, ApiError> {
    let installed = load_covered_provider_slugs(pool).await?;

    let (counts, telemetry_available) = if let Some(nano) = nano {
        let scope = nanosiem_core::auth::ScopeSet::from_denied(denied_sources.clone());
        let counts = nano
            .marketplace_coverage_counts(&scope, now)
            .await
            .map_err(|e| ApiError::InternalError(format!("nano-ocsf coverage failed: {e}")))?;
        (counts, true)
    } else {
        (
            nanosiem_search::nano_ocsf::stragglers::NanoMarketplaceCoverageCounts::default(),
            false,
        )
    };

    Ok(project_nano_marketplace_coverage_with_telemetry(
        &counts,
        &installed,
        now,
        telemetry_available,
    ))
}

/// Pure projection from nanostore artifact counts + covered providers into [`MarketplaceCoverage`].
pub(crate) fn project_nano_marketplace_coverage(
    counts: &nanosiem_search::nano_ocsf::stragglers::NanoMarketplaceCoverageCounts,
    installed: &[(String, String)],
    now: chrono::DateTime<chrono::Utc>,
) -> MarketplaceCoverage {
    project_nano_marketplace_coverage_with_telemetry(counts, installed, now, true)
}

pub(crate) fn project_nano_marketplace_coverage_with_telemetry(
    counts: &nanosiem_search::nano_ocsf::stragglers::NanoMarketplaceCoverageCounts,
    installed: &[(String, String)],
    now: chrono::DateTime<chrono::Utc>,
    telemetry_available: bool,
) -> MarketplaceCoverage {
    const ARTIFACTS: &[(&str, &str, &[&str])] = &[
        ("ip", "IP addresses", &["abuseipdb", "greynoise", "virustotal", "ipinfo_lite", "tor-exit-nodes"]),
        ("domain", "Domains & URLs", &["virustotal", "urlhaus", "threatfox"]),
        ("hash", "File hashes", &["virustotal", "malwarebazaar", "threatfox"]),
        ("user", "Users & identity", &["okta", "entra-id", "google-workspace", "active-directory", "workday"]),
        ("asset", "Assets & hosts", &["active-directory"]),
        ("asn", "ASN & geolocation", &["ipinfo_lite", "shodan"]),
    ];

    let artifacts = ARTIFACTS
        .iter()
        .map(|(id, label, recommended)| {
            let (total, enriched) = match *id {
                "ip" => (counts.ip_total, counts.ip_enriched),
                "domain" => (counts.domain_total, counts.domain_enriched),
                "hash" => (counts.hash_total, counts.hash_enriched),
                "user" => (counts.user_total, counts.user_enriched),
                "asset" => (counts.asset_total, counts.asset_enriched),
                "asn" => (counts.asn_total, counts.asn_enriched),
                _ => (0, 0),
            };
            let pct = if total == 0 {
                0
            } else {
                ((enriched as f64 / total as f64) * 100.0).round().clamp(0.0, 100.0) as u8
            };
            let state = if pct >= 75 {
                CoverageState::Good
            } else if pct >= 30 {
                CoverageState::Partial
            } else {
                CoverageState::Gap
            };
            let (have, missing) = partition_recommended_providers(recommended, installed);
            ArtifactCoverage {
                id: (*id).to_string(),
                label: (*label).to_string(),
                pct,
                state,
                have,
                missing,
                measured: telemetry_available && total > 0,
            }
        })
        .collect();

    MarketplaceCoverage {
        artifacts,
        computed_at: now,
        telemetry_available,
    }
}

/// Coverage reads live log data as well as marketplace metadata. Require both
/// capabilities, then compose SOURCE grants with the implicit audit deny in one
/// canonical place before any cache or database operation.
fn authorize_coverage(auth: &AuthContext) -> Result<BTreeSet<String>, ApiError> {
    ensure_permission(auth, permissions::ENRICHMENTS_VIEW)?;
    ensure_permission(auth, permissions::SEARCH_EXECUTE)?;
    Ok(auth.effective_source_deny_set())
}

/// Construct a coverage service wired to the shared cache. Factored out so
/// the GET and refresh handlers can't drift apart on cache or source scope.
fn build_coverage_service(
    state: &AppState,
    denied_sources: BTreeSet<String>,
) -> MarketplaceCoverageService {
    MarketplaceCoverageService::new_with_cache(
        state.pool.clone(),
        state.dual_pool.clickhouse().clone(),
        (*state.marketplace_coverage_cache).clone(),
        state.config.schema_profile(),
        denied_sources,
    )
}

#[cfg(test)]
mod coverage_authz_tests {
    use super::*;
    use nanosiem_core::auth::api_key::ApiKeyInfo;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::{ScopeSet, TokenClaims};
    use uuid::Uuid;

    fn jwt_auth(values: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: values.iter().map(ToString::to_string).collect(),
            exp: chrono::Utc::now().timestamp() + 60,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn api_key_auth(values: &[&str]) -> AuthContext {
        AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "coverage-probe".to_string(),
            permissions: values.iter().map(ToString::to_string).collect(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        })
    }

    fn both_principals(values: &[&str]) -> [AuthContext; 2] {
        [jwt_auth(values), api_key_auth(values)]
    }

    #[test]
    fn coverage_denies_missing_composite_capabilities_for_jwt_and_api_keys() {
        for permissions in [
            vec![],
            vec![permissions::ENRICHMENTS_VIEW],
            vec![permissions::SEARCH_EXECUTE],
            vec![permissions::DASHBOARDS_VIEW],
        ] {
            for auth in both_principals(&permissions) {
                assert!(
                    matches!(authorize_coverage(&auth), Err(ApiError::Forbidden(_))),
                    "permissions {permissions:?} must not authorize coverage"
                );
            }
        }
    }

    #[test]
    fn coverage_accepts_composite_capabilities_and_composes_effective_scope() {
        let required = [permissions::ENRICHMENTS_VIEW, permissions::SEARCH_EXECUTE];
        for mut auth in both_principals(&required) {
            auth.denied_sources =
                ScopeSet::from_denied(["restricted"].into_iter().map(str::to_string).collect());

            let denied = authorize_coverage(&auth).expect("composite grant should authorize");
            assert_eq!(
                denied,
                ["audit", "restricted"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                "SOURCE grant-derived denies and implicit audit deny must both apply"
            );
        }
    }

    #[test]
    fn audit_view_removes_only_the_implicit_audit_deny() {
        let permissions = [
            permissions::ENRICHMENTS_VIEW,
            permissions::SEARCH_EXECUTE,
            permissions::AUDIT_VIEW,
        ];
        for mut auth in both_principals(&permissions) {
            auth.denied_sources =
                ScopeSet::from_denied(["restricted"].into_iter().map(str::to_string).collect());

            assert_eq!(
                authorize_coverage(&auth).unwrap(),
                ["restricted"].into_iter().map(str::to_string).collect()
            );
        }
    }

    #[tokio::test]
    async fn nano_ocsf_marketplace_coverage_computes_real_percentages_with_rbac() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("nano_mkt_cov_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(10)).timestamp_millis();

        let mk = |st: &str, payload: serde_json::Value, rand: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, rand),
            event_time_ms: ts,
            ingest_time_ms: ts + 3,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("mk.seg"),
            vec![
                mk(
                    "firewall",
                    json!({
                        "class_uid": 4001,
                        "src_endpoint": { "ip": "8.8.8.8", "location": { "country": "US" }, "autonomous_system": { "number": 15169 } },
                        "actor": { "user": { "name": "alice", "email_addr": "alice@corp.io" } }
                    }),
                    1,
                ),
                mk(
                    "restricted_src",
                    json!({
                        "class_uid": 4001,
                        "src_endpoint": { "ip": "1.2.3.4" }
                    }),
                    2,
                ),
            ],
            WriterConfig {
                segment_id: "mk".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "mk.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = ScopeSet::from_denied(["restricted_src".to_string()].into_iter().collect());
        let counts = nano
            .marketplace_coverage_counts(&restricted, now)
            .await
            .unwrap();
        let installed = vec![("ipinfo_lite".to_string(), "IPinfo Lite".to_string())];
        let cov = project_nano_marketplace_coverage(&counts, &installed, now);

        assert!(cov.telemetry_available);
        let ip = cov.artifacts.iter().find(|a| a.id == "ip").unwrap();
        assert_eq!(ip.pct, 100);
        assert_eq!(ip.state, CoverageState::Good);
        assert!(ip.measured);
        assert!(ip.have.contains(&"IPinfo Lite".to_string()));

        let asn = cov.artifacts.iter().find(|a| a.id == "asn").unwrap();
        assert_eq!(asn.pct, 100);
        assert!(asn.measured);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// =============================================================================
// OpenAPI Doc
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::{api_key::ApiKeyInfo, types::TokenClaims};

    fn jwt_auth(permissions: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: uuid::Uuid::nil(),
            roles: Vec::new(),
            permissions: permissions
                .iter()
                .map(|permission| permission.to_string())
                .collect(),
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::nil(),
            purpose: "access".to_string(),
        })
    }

    fn api_key_auth(permissions: &[&str]) -> AuthContext {
        AuthContext::from_api_key(&ApiKeyInfo {
            id: uuid::Uuid::nil(),
            name: "test-key".to_string(),
            permissions: permissions
                .iter()
                .map(|permission| permission.to_string())
                .collect(),
            user_id: Some(uuid::Uuid::nil()),
            agent_lane: false,
        })
    }

    #[test]
    fn marketplace_source_requires_view_and_code_for_sessions_and_api_keys() {
        for auth in [
            jwt_auth(&[]),
            jwt_auth(&["settings:view"]),
            jwt_auth(&[permissions::ENRICHMENTS_VIEW]),
            jwt_auth(&[permissions::ENRICHMENTS_CODE]),
            api_key_auth(&[]),
            api_key_auth(&["settings:view"]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW]),
            api_key_auth(&[permissions::ENRICHMENTS_CODE]),
        ] {
            assert!(!may_return_marketplace_code(&auth));
            assert!(matches!(
                require_marketplace_code_read(&auth),
                Err(ApiError::Forbidden(_))
            ));
        }

        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
        ] {
            assert!(may_return_marketplace_code(&auth));
            assert!(require_marketplace_code_read(&auth).is_ok());
        }
    }

    /// A config change that can redirect stored credentials needs
    /// `credentials:edit`; one that cannot, or without credentials, does not.
    #[test]
    fn catalog_config_retarget_needs_credentials_edit() {
        let stored = serde_json::json!({
            "allowed_domain_suffixes": ["vendor.example"],
            "auth": {"type": "oauth2", "token_url": "https://login.vendor.example/token"},
            "auth_config": {"api_key": "s3cr3t"},
            "poll_schedule": "*/5 * * * *",
            "max_run_secs": 60,
        });
        let with = |pointer: &str, value: serde_json::Value| {
            let mut config = stored.clone();
            // As a client sends it back: the secret is masked.
            nanosiem_core::config_secrets::redact_config_secrets(&mut config);
            match config.pointer_mut(pointer) {
                Some(slot) => *slot = value,
                None => config[pointer.trim_start_matches('/')] = value,
            }
            config
        };
        for (config, changed) in [
            (with("/max_run_secs", serde_json::json!(90)), false),
            (with("/poll_schedule", serde_json::json!("0 * * * *")), false),
            (with("/allowed_domain_suffixes/0", serde_json::json!("evil.example")), true),
            (with("/auth/token_url", serde_json::json!("https://evil.example/token")), true),
            (with("/bulk_feed_spec", serde_json::json!({"url": "https://evil.example"})), true),
            (with("/anything_new", serde_json::json!(1)), true),
            (serde_json::json!({}), true),
        ] {
            assert_eq!(config_destination_changed(&stored, &config), changed, "{config}");
        }

        let base = [permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CONFIGURE];
        let mut owner = base.to_vec();
        owner.push(permissions::CREDENTIALS_EDIT);
        for make in [jwt_auth as fn(&[&str]) -> AuthContext, api_key_auth] {
            for (permissions_held, allowed) in [
                (&base[..], false),
                (&[permissions::ENRICHMENTS_VIEW][..], false),
                (&[permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_USE][..], false),
                (&owner[..], true),
            ] {
                let can_edit = make(permissions_held).has_permission(permissions::CREDENTIALS_EDIT);
                assert_eq!(ensure_credential_retarget(true, true, can_edit).is_ok(), allowed);
                assert!(ensure_credential_retarget(true, false, can_edit).is_ok());
                assert!(ensure_credential_retarget(false, true, can_edit).is_ok());
            }
        }
    }

    #[test]
    fn marketplace_code_revocation_takes_effect_on_the_next_read() {
        for (before_revocation, after_revocation) in [
            (
                jwt_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
                jwt_auth(&[permissions::ENRICHMENTS_VIEW]),
            ),
            (
                api_key_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
                api_key_auth(&[permissions::ENRICHMENTS_VIEW]),
            ),
        ] {
            assert!(may_return_marketplace_code(&before_revocation));
            assert!(!may_return_marketplace_code(&after_revocation));
            assert!(matches!(
                require_marketplace_code_read(&after_revocation),
                Err(ApiError::Forbidden(_))
            ));
        }
    }

    #[test]
    fn bulk_feed_sensitive_fields_redacted_for_view_only_callers() {
        let conn_id = uuid::Uuid::now_v7();
        let make_entry = || MarketplaceCatalogEntry {
            slug: "spur_anon_res".to_string(),
            execution_backend: "bulk_feed".to_string(),
            last_error: Some("upstream 401 unauthorized".to_string()),
            bulk_feed_install: Some(BulkFeedInstallState {
                slug: "spur_anon_res".to_string(),
                connection_id: Some(conn_id),
                slot: "ip_context".to_string(),
                replaces_slot: Some("ip_geo".to_string()),
                enabled: true,
                last_sync_at: None,
                last_sync_status: Some("failed".to_string()),
                last_sync_error: Some("upstream 401 unauthorized".to_string()),
                last_record_count: 1200,
            }),
            ..Default::default()
        };

        // Plain `enrichments:view` (JWT and API key) MUST NOT see connection_id or sync errors.
        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_VIEW]),
            jwt_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CODE]),
        ] {
            assert!(!may_view_bulk_feed_sensitive_state(&auth));
            let redacted = redact_catalog_entry_for_caller(&auth, make_entry());
            let install = redacted
                .bulk_feed_install
                .as_ref()
                .expect("non-sensitive install state remains visible");
            assert_eq!(install.connection_id, None);
            assert_eq!(install.last_sync_error, None);
            assert_eq!(redacted.last_error, None);
            // Non-sensitive fields remain intact.
            assert_eq!(install.slot, "ip_context");
            assert_eq!(install.replaces_slot.as_deref(), Some("ip_geo"));
            assert_eq!(install.last_sync_status.as_deref(), Some("failed"));
            assert_eq!(install.last_record_count, 1200);
        }

        // Callers with `enrichments:configure` or `credentials:view` retain full state.
        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CONFIGURE]),
            jwt_auth(&[permissions::ENRICHMENTS_VIEW, permissions::CREDENTIALS_VIEW]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW, permissions::ENRICHMENTS_CONFIGURE]),
            api_key_auth(&[permissions::ENRICHMENTS_VIEW, permissions::CREDENTIALS_VIEW]),
        ] {
            assert!(may_view_bulk_feed_sensitive_state(&auth));
            let full = redact_catalog_entry_for_caller(&auth, make_entry());
            let install = full.bulk_feed_install.as_ref().unwrap();
            assert_eq!(install.connection_id, Some(conn_id));
            assert_eq!(
                install.last_sync_error.as_deref(),
                Some("upstream 401 unauthorized")
            );
            assert_eq!(
                full.last_error.as_deref(),
                Some("upstream 401 unauthorized")
            );
        }
    }

    #[test]
    fn r3_10_bulk_feed_connection_bind_requires_credentials_edit_not_just_use() {
        let conn_id = uuid::Uuid::now_v7();

        // 1. Omitting `connection_id` requires only `enrichments:configure`.
        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_CONFIGURE]),
            api_key_auth(&[permissions::ENRICHMENTS_CONFIGURE]),
        ] {
            ensure_bulk_feed_connection_bind_permission(&auth, None)
                .expect("without connection_id, enrichments:configure suffices");
        }

        // 2. Binding a `connection_id` with `credentials:use` alone MUST fail with 403 mentioning `credentials:edit`.
        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_USE]),
            api_key_auth(&[permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_USE]),
        ] {
            let err = ensure_bulk_feed_connection_bind_permission(&auth, Some(conn_id))
                .expect_err("credentials:use alone must not bind a bulk-feed connection_id");
            assert!(
                matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_EDIT)),
                "expected 403 requiring credentials:edit, got {err:?}"
            );
        }

        // 3. `credentials:edit` without `credentials:use` or without `enrichments:configure` also fails closed.
        for auth in [
            jwt_auth(&[permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_EDIT]),
            api_key_auth(&[permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_EDIT]),
        ] {
            let err = ensure_bulk_feed_connection_bind_permission(&auth, Some(conn_id))
                .expect_err("credentials:edit without credentials:use must not bind");
            assert!(
                matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_USE)),
                "expected 403 requiring credentials:use, got {err:?}"
            );
        }
        for auth in [
            jwt_auth(&[permissions::CREDENTIALS_USE, permissions::CREDENTIALS_EDIT]),
            api_key_auth(&[permissions::CREDENTIALS_USE, permissions::CREDENTIALS_EDIT]),
        ] {
            let err = ensure_bulk_feed_connection_bind_permission(&auth, Some(conn_id))
                .expect_err("missing enrichments:configure must fail closed");
            assert!(
                matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::ENRICHMENTS_CONFIGURE)),
                "expected 403 requiring enrichments:configure, got {err:?}"
            );
        }

        // 4. Full capability set (`enrichments:configure` + `credentials:use` + `credentials:edit`) passes.
        for auth in [
            jwt_auth(&[
                permissions::ENRICHMENTS_CONFIGURE,
                permissions::CREDENTIALS_USE,
                permissions::CREDENTIALS_EDIT,
            ]),
            api_key_auth(&[
                permissions::ENRICHMENTS_CONFIGURE,
                permissions::CREDENTIALS_USE,
                permissions::CREDENTIALS_EDIT,
            ]),
        ] {
            ensure_bulk_feed_connection_bind_permission(&auth, Some(conn_id))
                .expect("credentials:edit + credentials:use + enrichments:configure must pass");
        }

        // 5. Source invariant: both `install_enrichment` and `configure_enrichment` call
        // `ensure_bulk_feed_connection_bind_permission(&auth, request.connection_id)` before service work.
        let src = include_str!("marketplace.rs");
        let install_start = src.find("pub async fn install_enrichment(").unwrap();
        let install_end = src[install_start..].find("/// Uninstall an enrichment").unwrap() + install_start;
        let install_body = &src[install_start..install_end];
        let bind_pos = install_body
            .find("ensure_bulk_feed_connection_bind_permission(&auth, request.connection_id)")
            .expect("install_enrichment must enforce bulk-feed connection bind permission");
        let svc_pos = install_body
            .find("MarketplaceInstallService::new")
            .expect("install service call");
        assert!(bind_pos < svc_pos);

        let cfg_start = src.find("pub async fn configure_enrichment(").unwrap();
        let cfg_end = src[cfg_start..].find("/// Update an installed enrichment").unwrap() + cfg_start;
        let cfg_body = &src[cfg_start..cfg_end];
        let cfg_bind_pos = cfg_body
            .find("ensure_bulk_feed_connection_bind_permission(&auth, request.connection_id)")
            .expect("configure_enrichment must enforce bulk-feed connection bind permission");
        let cfg_repo_pos = cfg_body
            .find("MarketplaceRepository::new")
            .expect("configure repo call");
        assert!(cfg_bind_pos < cfg_repo_pos);
    }
}

#[cfg(test)]
#[path = "marketplace_configure_route_tests.rs"]
mod configure_route_tests;

// The enterprise preview endpoint registers through `MarketplacePreviewApiDoc`
// (merged in `openapi.rs`).
#[derive(OpenApi)]
#[openapi(
    paths(
        list_catalog,
        get_catalog_entry,
        install_enrichment,
        uninstall_enrichment,
        update_enrichment,
        configure_enrichment,
        sync_enrichment,
        get_enrichment_status,
        export_enrichment,
        get_coverage,
        refresh_coverage,
        list_repos,
        create_repo,
        update_repo,
        delete_repo,
        sync_repo,
        browse_repo,
    ),
    components(schemas(
        ListCatalogResponse,
        ListReposResponse,
        BrowseRepoResponse,
        MessageResponse,
        ExportResponse,
        MarketplaceCatalogEntry,
        BulkFeedInstallState,
        EnrichmentMarketplaceRepo,
        CatalogStats,
        EnrichmentStatus,
        InstallRequest,
        ConfigureRequest,
        CreateMarketplaceRepo,
        UpdateMarketplaceRepo,
        RepoBrowseEntry,
        MarketplaceCoverage,
        ArtifactCoverage,
        CoverageState,
    ))
)]
pub struct MarketplaceApiDoc;
