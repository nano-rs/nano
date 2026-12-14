// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rule Repository endpoint handlers
//!
//! Split into focused submodules by domain:
//! - `types` — request/response types and query parameters
//! - `crud` — list, get, create, update, delete
//! - `sync` — repository sync and status
//! - `rules` — folder browsing, rule listing, preview, import
//! - `coverage` — coverage analysis, refresh
//! - `upstream` — upstream change detection and diff
//! - `batch` — batch import and remove operations

mod batch;
mod coverage;
mod crud;
mod rules;
mod sync;
pub mod types;
mod upstream;

pub use batch::*;
pub use coverage::*;
pub use crud::*;
pub use rules::*;
// Explicit: glob re-exports skip `pub(crate)` items, and the composite
// capability tests reach this policy helper from outside the module. Production
// callers (`coverage::get_coverage`) reach it as a sibling via `super::rules`.
#[cfg(test)]
pub(crate) use rules::live_inventory_access;
pub use sync::*;
pub use types::*;
pub use upstream::*;

use nanosiem_core::RuleRepositoryService;

use super::AuditExt;
use crate::{error::ApiError, state::AppState};

// =============================================================================
// SHARED HELPERS
// =============================================================================

/// Create a RuleRepositoryService from app state
pub(crate) fn get_rule_repo_service(state: &AppState) -> Result<RuleRepositoryService, ApiError> {
    let service = RuleRepositoryService::with_dual_pool(&state.dual_pool)
        .with_skip_materialized_views(state.nano_ocsf.is_some());
    let detection_service = std::sync::Arc::new(state.detection_service.clone());
    Ok(service.with_detection_service(detection_service))
}

type NanoCoverageInventory = std::collections::HashMap<String, std::collections::HashSet<String>>;

const NANO_COVERAGE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

// Carbon-33 P0-2: key the coverage inventory cache by `Option<String>` tenant_id so one
// tenant's source_types/fields can never leak across tenants.
fn nano_coverage_cache(
) -> &'static tokio::sync::RwLock<
    std::collections::HashMap<Option<String>, (std::time::Instant, NanoCoverageInventory)>,
> {
    static CACHE: std::sync::OnceLock<
        tokio::sync::RwLock<
            std::collections::HashMap<Option<String>, (std::time::Instant, NanoCoverageInventory)>,
        >,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| tokio::sync::RwLock::new(std::collections::HashMap::new()))
}

/// Build (or return cached) raw, tenant-isolated per-`source_type` field inventory from
/// `nanostore` for rule-repository coverage analysis and import preview.
///
/// The cached map is per-tenant raw/unscoped (identical to ClickHouse `CoverageAnalyzer`);
/// every read applies the caller's `LiveInventoryAccess` / `ScopeSet`.
pub(crate) async fn load_nanostore_coverage_inventory(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    force_refresh: bool,
) -> Result<NanoCoverageInventory, ApiError> {
    let cache_key = nano.tenant_filter().map(str::to_string);
    if !force_refresh {
        let guard = nano_coverage_cache().read().await;
        if let Some((captured_at, ref inventory)) = guard.get(&cache_key) {
            if captured_at.elapsed() < NANO_COVERAGE_CACHE_TTL {
                return Ok(inventory.clone());
            }
        }
    }

    let now = chrono::Utc::now();
    let nano_for_overview = std::sync::Arc::clone(nano);
    let overview = tokio::task::spawn_blocking(move || {
        nano_for_overview.telemetry_overview(&nanosiem_core::auth::ScopeSet::unrestricted(), now)
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("nanostore coverage overview failed: {e}")))?;

    let start = now - chrono::Duration::days(7);
    let scope = nanosiem_core::auth::ScopeSet::unrestricted();
    let mut inventory: NanoCoverageInventory = std::collections::HashMap::new();

    for source in overview.sources {
        let source_type = source.source_type;
        let lc = source_type.to_lowercase();
        if matches!(
            lc.as_str(),
            "audit" | "findings" | "signal" | "signals" | "detection_finding"
        ) {
            continue;
        }
        let escaped = source_type.replace('\\', "\\\\").replace('"', "\\\"");
        let query = format!("metadata.log_source=\"{escaped}\"");
        let mut fields: std::collections::HashSet<String> = std::collections::HashSet::new();

        for bucket in [
            nanosiem_core::search::service::DynamicFieldBucket::Extended,
            nanosiem_core::search::service::DynamicFieldBucket::Spill,
        ] {
            let req = nanosiem_search::handlers::FieldInventoryRequest {
                query: query.clone(),
                start,
                end: now,
                bucket: Some(bucket),
                request_id: None,
                dataset: None,
            };
            match nano.field_inventory(&req, &scope).await {
                Ok(inv) => {
                    for f in inv.names {
                        fields.insert(normalize_coverage_bucket_field(bucket, f));
                    }
                }
                Err(e) => {
                    tracing::debug!(
                        source_type = %source_type,
                        error = %e,
                        "nanostore rule coverage field inventory bucket failed"
                    );
                }
            }
        }
        inventory.insert(source_type, fields);
    }

    let mut guard = nano_coverage_cache().write().await;
    if guard.len() >= 64 {
        guard.retain(|_, (ts, _)| ts.elapsed() < NANO_COVERAGE_CACHE_TTL);
        if guard.len() >= 64 {
            guard.clear();
        }
    }
    guard.insert(cache_key, (std::time::Instant::now(), inventory.clone()));
    Ok(inventory)
}

/// Re-prefix `DynamicFieldBucket::Spill` names with `"unmapped."` so
/// `CoverageAnalyzer::set_available_fields_from_field_names` matches canonical
/// OCSF `unmapped.*` paths in detection rules instead of flagging them missing.
pub(crate) fn normalize_coverage_bucket_field(
    bucket: nanosiem_core::search::service::DynamicFieldBucket,
    name: String,
) -> String {
    match bucket {
        nanosiem_core::search::service::DynamicFieldBucket::Spill => {
            if name.starts_with("unmapped.") {
                name
            } else {
                format!("unmapped.{name}")
            }
        }
        nanosiem_core::search::service::DynamicFieldBucket::Extended => name,
    }
}

#[cfg(test)]
mod coverage_inventory_tests {
    use super::normalize_coverage_bucket_field;
    use nanosiem_core::search::service::DynamicFieldBucket;

    #[test]
    fn spill_bucket_fields_are_reprefixed_with_unmapped() {
        assert_eq!(
            normalize_coverage_bucket_field(DynamicFieldBucket::Spill, "EventID".to_string()),
            "unmapped.EventID"
        );
        assert_eq!(
            normalize_coverage_bucket_field(
                DynamicFieldBucket::Spill,
                "unmapped.EventID".to_string()
            ),
            "unmapped.EventID"
        );
        assert_eq!(
            normalize_coverage_bucket_field(
                DynamicFieldBucket::Extended,
                "process.cmd_line".to_string()
            ),
            "process.cmd_line"
        );
    }
}

// Note: `From<RuleRepositoryError> for ApiError` lifted to nanosiem-api-lib
// in NAN-752 (orphan rule — `ApiError` lives there now).

/// OpenAPI documentation for rule repository endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_repositories,
        get_repository,
        create_repository,
        update_repository,
        delete_repository,
        sync_repository,
        get_sync_status,
        list_folders,
        list_repository_rules,
        get_repository_rule,
        preview_import,
        import_rule,
        batch_import_rules,
        remove_all_imported,
        get_coverage,
        refresh_coverage,
        get_upstream_updates,
        get_upstream_diff,
        dismiss_upstream_changes,
    ),
    components(schemas(
        ListRepositoriesResponse,
        CreateRepositoryRequest,
        UpdateRepositoryRequest,
        ListFoldersResponse,
        RepositoryRuleResponse,
        ImportRuleRequest,
        ImportRuleResponse,
        BatchImportRequest,
        BatchImportItem,
        BatchImportResponse,
        BatchRemoveResponse,
        BatchFailure,
        BatchRemoveFailure,
        SyncStartResponse,
        SyncStatusResponse,
        UpstreamUpdatesResponse,
    ))
)]
pub struct RuleRepositoriesApiDoc;
