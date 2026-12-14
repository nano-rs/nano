// SPDX-License-Identifier: AGPL-3.0-or-later

//! Single artifact and bulk prevalence lookup handlers

use axum::http::StatusCode;
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use tracing::error;

use super::types::{
    BulkPrevalenceRequest, BulkPrevalenceResponse, PrevalenceQuery, PrevalenceResponse,
};
use super::{
    MAX_BULK_ARTIFACTS, effective_artifact_scope, parse_time_window,
    redact_prevalence_data_for_tenant, redact_prevalence_data_list_for_tenant,
};
use crate::middleware::{AuthContext, check_permission};
use crate::state::AppState;
use nanosiem_core::auth::permissions;
use nanosiem_core::prevalence::coverage::{ArtifactKind, CoverageSource};

/// GET /api/prevalence/hash/{hash}
///
/// Get prevalence data for a specific file hash.
/// Requirements: 4.1
#[utoipa::path(
    get,
    path = "/api/prevalence/hash/{hash}",
    tag = "prevalence",
    params(
        ("hash" = String, Path, description = "File hash to look up"),
        PrevalenceQuery
    ),
    responses(
        (status = 200, description = "Prevalence data for hash", body = PrevalenceResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_hash_prevalence(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(hash): Path<String>,
    Query(params): Query<PrevalenceQuery>,
) -> Result<Json<PrevalenceResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    let time_window = parse_time_window(params.window.as_deref());
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = nanosiem_core::prevalence::PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        if !config.enable_hash_tracking {
            return Err((
                StatusCode::BAD_REQUEST,
                "Prevalence tracking is disabled for hash".to_string(),
            ));
        }
        let viewer_scope = auth.effective_viewer_scope();
        return match nano
            .prevalence_lookup_hash(hash, time_window, config.rarity_threshold, &viewer_scope)
            .await
        {
            Ok((mut data, product_state)) => {
                redact_prevalence_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
                Ok(Json(PrevalenceResponse {
                    data,
                    product_state: Some(product_state),
                }))
            }
            Err(e) => {
                error!("Failed to get hash prevalence (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    match prevalence_service
        .get_hash_prevalence(&hash, time_window, &scope)
        .await
    {
        Ok(mut data) => {
            // A miss outside prevalence coverage (for THIS artifact's kind and
            // the caller's sources) is unknown, not zero hosts.
            let report = prevalence_service
                .coverage_report(time_window, CoverageSource::Live, &scope)
                .await;
            report.apply(&mut data);
            let product_state = report
                .kind(ArtifactKind::try_of(data.artifact_type).unwrap_or(ArtifactKind::Hash))
                .clone();
            redact_prevalence_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
            Ok(Json(PrevalenceResponse {
                data,
                product_state: Some(product_state),
            }))
        }
        Err(e) => {
            error!("Failed to get hash prevalence: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// GET /api/prevalence/domain/{domain}
///
/// Get prevalence data for a specific domain.
/// Requirements: 4.2
#[utoipa::path(
    get,
    path = "/api/prevalence/domain/{domain}",
    tag = "prevalence",
    params(
        ("domain" = String, Path, description = "Domain to look up"),
        PrevalenceQuery
    ),
    responses(
        (status = 200, description = "Prevalence data for domain", body = PrevalenceResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_domain_prevalence(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(domain): Path<String>,
    Query(params): Query<PrevalenceQuery>,
) -> Result<Json<PrevalenceResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    let time_window = parse_time_window(params.window.as_deref());
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = nanosiem_core::prevalence::PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        if !config.enable_domain_tracking {
            return Err((
                StatusCode::BAD_REQUEST,
                "Prevalence tracking is disabled for domain".to_string(),
            ));
        }
        let viewer_scope = auth.effective_viewer_scope();
        return match nano
            .prevalence_lookup_domain(domain, time_window, config.rarity_threshold, &viewer_scope)
            .await
        {
            Ok((mut data, product_state)) => {
                redact_prevalence_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
                Ok(Json(PrevalenceResponse {
                    data,
                    product_state: Some(product_state),
                }))
            }
            Err(e) => {
                error!("Failed to get domain prevalence (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    match prevalence_service
        .get_domain_prevalence(&domain, time_window, &scope)
        .await
    {
        Ok(mut data) => {
            // A miss outside prevalence coverage (for THIS artifact's kind and
            // the caller's sources) is unknown, not zero hosts.
            let report = prevalence_service
                .coverage_report(time_window, CoverageSource::Live, &scope)
                .await;
            report.apply(&mut data);
            let product_state = report
                .kind(ArtifactKind::try_of(data.artifact_type).unwrap_or(ArtifactKind::Domain))
                .clone();
            redact_prevalence_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
            Ok(Json(PrevalenceResponse {
                data,
                product_state: Some(product_state),
            }))
        }
        Err(e) => {
            error!("Failed to get domain prevalence: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// POST /api/prevalence/bulk
///
/// Get prevalence data for multiple artifacts in a single request.
/// Limited to 100 artifacts per request. Host counts are the 30-day
/// prevalence baseline (NAN-5722); `window` only requires the artifact to
/// have been seen inside it.
/// Requirements: 4.3
#[utoipa::path(
    post,
    path = "/api/prevalence/bulk",
    tag = "prevalence",
    request_body = BulkPrevalenceRequest,
    responses(
        (status = 200, description = "Bulk prevalence data", body = BulkPrevalenceResponse),
        (status = 400, description = "Bad request - Too many artifacts"),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_bulk_prevalence(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<BulkPrevalenceRequest>,
) -> Result<Json<BulkPrevalenceResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    // Validate artifact count
    if request.artifacts.len() > MAX_BULK_ARTIFACTS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Too many artifacts: {} (max: {})",
                request.artifacts.len(),
                MAX_BULK_ARTIFACTS
            ),
        ));
    }

    let time_window = parse_time_window(request.window.as_deref());
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = nanosiem_core::prevalence::PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let enabled_artifacts: Vec<String> = request
            .artifacts
            .into_iter()
            .filter(|a| {
                let kind = nanosiem_core::prevalence::ArtifactType::detect(a);
                if kind.is_any_ip() {
                    config.enable_ip_tracking
                } else if kind.is_any_domain() {
                    config.enable_domain_tracking
                } else if kind.is_process() {
                    true
                } else {
                    config.enable_hash_tracking
                }
            })
            .collect();
        let viewer_scope = auth.effective_viewer_scope();
        return match nano
            .prevalence_lookup_bulk(
                enabled_artifacts,
                time_window,
                config.rarity_threshold,
                &viewer_scope,
            )
            .await
        {
            Ok((mut data, product_state)) => {
                redact_prevalence_data_list_for_tenant(&mut data, caller_tenant.as_deref()).await;
                let total = data.len();
                Ok(Json(BulkPrevalenceResponse {
                    data,
                    total,
                    product_state: Some(product_state),
                }))
            }
            Err(e) => {
                error!("Failed to get bulk prevalence (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    match prevalence_service
        .get_bulk_prevalence(&request.artifacts, time_window, &scope)
        .await
    {
        Ok(mut data) => {
            // A miss outside prevalence coverage is unknown, not zero hosts.
            let report = prevalence_service
                .coverage_report(time_window, CoverageSource::Live, &scope)
                .await;
            let mut kinds: Vec<ArtifactKind> = data
                .iter()
                .filter_map(|row| ArtifactKind::try_of(row.artifact_type))
                .collect();
            kinds.sort();
            kinds.dedup();
            for row in &mut data {
                report.apply(row);
            }
            let product_state = report.combined(&kinds);
            redact_prevalence_data_list_for_tenant(&mut data, caller_tenant.as_deref()).await;
            let total = data.len();
            Ok(Json(BulkPrevalenceResponse {
                data,
                total,
                product_state: Some(product_state),
            }))
        }
        Err(e) => {
            error!("Failed to get bulk prevalence: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}
