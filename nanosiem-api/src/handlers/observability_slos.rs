// SPDX-License-Identifier: AGPL-3.0-or-later

//! SLO (service-level objective) CRUD for the Observability console (NAN-1536).
//!
//! SLO *definitions* are PostgreSQL-backed (`observability_slos`, migration
//! 209). Their *attainment* — `current` SLI, `budget_remaining_pct`,
//! `burn_rate`, `status` — comes from the SLO scheduler's persisted result
//! (`observability_slo_evaluations`, migration 295, NAN-3894) while it is
//! fresh for the current definition, else it is computed live from
//! `otel_spans` over the SLO's rolling `window_days` window. Either way a
//! window the target service's telemetry does not fully cover (first seen
//! inside it, or a gap over 6 h) reports `partial`.
//!
//! The list endpoint computes live attainment from `otel_spans`, so it requires
//! `search:view` AND `search:execute` (NAN-2083): a view-only principal that is
//! denied canonical search must not be able to run this span aggregate through
//! the wrapper. Mutations require `settings:system` (SLOs are configuration)
//! and return only the persisted definition, so they never execute a live
//! search as a side effect (NAN-2139).

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{AuthContext, ensure_permission};
use crate::state::AppState;
use nanosiem_core::auth::permissions;
use nanosiem_core::observability::evaluation_state::{
    SloEvaluationRecord as EvaluationRecord, list_fresh_slo_evaluations,
};
use nanosiem_core::observability::{SloDefinition, SloRepository, SloRepositoryError, SloSliKind};
use nanosiem_core::query::TimeRange;
use nanosiem_core::typeid::TypeIdParam;

const NAME_MAX_LEN: usize = 200;
const SERVICE_MAX_LEN: usize = 200;
// O5 (NAN-1721): the window cap ties `window_days` to the 30-day TTL on
// `otel_spans` (clickhouse/138) and the RED rollups (clickhouse/143). A window
// longer than retention would compute attainment over TTL-dropped spans and
// silently overstate it — old breaches age out and the budget resets toward
// ~100% while the window still claims to cover them. We enforce ≤ 30 here in the
// handler rather than in the shipped PG migration 209 CHECK (which still permits
// ≤ 90 and must not be modified).
const WINDOW_DAYS_MAX: i32 = 30;

/// An SLO with its attainment merged in. Flattens the stored
/// [`SloDefinition`] and adds the computed fields.
///
/// Attainment comes from the SLO scheduler's persisted result while it is
/// fresh for the current definition (NAN-3894), else from a live compute.
/// `current` / `budget_remaining_pct` / `burn_rate` are `null` when the
/// status is `partial` (the target service's telemetry does not cover the
/// whole window, so there is no honest number).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Slo {
    #[serde(flatten)]
    #[schema(value_type = SloDefinition)]
    pub definition: SloDefinition,
    /// Current SLI attainment in `0..1` over the window.
    pub current: Option<f64>,
    /// Error budget remaining as a percentage of the allowed budget
    /// (`100` = full budget; `0` = budget exhausted; can go negative when
    /// breaching). `100` when the SLO is perfectly met.
    pub budget_remaining_pct: Option<f64>,
    /// Burn rate: how fast the budget is being consumed relative to the
    /// window. `1.0` = on track to exactly exhaust the budget at window end;
    /// `>1` = burning too fast. `0` when there is budget to spare / no errors.
    pub burn_rate: Option<f64>,
    /// Rollup status: `ok` | `at_risk` | `breaching` | `no_data` | `partial`.
    pub status: String,
    /// When the scheduler last evaluated this SLO; `null` when the figures
    /// were computed live for this request (no fresh scheduled result).
    pub evaluated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Response for the SLO list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListSlosResponse {
    pub slos: Vec<Slo>,
}

/// Request body for creating / updating an SLO.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SloRequest {
    pub name: String,
    pub service: String,
    /// `availability` | `latency`.
    pub sli_kind: SloSliKind,
    /// Objective as a fraction in (0,1], e.g. 0.995.
    pub target: f64,
    /// Rolling evaluation window in days (1..=30, capped at span retention).
    pub window_days: i32,
    /// Required when `sli_kind = latency`: per-span duration threshold (ms).
    #[serde(default)]
    pub latency_threshold_ms: Option<f64>,
}

impl SloRequest {
    /// Validate + normalize the request. Returns the trimmed (name, service)
    /// and the threshold appropriate to the kind.
    fn validate(&self) -> Result<(String, String, Option<f64>), ApiError> {
        let name = self.name.trim().to_string();
        let service = self.service.trim().to_string();
        if name.is_empty() {
            return Err(ApiError::BadRequest("name must not be empty".to_string()));
        }
        if service.is_empty() {
            return Err(ApiError::BadRequest(
                "service must not be empty".to_string(),
            ));
        }
        if name.len() > NAME_MAX_LEN {
            return Err(ApiError::BadRequest(format!(
                "name exceeds {NAME_MAX_LEN} chars"
            )));
        }
        if service.len() > SERVICE_MAX_LEN {
            return Err(ApiError::BadRequest(format!(
                "service exceeds {SERVICE_MAX_LEN} chars"
            )));
        }
        if !(self.target > 0.0 && self.target <= 1.0) {
            return Err(ApiError::BadRequest(
                "target must be a fraction in (0, 1]".to_string(),
            ));
        }
        if !(1..=WINDOW_DAYS_MAX).contains(&self.window_days) {
            return Err(ApiError::BadRequest(format!(
                "window_days must be in 1..={WINDOW_DAYS_MAX} (capped at the {WINDOW_DAYS_MAX}-day span retention)"
            )));
        }
        let threshold = match self.sli_kind {
            SloSliKind::Latency => {
                let t = self.latency_threshold_ms.filter(|v| v.is_finite() && *v > 0.0);
                if t.is_none() {
                    return Err(ApiError::BadRequest(
                        "latency_threshold_ms (positive) is required for sli_kind=latency"
                            .to_string(),
                    ));
                }
                t
            }
            // Availability ignores any supplied threshold (DB CHECK requires NULL).
            SloSliKind::Availability => None,
        };
        Ok((name, service, threshold))
    }
}

fn map_repo_err(e: SloRepositoryError) -> ApiError {
    match e {
        SloRepositoryError::NotFound(_) => ApiError::NotFound("SLO not found".to_string()),
        SloRepositoryError::Invalid(msg) => ApiError::BadRequest(msg),
        SloRepositoryError::DatabaseError(db) => ApiError::DatabaseError(db.to_string()),
    }
}

/// Compute live attainment for one SLO definition directly from nanostore (zero ClickHouse).
pub(crate) async fn enrich_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    def: SloDefinition,
    scope: &nanosiem_core::auth::ScopeSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Slo, ApiError> {
    enrich_nano_ocsf_for_tenant(nano, None, def, scope, now).await
}

/// Tenant-scoped live attainment for one SLO definition directly from nanostore (or proxied
/// to `nanosiem-search` in Multi-VM deployments where `NANO_OTEL_REMOTE_SYNC=false`).
pub(crate) async fn enrich_nano_ocsf_for_tenant(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    tenant_id: Option<&str>,
    def: SloDefinition,
    scope: &nanosiem_core::auth::ScopeSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Slo, ApiError> {
    let comp = if let Some((base_url, token)) =
        crate::handlers::observability_search_proxy::resolve_otel_search_proxy(nano)
    {
        crate::handlers::observability_search_proxy::proxy_evaluate_slo(
            &base_url,
            &token,
            tenant_id,
            &def.service,
            def.sli_kind,
            def.latency_threshold_ms,
            def.window_days,
            scope,
            now,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, slo_service = %def.service, "proxied nano-ocsf SLO compute failed");
            ApiError::InternalError("Failed to compute SLO attainment".to_string())
        })?
    } else {
        nano.evaluate_slo_nano_for_tenant(
            tenant_id,
            &def.service,
            def.sli_kind,
            def.latency_threshold_ms,
            def.window_days,
            scope,
            now,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, slo_service = %def.service, "nano-ocsf SLO compute failed");
            ApiError::InternalError("Failed to compute SLO attainment".to_string())
        })?
    };

    let evaluation = nanosiem_core::observability::eval::slo_evaluation(
        def.target,
        comp.current,
        comp.no_data,
        !comp.complete,
    );
    let partial = evaluation.status == "partial";
    Ok(Slo {
        definition: def,
        current: (!partial).then_some(comp.current),
        budget_remaining_pct: (!partial).then_some(evaluation.budget_remaining_pct),
        burn_rate: (!partial).then_some(evaluation.burn_rate),
        status: evaluation.status.to_string(),
        evaluated_at: None,
    })
}

/// Compute the live attainment for one SLO definition from `otel_spans` with
/// the full-window coverage probe (NAN-3894) and merge it into a [`Slo`].
/// The budget / burn / status math is shared with the scheduler
/// ([`nanosiem_core::observability::eval::slo_evaluation`]).
async fn enrich(
    state: &AppState,
    def: SloDefinition,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> Result<Slo, ApiError> {
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(tenant_id.map(str::to_string));
        return enrich_nano_ocsf_for_tenant(&scoped_nano, tenant_id, def, scope, chrono::Utc::now())
            .await;
    }

    let now = chrono::Utc::now();
    let begin = now - chrono::Duration::days(def.window_days as i64);
    let time_range = TimeRange::new(begin, now);

    let (current, _total, no_data, complete) = state
        .user_search_service
        .observability_slo_compute_with_coverage(
            &def.service,
            def.sli_kind.to_query_kind(),
            def.latency_threshold_ms,
            &time_range,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, slo_service = %def.service, "SLO compute failed");
            ApiError::InternalError("Failed to compute SLO attainment".to_string())
        })?;

    // O17 (NAN-1721): a zero-traffic window computes `current = 1.0` (no spans →
    // nothing failed); `no_data` keeps it from reading as attained. NAN-3894:
    // an uncovered window is `partial` and carries no figures at all.
    let evaluation =
        nanosiem_core::observability::eval::slo_evaluation(def.target, current, no_data, !complete);
    let partial = evaluation.status == "partial";
    Ok(Slo {
        definition: def,
        current: (!partial).then_some(current),
        budget_remaining_pct: (!partial).then_some(evaluation.budget_remaining_pct),
        burn_rate: (!partial).then_some(evaluation.burn_rate),
        status: evaluation.status.to_string(),
        evaluated_at: None,
    })
}

/// Merge a fresh persisted scheduler result. `no_data` keeps the historical
/// read-path figures (`current = 1`, full budget, zero burn) so existing
/// consumers see the same shape whether the number is live or persisted.
fn from_persisted(def: SloDefinition, record: EvaluationRecord) -> Slo {
    let no_data = record.status == "no_data";
    Slo {
        definition: def,
        current: record.current.or(no_data.then_some(1.0)),
        budget_remaining_pct: record.budget_remaining_pct.or(no_data.then_some(100.0)),
        burn_rate: record.burn_fast.or(no_data.then_some(0.0)),
        status: record.status,
        evaluated_at: Some(record.evaluated_at),
    }
}

/// Merge persisted SLO records and concurrently evaluate missing SLOs against `nanostore`
/// (`buffer_unordered(8)`), preserving exact input `defs` ordering in the returned list.
pub(crate) async fn resolve_slos_nano_ocsf_batch(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    tenant_id: Option<&str>,
    defs: Vec<SloDefinition>,
    mut persisted: std::collections::HashMap<uuid::Uuid, EvaluationRecord>,
    scope: &nanosiem_core::auth::ScopeSet,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<Slo>, ApiError> {
    use futures::stream::{self, StreamExt};

    let mut slots: Vec<Option<Slo>> = (0..defs.len()).map(|_| None).collect();
    let mut live_needed: Vec<(usize, SloDefinition)> = Vec::new();
    for (idx, def) in defs.into_iter().enumerate() {
        match persisted.remove(&def.id) {
            Some(record) => slots[idx] = Some(from_persisted(def, record)),
            None => live_needed.push((idx, def)),
        }
    }

    if !live_needed.is_empty() {
        let scoped_nano = nano.for_tenant(tenant_id.map(str::to_string));
        let results: Vec<Result<(usize, Slo), ApiError>> = stream::iter(live_needed)
            .map(|(idx, def)| {
                let scoped_nano = &scoped_nano;
                async move {
                    let slo =
                        enrich_nano_ocsf_for_tenant(scoped_nano, tenant_id, def, scope, now)
                            .await?;
                    Ok((idx, slo))
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

        for res in results {
            let (idx, slo) = res?;
            slots[idx] = Some(slo);
        }
    }

    Ok(slots.into_iter().flatten().collect())
}

/// List all SLOs with live attainment.
#[utoipa::path(
    get,
    path = "/api/observability/slos",
    tag = "observability",
    responses(
        (status = 200, description = "SLOs with live attainment", body = ListSlosResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_slos(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListSlosResponse>, ApiError> {
    // NAN-2083: `enrich` runs a live `otel_spans` aggregate per SLO. Gate on
    // `search:execute` (not just the view capability) before any query, so a
    // view-only principal cannot reach span data through this wrapper.
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

    let repo = SloRepository::new(state.pool.clone());
    let defs = repo.list().await.map_err(map_repo_err)?;
    let viewer_scope = auth.effective_viewer_scope();
    let explicit_tenant = auth.explicit_tenant_id();
    // NAN-3894: serve the scheduler's fresh result for the current definition;
    // compute live only for SLOs without one (scheduler not running yet, just
    // created or edited). Persisted scheduler evaluations are global/unscoped,
    // so restricted-scope or tenant-scoped callers always compute live under
    // their own RBAC + tenant scope to prevent cross-tenant/cross-scope leaks.
    let mut persisted: std::collections::HashMap<uuid::Uuid, EvaluationRecord> =
        if viewer_scope.is_restricted() || explicit_tenant.is_some() {
            Default::default()
        } else {
            match list_fresh_slo_evaluations(&state.pool).await {
                Ok(rows) => rows.into_iter().map(|r| (r.slo_id, r)).collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "SLO evaluation state unavailable; computing live");
                    Default::default()
                }
            }
        };

    let slos = if let Some(ref nano) = state.nano_ocsf {
        resolve_slos_nano_ocsf_batch(
            nano,
            explicit_tenant.as_deref(),
            defs,
            persisted,
            &viewer_scope,
            chrono::Utc::now(),
        )
        .await?
    } else {
        let mut slos = Vec::with_capacity(defs.len());
        for def in defs {
            match persisted.remove(&def.id) {
                Some(record) => slos.push(from_persisted(def, record)),
                None => {
                    slos.push(
                        enrich(&state, def, &viewer_scope, explicit_tenant.as_deref()).await?,
                    )
                }
            }
        }
        slos
    };

    Ok(Json(ListSlosResponse { slos }))
}

/// Create a new SLO.
#[utoipa::path(
    post,
    path = "/api/observability/slos",
    tag = "observability",
    request_body = SloRequest,
    responses(
        (status = 201, description = "SLO definition created", body = SloDefinition),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_slo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<SloRequest>,
) -> Result<(StatusCode, Json<SloDefinition>), ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let (name, service, threshold) = req.validate()?;

    let repo = SloRepository::new(state.pool.clone());

    // NAN-1544: tier-cap the number of SLOs before insert.
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await?;
    if tier_limits.is_enforced() {
        let current = repo.list().await.map_err(map_repo_err)?.len() as u32;
        nanosiem_core::check_limit(
            "SLOs",
            current,
            tier_limits.max_slos,
            tier_limits.tier,
            "Upgrade your plan for more SLOs.",
        )?;
    }

    let def = repo
        .create(
            &name,
            &service,
            req.sli_kind,
            req.target,
            req.window_days,
            threshold,
            Some(auth.user_id()),
        )
        .await
        .map_err(map_repo_err)?;

    Ok((StatusCode::CREATED, Json(def)))
}

/// Update an existing SLO.
#[utoipa::path(
    put,
    path = "/api/observability/slos/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "SLO typeid (slo_<base32>) or bare UUID")),
    request_body = SloRequest,
    responses(
        (status = 200, description = "SLO definition updated", body = SloDefinition),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "SLO not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_slo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Json(req): Json<SloRequest>,
) -> Result<Json<SloDefinition>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let (name, service, threshold) = req.validate()?;

    let repo = SloRepository::new(state.pool.clone());
    let def = repo
        .update(
            *id,
            &name,
            &service,
            req.sli_kind,
            req.target,
            req.window_days,
            threshold,
        )
        .await
        .map_err(map_repo_err)?;

    Ok(Json(def))
}

/// Delete an SLO.
#[utoipa::path(
    delete,
    path = "/api/observability/slos/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "SLO typeid (slo_<base32>) or bare UUID")),
    responses(
        (status = 204, description = "SLO deleted"),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "SLO not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_slo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let repo = SloRepository::new(state.pool.clone());
    let deleted = repo.delete(*id).await.map_err(map_repo_err)?;
    if !deleted {
        return Err(ApiError::NotFound("SLO not found".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(list_slos, create_slo, update_slo, delete_slo),
    components(schemas(Slo, ListSlosResponse, SloRequest, SloDefinition, SloSliKind))
)]
pub struct ObservabilitySlosApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::OpenApi;

    #[test]
    fn mutation_responses_are_definition_only() {
        let spec = serde_json::to_value(ObservabilitySlosApiDoc::openapi())
            .expect("OpenAPI document serializes");

        for (path, method, status) in [
            ("/api/observability/slos", "post", "201"),
            ("/api/observability/slos/{id}", "put", "200"),
        ] {
            assert_eq!(
                spec["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]
                    ["$ref"],
                "#/components/schemas/SloDefinition",
                "{method} {path} must not promise live search-derived fields"
            );
        }

        assert_eq!(
            spec["paths"]["/api/observability/slos"]["get"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            "#/components/schemas/ListSlosResponse",
            "the read endpoint remains the explicitly enriched surface"
        );
    }

    #[tokio::test]
    async fn nano_ocsf_slo_enrichment_computes_live_attainment_and_enforces_rbac() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("nano_slo_handler_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();

        let mut recs = Vec::new();
        for step in 0..=6 {
            let ts = (now - Duration::hours(24 - step * 4)).timestamp_millis();
            let payload = json!({
                "class_uid": 4002,
                "service": { "name": "payments" },
                "status_id": 1,
                "http_response": { "code": 200 },
                "duration": 45.0
            });
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 4002, 1, (step + 1) as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 2,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id("payments"),
                source_type: "payments".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("slo.seg"),
            recs,
            WriterConfig {
                segment_id: "slo".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "slo.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let mk_def = |service: &str, window_days: i32| SloDefinition {
            id: Uuid::now_v7(),
            name: format!("{service} avail"),
            service: service.to_string(),
            sli_kind: SloSliKind::Availability,
            target: 0.99,
            window_days,
            latency_threshold_ms: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        let ok_slo = enrich_nano_ocsf(&nano, mk_def("payments", 1), &ScopeSet::unrestricted(), now)
            .await
            .unwrap();
        assert_eq!(ok_slo.status, "ok");
        assert_eq!(ok_slo.current, Some(1.0));
        assert_eq!(ok_slo.budget_remaining_pct, Some(100.0));

        // RBAC denial hides `payments` telemetry -> clean `no_data`, zero leakage.
        let denied = ScopeSet::from_denied(["payments".to_string()].into_iter().collect());
        let denied_slo = enrich_nano_ocsf(&nano, mk_def("payments", 1), &denied, now)
            .await
            .unwrap();
        assert_eq!(denied_slo.status, "no_data");

        // Uncovered 7d window -> `partial` with null figures.
        let partial_slo =
            enrich_nano_ocsf(&nano, mk_def("payments", 7), &ScopeSet::unrestricted(), now)
                .await
                .unwrap();
        assert_eq!(partial_slo.status, "partial");
        assert!(partial_slo.current.is_none());

        // Concurrent batch resolution (`buffer_unordered(8)`) preserves exact `defs` order across
        // mixed persisted + live (`ok`, `partial`, `no_data`) SLOs.
        let mut defs = Vec::new();
        let mut persisted = std::collections::HashMap::new();
        for i in 0..12usize {
            let svc = match i % 3 {
                0 => "payments",
                1 => "missing-svc",
                _ => "payments",
            };
            let window_days = if i % 3 == 2 { 7 } else { 1 };
            let def = mk_def(svc, window_days);
            if i == 2 || i == 7 {
                persisted.insert(
                    def.id,
                    EvaluationRecord {
                        slo_id: def.id,
                        current: Some(0.995),
                        total: 1000,
                        no_data: false,
                        budget_remaining_pct: Some(50.0),
                        burn_fast: Some(0.5),
                        burn_slow: Some(0.4),
                        status: "ok".to_string(),
                        evaluated_at: now,
                    },
                );
            }
            defs.push(def);
        }
        let expected_ids: Vec<Uuid> = defs.iter().map(|d| d.id).collect();
        let resolved = resolve_slos_nano_ocsf_batch(
            &nano,
            None,
            defs,
            persisted,
            &ScopeSet::unrestricted(),
            now,
        )
        .await
        .unwrap();
        let actual_ids: Vec<Uuid> = resolved.iter().map(|s| s.definition.id).collect();
        assert_eq!(
            actual_ids, expected_ids,
            "concurrent SLO batch evaluation must preserve exact input definition order"
        );
        assert_eq!(resolved[0].status, "ok");
        assert_eq!(resolved[1].status, "no_data");
        assert_eq!(resolved[2].evaluated_at, Some(now));
        assert_eq!(resolved[5].status, "partial");
        assert_eq!(resolved[7].evaluated_at, Some(now));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
