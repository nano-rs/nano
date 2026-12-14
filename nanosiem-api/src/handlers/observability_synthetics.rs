// SPDX-License-Identifier: AGPL-3.0-or-later

//! Synthetic-check CRUD for the Observability console (NAN-1538).
//!
//! Synthetic-check *definitions* are PostgreSQL-backed
//! (`observability_synthetic_checks`, migration 210). Their probe *results*
//! live in ClickHouse (`nanosiem.synthetic_check_results`, migration 142),
//! written by the nanosiem-jobs synthetics runner. The live summary
//! (`uptime_pct`, `p50_latency_ms`) and the last-N `history` are NOT stored on
//! the definition — they are computed on read from ClickHouse via the search
//! service's `observability_synthetics_summary` / `observability_synthetic_history`
//! glue and merged onto each definition here. This mirrors the SLO subsystem
//! (`observability_slos.rs`): keeping only the definition persisted means the
//! numbers are always consistent with the recorded probe results.
//!
//! The list endpoint computes the live summary + history from ClickHouse, so it
//! requires `search:view` AND `search:execute` (NAN-2084): a view-only principal
//! that is denied canonical search must not be able to run these
//! summary/history reads through the wrapper. Mutations require
//! `settings:system` (checks are configuration) and return only the persisted
//! definition, so they never execute ClickHouse reads as a side effect
//! (NAN-2139).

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
use nanosiem_core::observability::{
    SYNTHETIC_CHECK_TYPES, SYNTHETIC_MAX_INTERVAL_SECS, SYNTHETIC_MIN_INTERVAL_SECS, SyntheticCheck,
    SyntheticCheckRepository, SyntheticCheckRepositoryError,
};
use nanosiem_core::inputlookup::{SsrfConfig, SsrfError, SsrfValidator};
use nanosiem_core::query::TimeRange;
use nanosiem_core::typeid::TypeIdParam;

const NAME_MAX_LEN: usize = 200;
const TARGET_URL_MAX_LEN: usize = 2048;
const DEFAULT_EXPECTED_STATUS: i32 = 200;
const DEFAULT_TIMEOUT_SECS: i32 = 10;
/// Per-check history window surfaced to the console (last 90 runs).
const HISTORY_LIMIT: u32 = 90;
/// How far back to look for results when computing the summary / history. The
/// runner writes a row every `interval_secs` (≤ 3600s), so a 7-day window
/// always covers the last 90 runs and keeps the ClickHouse scan bounded.
const SUMMARY_WINDOW_DAYS: i64 = 7;

/// A synthetic check with its live summary merged in. Flattens the stored
/// [`SyntheticCheck`] definition and adds the computed fields.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Check {
    #[serde(flatten)]
    #[schema(value_type = SyntheticCheck)]
    pub definition: SyntheticCheck,
    /// Whether the check has any recorded runs in the summary window (O33).
    /// `false` for a just-created check with no probe results yet — the console
    /// renders a neutral "no data" state for these and excludes them from the
    /// up/down status counts and the overall-uptime average, so a fresh check no
    /// longer reads as a phantom outage.
    pub has_runs: bool,
    /// Uptime over the summary window as a percentage (`0..100`). `null` when the
    /// check has no recorded runs yet (`has_runs == false`) — a no-data state,
    /// deliberately NOT `0`, which would render as a red "Down".
    pub uptime_pct: Option<f64>,
    /// Median (p50) latency in ms over the window. `null` when there are no
    /// recorded runs.
    pub p50_latency_ms: Option<f64>,
    /// The last ≤90 runs, chronological (oldest-first), for the uptime bar.
    #[schema(value_type = Vec<serde_json::Value>)]
    pub history: Vec<serde_json::Value>,
}

/// Response for the synthetic-check list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListChecksResponse {
    pub checks: Vec<Check>,
}

/// Request body for creating / updating a synthetic check.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CheckRequest {
    pub name: String,
    /// The URL to probe.
    pub target_url: String,
    /// How often to run the check, in seconds (30..=3600).
    pub interval_secs: i32,
    /// HTTP status that counts as a success. Defaults to 200.
    #[serde(default)]
    pub expected_status: Option<i32>,
    /// Per-run request timeout in seconds. Defaults to 10.
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    /// Whether the check is active. Defaults to `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request body for *partially* updating a synthetic check (PATCH-style PUT).
///
/// Every field is optional: the console fires a body of only `{ "enabled": … }`
/// for the pause/resume toggle, while the editor sends the full set. Omitted
/// fields are merged from the persisted definition before validation, so a
/// partial body never blanks the other columns. (NAN-1537 contract fix — the
/// create-shaped `CheckRequest` rejected the toggle's partial body with a 422.)
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateCheckRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub interval_secs: Option<i32>,
    #[serde(default)]
    pub expected_status: Option<i32>,
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl UpdateCheckRequest {
    /// Merge this partial body onto the persisted definition, producing a full
    /// `CheckRequest` that then runs through the shared `validate()`.
    fn merge_onto(self, existing: &SyntheticCheck) -> CheckRequest {
        CheckRequest {
            name: self.name.unwrap_or_else(|| existing.name.clone()),
            target_url: self
                .target_url
                .unwrap_or_else(|| existing.target_url.clone()),
            interval_secs: self.interval_secs.unwrap_or(existing.interval_secs),
            expected_status: Some(self.expected_status.unwrap_or(existing.expected_status)),
            timeout_secs: Some(self.timeout_secs.unwrap_or(existing.timeout_secs)),
            enabled: Some(self.enabled.unwrap_or(existing.enabled)),
        }
    }
}

/// Validated + normalized request fields.
struct ValidatedCheck {
    name: String,
    target_url: String,
    interval_secs: i32,
    expected_status: i32,
    timeout_secs: i32,
    enabled: bool,
}

impl CheckRequest {
    /// Validate + normalize. Interval/check-type bounds are also enforced by
    /// the repository (and the PG CHECK is the backstop); the field-level
    /// checks here produce clean 400s before the DB round-trip.
    fn validate(&self) -> Result<ValidatedCheck, ApiError> {
        let name = self.name.trim().to_string();
        let target_url = self.target_url.trim().to_string();
        if name.is_empty() {
            return Err(ApiError::BadRequest("name must not be empty".to_string()));
        }
        if name.len() > NAME_MAX_LEN {
            return Err(ApiError::BadRequest(format!(
                "name exceeds {NAME_MAX_LEN} chars"
            )));
        }
        if target_url.is_empty() {
            return Err(ApiError::BadRequest(
                "target_url must not be empty".to_string(),
            ));
        }
        if target_url.len() > TARGET_URL_MAX_LEN {
            return Err(ApiError::BadRequest(format!(
                "target_url exceeds {TARGET_URL_MAX_LEN} chars"
            )));
        }
        if !(target_url.starts_with("http://") || target_url.starts_with("https://")) {
            return Err(ApiError::BadRequest(
                "target_url must be an http(s) URL".to_string(),
            ));
        }
        if !(SYNTHETIC_MIN_INTERVAL_SECS..=SYNTHETIC_MAX_INTERVAL_SECS).contains(&self.interval_secs)
        {
            return Err(ApiError::BadRequest(format!(
                "interval_secs must be in {SYNTHETIC_MIN_INTERVAL_SECS}..={SYNTHETIC_MAX_INTERVAL_SECS}"
            )));
        }
        let expected_status = self.expected_status.unwrap_or(DEFAULT_EXPECTED_STATUS);
        if !(100..=599).contains(&expected_status) {
            return Err(ApiError::BadRequest(
                "expected_status must be a valid HTTP status (100..=599)".to_string(),
            ));
        }
        let timeout_secs = self.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
        if !(1..=120).contains(&timeout_secs) {
            return Err(ApiError::BadRequest(
                "timeout_secs must be in 1..=120".to_string(),
            ));
        }
        Ok(ValidatedCheck {
            name,
            target_url,
            interval_secs: self.interval_secs,
            expected_status,
            timeout_secs,
            enabled: self.enabled.unwrap_or(true),
        })
    }
}

fn map_repo_err(e: SyntheticCheckRepositoryError) -> ApiError {
    match e {
        SyntheticCheckRepositoryError::NotFound(_) => {
            ApiError::NotFound("Synthetic check not found".to_string())
        }
        SyntheticCheckRepositoryError::Invalid(msg) => ApiError::BadRequest(msg),
        SyntheticCheckRepositoryError::DatabaseError(db) => ApiError::DatabaseError(db.to_string()),
    }
}

/// Merge the live summary + history (from ClickHouse) onto one definition.
/// `summaries` is keyed by the check's UUID-string (the search-layer key). The
/// summary only carries an entry for a check that has ≥1 run in the window
/// (`observability_synthetics_summary` GROUP BYs check_id), so a missing entry
/// means "no recorded runs yet" → `has_runs = false`, `uptime_pct = null`
/// (a neutral no-data state, NOT `0%`, which would render as "Down" — O33).
async fn enrich(
    state: &AppState,
    def: SyntheticCheck,
    summaries: &std::collections::HashMap<String, serde_json::Value>,
    time_range: &TimeRange,
) -> Result<Check, ApiError> {
    let key = def.id.to_string();

    let (has_runs, uptime_pct, p50_latency_ms) = match summaries.get(&key) {
        Some(s) => (
            true,
            s.get("uptime_pct").and_then(|v| v.as_f64()),
            s.get("p50_latency_ms").and_then(|v| v.as_f64()),
        ),
        None => (false, None, None),
    };

    let history = state
        .user_search_service
        .observability_synthetic_history(&key, time_range, Some(HISTORY_LIMIT))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, check_id = %key, "synthetic history fetch failed");
            ApiError::InternalError("Failed to fetch synthetic-check history".to_string())
        })?;

    Ok(Check {
        definition: def,
        has_runs,
        uptime_pct,
        p50_latency_ms,
        history,
    })
}

/// The summary time window: `now - SUMMARY_WINDOW_DAYS .. now`.
fn summary_time_range() -> TimeRange {
    let now = chrono::Utc::now();
    let begin = now - chrono::Duration::days(SUMMARY_WINDOW_DAYS);
    TimeRange::new(begin, now)
}

/// List all synthetic checks with their live summary + recent history.
#[utoipa::path(
    get,
    path = "/api/observability/synthetics",
    tag = "observability",
    responses(
        (status = 200, description = "Synthetic checks with live summary", body = ListChecksResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_synthetics(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListChecksResponse>, ApiError> {
    // NAN-2084: this endpoint runs a fleet-wide `synthetic_check_results` summary
    // plus a per-check history read. Gate on `search:execute` (not just the view
    // capability) before any query, so a view-only principal cannot reach probe
    // results through this wrapper. The summary query must not run on a denied
    // request, so the check precedes it (and the empty-list fanout).
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

    let repo = SyntheticCheckRepository::new(state.pool.clone());
    let defs = repo.list().await.map_err(map_repo_err)?;

    let time_range = summary_time_range();

    // NAN-6081 / Carbon-28 P1-6: Zero-ClickHouse path on `nanostore` OCSF `source_type = "synthetics"`
    // events, scoped by caller tenant & viewer RBAC scope.
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let scope = auth.effective_viewer_scope();
        let (summaries, mut histories) =
            fetch_nanostore_synthetics_data(&scoped_nano, &time_range, HISTORY_LIMIT, &scope)
                .await?;
        let mut checks = Vec::with_capacity(defs.len());
        for def in defs {
            let key = def.id.to_string();
            let (has_runs, uptime_pct, p50_latency_ms) = match summaries.get(&key) {
                Some(s) => (
                    true,
                    s.get("uptime_pct").and_then(|v| v.as_f64()),
                    s.get("p50_latency_ms").and_then(|v| v.as_f64()),
                ),
                None => (false, None, None),
            };
            let history = histories.remove(&key).unwrap_or_default();
            checks.push(Check {
                definition: def,
                has_runs,
                uptime_pct,
                p50_latency_ms,
                history,
            });
        }
        return Ok(Json(ListChecksResponse { checks }));
    }

    let summaries = state
        .user_search_service
        .observability_synthetics_summary(&time_range)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "synthetics summary fetch failed");
            ApiError::InternalError("Failed to compute synthetic-check summary".to_string())
        })?;

    let mut checks = Vec::with_capacity(defs.len());
    for def in defs {
        checks.push(enrich(&state, def, &summaries, &time_range).await?);
    }

    Ok(Json(ListChecksResponse { checks }))
}

/// Validate a synthetic check's target URL against SSRF targets before persistence.
///
/// Rejects invalid schemes, loopback/private/link-local/metadata IP literals, blocked
/// internal domains (`.local`, `.internal`, `localhost`, cloud metadata hostnames), and
/// hostnames that currently resolve to a blocked/private IP.
///
/// Deliberately ALLOWS `SsrfError::DnsResolutionFailed` (NXDOMAIN / temporary DNS outage)
/// at save time so operators can configure checks for domains not yet stood up or edit
/// checks during a DNS outage; probe-time `validate_and_resolve` still enforces full
/// DNS + IP SSRF pinning before any outbound HTTP connection is made.
async fn validate_synthetic_target_url(target_url: &str) -> Result<(), ApiError> {
    let validator = SsrfValidator::new(SsrfConfig {
        allow_http: true,
        blocked_domains: vec![
            "localhost".to_string(),
            "local".to_string(),
            "internal".to_string(),
            "svc".to_string(),
            "cluster.local".to_string(),
        ],
        ..Default::default()
    });
    match validator.validate_with_dns(target_url).await {
        Ok(_) | Err(SsrfError::DnsResolutionFailed(_, _)) => Ok(()),
        Err(e) => Err(ApiError::BadRequest(format!(
            "Synthetic target URL rejected: {e}"
        ))),
    }
}

/// Create a new synthetic check.
#[utoipa::path(
    post,
    path = "/api/observability/synthetics",
    tag = "observability",
    request_body = CheckRequest,
    responses(
        (status = 201, description = "Synthetic check definition created", body = SyntheticCheck),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_synthetic(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CheckRequest>,
) -> Result<(StatusCode, Json<SyntheticCheck>), ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let v = req.validate()?;
    // NAN-1759: reject SSRF targets (loopback, link-local, cloud-metadata, and
    // alternate IP encodings) before persistence, while allowing not-yet-resolving
    // domains (probe-time `validate_and_resolve` enforces full DNS+IP pinning).
    validate_synthetic_target_url(&v.target_url).await?;

    let repo = SyntheticCheckRepository::new(state.pool.clone());

    // NAN-1544: tier-cap the number of synthetic checks before insert.
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await?;
    if tier_limits.is_enforced() {
        let current = repo.list().await.map_err(map_repo_err)?.len() as u32;
        nanosiem_core::check_limit(
            "synthetic checks",
            current,
            tier_limits.max_synthetic_checks,
            tier_limits.tier,
            "Upgrade your plan for more synthetic checks.",
        )?;
    }

    let def = repo
        .create(
            &v.name,
            // Only 'http' ships today; pinned here until the type is requestable.
            SYNTHETIC_CHECK_TYPES[0],
            &v.target_url,
            v.interval_secs,
            v.expected_status,
            v.timeout_secs,
            v.enabled,
            Some(auth.user_id()),
        )
        .await
        .map_err(map_repo_err)?;

    Ok((StatusCode::CREATED, Json(def)))
}

/// Update an existing synthetic check.
#[utoipa::path(
    put,
    path = "/api/observability/synthetics/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "Check typeid (synth_<base32>) or bare UUID")),
    request_body = UpdateCheckRequest,
    responses(
        (status = 200, description = "Synthetic check definition updated", body = SyntheticCheck),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Synthetic check not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_synthetic(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Json(req): Json<UpdateCheckRequest>,
) -> Result<Json<SyntheticCheck>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let repo = SyntheticCheckRepository::new(state.pool.clone());
    // PATCH-style: merge the partial body onto the persisted definition so a
    // body of only `{ "enabled": … }` (the console toggle) doesn't blank the
    // other columns or fail validation. (NAN-1537 contract fix.)
    let existing = repo.get(*id).await.map_err(map_repo_err)?;
    // Only re-run the SSRF check when the URL is actually being changed, so a
    // pause/resume toggle or interval/timeout edit on an existing check isn't
    // blocked by it (NAN-1759). A newly-supplied URL is validated.
    let url_changed = req
        .target_url
        .as_deref()
        .is_some_and(|u| u.trim() != existing.target_url.trim());
    let v = req.merge_onto(&existing).validate()?;
    if url_changed {
        validate_synthetic_target_url(&v.target_url).await?;
    }

    let def = repo
        .update(
            *id,
            &v.name,
            SYNTHETIC_CHECK_TYPES[0],
            &v.target_url,
            v.interval_secs,
            v.expected_status,
            v.timeout_secs,
            v.enabled,
        )
        .await
        .map_err(map_repo_err)?;

    Ok(Json(def))
}

/// Delete a synthetic check.
#[utoipa::path(
    delete,
    path = "/api/observability/synthetics/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "Check typeid (synth_<base32>) or bare UUID")),
    responses(
        (status = 204, description = "Synthetic check deleted"),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Synthetic check not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_synthetic(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let repo = SyntheticCheckRepository::new(state.pool.clone());
    let deleted = repo.delete(*id).await.map_err(map_repo_err)?;
    if !deleted {
        return Err(ApiError::NotFound("Synthetic check not found".to_string()));
    }
    // O49: the delete removes only the PG *definition*. Any probe already in
    // flight for this check re-checks existence before it writes its result or
    // raises an alert (see `SyntheticRunner::probe_and_record`), so a mid-tick
    // delete can't emit a late result/alert. The check's ClickHouse result rows
    // are left to age out under the table's 30d TTL (migration 142) rather than
    // deleted synchronously here — an explicit CH `ALTER … DELETE` on delete is a
    // possible follow-up but not needed for correctness.
    Ok(StatusCode::NO_CONTENT)
}

/// Fetch per-check uptime summaries and last-`history_limit` chronological run history
/// directly from `nanostore` OCSF `metadata.log_source = "synthetics"` events (with
/// `source_type = "synthetics"` compatibility and NO 10,000-row fleet truncation cap).
pub(crate) async fn fetch_nanostore_synthetics_data(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    time_range: &TimeRange,
    history_limit: u32,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<
    (
        std::collections::HashMap<String, serde_json::Value>,
        std::collections::HashMap<String, Vec<serde_json::Value>>,
    ),
    ApiError,
> {
    nano.query_synthetics_summary_and_history(time_range, history_limit, scope)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "nanostore synthetics query failed");
            ApiError::InternalError(
                "Failed to query synthetic-check results from nanostore".to_string(),
            )
        })
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(list_synthetics, create_synthetic, update_synthetic, delete_synthetic),
    components(schemas(Check, ListChecksResponse, CheckRequest, UpdateCheckRequest, SyntheticCheck))
)]
pub struct ObservabilitySyntheticsApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::OpenApi;

    #[test]
    fn mutation_responses_are_definition_only() {
        let spec = serde_json::to_value(ObservabilitySyntheticsApiDoc::openapi())
            .expect("OpenAPI document serializes");

        for (path, method, status) in [
            ("/api/observability/synthetics", "post", "201"),
            ("/api/observability/synthetics/{id}", "put", "200"),
        ] {
            assert_eq!(
                spec["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]
                    ["$ref"],
                "#/components/schemas/SyntheticCheck",
                "{method} {path} must not promise live search-derived fields"
            );
        }

        assert_eq!(
            spec["paths"]["/api/observability/synthetics"]["get"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            "#/components/schemas/ListChecksResponse",
            "the read endpoint remains the explicitly enriched surface"
        );
    }

    #[tokio::test]
    async fn nanostore_synthetics_computes_uptime_p50_and_chronological_history() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("nano_synthetics_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let check_id = uuid::Uuid::now_v7().to_string();
        let make = |ts: chrono::DateTime<Utc>, success: bool, latency_ms: f64, rand: u64| {
            let ts_ms = ts.timestamp_millis();
            let payload = serde_json::json!({
                "class_uid": 4002,
                "status_id": if success { 1 } else { 2 },
                "time": ts_ms,
                "duration": latency_ms as i64,
                "message": "synthetic probe",
                "unmapped": {
                    "synthetic_check_id": check_id,
                    "success": success,
                    "latency_ms": latency_ms
                }
            });
            OcsfRecord {
                id: mint_uuidv8(ts_ms, 4002, 1, rand),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 5,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id("synthetics"),
                source_type: "synthetics".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let t1 = now - Duration::minutes(15);
        let t2 = now - Duration::minutes(10);
        let t3 = now - Duration::minutes(5);

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("synth.seg"),
            vec![
                make(t2, false, 50.0, 2),
                make(t1, true, 10.0, 1),
                make(t3, true, 30.0, 3),
            ],
            WriterConfig {
                segment_id: "synth".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "synth.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRange {
            start: now - Duration::hours(1),
            end: now + Duration::minutes(1),
        };
        let (summaries, histories) = fetch_nanostore_synthetics_data(
            &nano,
            &tr,
            2,
            &nanosiem_core::auth::ScopeSet::unrestricted(),
        )
            .await
            .expect("query nanostore synthetics");

        let summary = summaries.get(&check_id).expect("summary present");
        let uptime = summary["uptime_pct"].as_f64().unwrap();
        assert!((uptime - (200.0 / 3.0)).abs() < 0.01, "got uptime={uptime}");
        assert_eq!(summary["p50_latency_ms"].as_f64(), Some(30.0));

        let hist = histories.get(&check_id).expect("history present");
        assert_eq!(hist.len(), 2, "history capped at history_limit=2");
        assert_eq!(hist[0]["success"].as_bool(), Some(false));
        assert_eq!(hist[1]["success"].as_bool(), Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rc16_nanostore_synthetics_does_not_truncate_at_10k_rows_and_reads_metadata_log_source() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("nano_synth_10k_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let check_a = uuid::Uuid::now_v7().to_string();
        let check_b = uuid::Uuid::now_v7().to_string();

        // Write 10,500 probe events (exceeds old 10,000 fleet limit!):
        // - First 500 oldest rows belong to `check_a` with 100% failure (success=false).
        // - Next 10,000 newer rows belong to `check_b` with 100% success (success=true).
        // Under the old 10,000-row fleet cap sorted DESC, `check_a` was completely dropped!
        let mut seg1_recs = Vec::with_capacity(500);
        for i in 0..500i64 {
            let ts_ms = (now - Duration::days(6) + Duration::seconds(i * 60)).timestamp_millis();
            let payload = serde_json::json!({
                "class_uid": 4002,
                "status_id": 2,
                "time": ts_ms,
                "duration": 120,
                "metadata": { "version": "1.10.0", "log_source": "synthetics" },
                "unmapped": {
                    "synthetic_check_id": check_a,
                    "success": false,
                    "latency_ms": 120.0
                }
            });
            seg1_recs.push(OcsfRecord {
                id: mint_uuidv8(ts_ms, 4002, 1, i as u64 + 1),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 1,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id("synthetics"),
                source_type: "synthetics".to_string(),
                wire_bytes: 128,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let mut seg2_recs = Vec::with_capacity(10_000);
        for i in 0..10_000i64 {
            let ts_ms = (now - Duration::days(3) + Duration::seconds(i * 20)).timestamp_millis();
            let payload = serde_json::json!({
                "class_uid": 4002,
                "status_id": 1,
                "time": ts_ms,
                "duration": 25,
                "metadata": { "version": "1.10.0", "log_source": "synthetics" },
                "unmapped": {
                    "synthetic_check_id": check_b,
                    "success": true,
                    "latency_ms": 25.0
                }
            });
            seg2_recs.push(OcsfRecord {
                id: mint_uuidv8(ts_ms, 4002, 1, 10_000 + i as u64),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 1,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id("synthetics"),
                source_type: "synthetics".to_string(),
                wire_bytes: 128,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta1, _) = write_segment_atomic_with_sidecar(
            &dir.join("synth_a.seg"),
            seg1_recs,
            WriterConfig {
                segment_id: "synth_a".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta1, "synth_a.seg".into(), "l0"),
                None,
            )
            .unwrap();
        let (meta2, _) = write_segment_atomic_with_sidecar(
            &dir.join("synth_b.seg"),
            seg2_recs,
            WriterConfig {
                segment_id: "synth_b".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta2, "synth_b.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRange {
            start: now - Duration::days(7),
            end: now + Duration::minutes(1),
        };
        let (summaries, histories) = fetch_nanostore_synthetics_data(
            &nano,
            &tr,
            5,
            &nanosiem_core::auth::ScopeSet::unrestricted(),
        )
        .await
        .expect("uncapped nanostore synthetics query");

        let sum_a = summaries.get(&check_a).expect("check_a beyond 10k rows must NOT be dropped");
        assert_eq!(sum_a["uptime_pct"].as_f64(), Some(0.0));
        assert_eq!(sum_a["p50_latency_ms"].as_f64(), Some(120.0));
        assert_eq!(histories.get(&check_a).unwrap().len(), 5);

        let sum_b = summaries.get(&check_b).expect("check_b present");
        assert_eq!(sum_b["uptime_pct"].as_f64(), Some(100.0));
        assert_eq!(sum_b["p50_latency_ms"].as_f64(), Some(25.0));
        assert_eq!(histories.get(&check_b).unwrap().len(), 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn validate_synthetic_target_url_allows_nxdomain_and_blocks_ssrf_targets() {
        // Non-existent domain (RFC 6761 `.invalid`) MUST be accepted at save time so
        // operators can pre-configure checks before DNS/service standup or edit checks
        // during a DNS outage; probe-time `validate_and_resolve` still pins IPs.
        validate_synthetic_target_url("https://not-yet-stood-up.nanosiem-synth-test.invalid/health")
            .await
            .expect("non-existent domain should be allowed at synthetic save time");

        for blocked in [
            "http://127.0.0.1:8080/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/health",
            "http://localhost/health",
            "http://service.internal/health",
            "file:///etc/passwd",
        ] {
            let err = validate_synthetic_target_url(blocked)
                .await
                .expect_err(&format!("SSRF target {blocked} must be rejected"));
            let msg = err.to_string();
            assert!(
                msg.contains("Synthetic target URL rejected"),
                "expected synthetic-specific error for {blocked}, got: {msg}"
            );
        }
    }
}
