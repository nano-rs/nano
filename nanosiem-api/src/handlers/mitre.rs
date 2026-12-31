// SPDX-License-Identifier: AGPL-3.0-or-later

//! MITRE ATT&CK API handlers

use axum::{
    extract::{Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, MITRE_CATALOG_SYNCED};
use nanosiem_core::auth::permissions;
use nanosiem_core::mitre::{
    DataSource, DataSourceReadiness, MitreCoverageResponse, MitreQuarantinedMapping,
    MitreRepository, MitreSync, MitreSyncMetadata, MitreSyncOutcome, MitreSyncState, MitreTactic,
    MitreTechnique, TelemetryReadinessSnapshot, TELEMETRY_READINESS_LOOKBACK_HOURS,
};

const TELEMETRY_READINESS_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Response containing all MITRE data for frontend dropdowns
#[derive(Serialize, utoipa::ToSchema)]
pub struct MitreDataResponse {
    pub tactics: Vec<MitreTactic>,
    pub techniques: Vec<MitreTechnique>,
    pub last_sync: Option<MitreSyncMetadata>,
    pub sync_state: Option<MitreSyncState>,
}

/// Get all MITRE ATT&CK tactics and techniques
#[utoipa::path(
    get,
    path = "/api/mitre",
    tag = "mitre",
    responses(
        (status = 200, description = "MITRE ATT&CK tactics and techniques", body = MitreDataResponse),
        (status = 403, description = "Forbidden - Missing permission: mitre:view"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_mitre_data(
    Extension(auth): Extension<AuthContext>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    check_permission(&auth, permissions::MITRE_VIEW)
        .map_err(|(status, json)| (status, json.0.message))?;

    let repo = MitreRepository::new(state.pool.clone());

    let tactics = repo.get_tactics().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to get tactics: {}", e),
        )
    })?;

    let techniques = repo.get_techniques().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to get techniques: {}", e),
        )
    })?;

    let last_sync = repo.get_sync_metadata().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to get sync metadata: {}", e),
        )
    })?;

    let sync_state = repo.get_sync_state().await.map_err(|e| {
        tracing::error!(%e, "Failed to get MITRE sync state");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to get MITRE sync state".to_string(),
        )
    })?;

    // The ATT&CK catalog changes only on manual/scheduled sync, so a populated
    // response keeps a long browser cache. An *empty* catalog, however, is the
    // transient boot/seed window — caching it for an hour would hide the
    // freshly-seeded catalog from every client for that long (NAN-1766 / D5).
    // Setting the header here supersedes the route's static Cache-Control layer,
    // which is now `if_not_present`.
    let cache_control = if tactics.is_empty() || techniques.is_empty() {
        "private, no-store"
    } else {
        "private, max-age=3600, stale-while-revalidate=300"
    };

    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static(cache_control))],
        Json(MitreDataResponse {
            tactics,
            techniques,
            last_sync,
            sync_state,
        }),
    )
        .into_response())
}

/// Trigger a manual sync of MITRE data
#[utoipa::path(
    post,
    path = "/api/mitre/sync",
    tag = "mitre",
    responses(
        (status = 200, description = "MITRE data synced successfully", body = SyncResponse),
        (status = 403, description = "Forbidden - Missing permission: mitre:sync"),
        (status = 409, description = "A MITRE sync is already running"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn sync_mitre_data(
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    State(state): State<AppState>,
) -> Result<Json<SyncResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::MITRE_SYNC)
        .map_err(|(status, json)| (status, json.0.message))?;

    let repo = MitreRepository::new(state.pool.clone());
    let sync = MitreSync::new(repo);
    let expected_release = sync.release().to_string();
    let expected_source_url = sync.source_url().to_string();
    let expected_source_sha256 = sync.source_sha256().to_string();

    match sync.sync().await {
        Ok(MitreSyncOutcome::Synced(result)) => {
            state.emit_audit(
                AuditEvent::builder(AuditSource::Mitre, MITRE_CATALOG_SYNCED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("mitre_catalog", None, Some(result.release.clone()))
                    .client_context(&client)
                    .details(serde_json::json!({
                        "release": &result.release,
                        "source_url": &result.source_url,
                        "source_sha256": &result.source_sha256,
                        "tactic_count": result.tactic_count,
                        "technique_count": result.technique_count,
                    }))
                    .build(),
            );

            Ok(Json(SyncResponse {
                success: true,
                release: result.release,
                source_sha256: result.source_sha256,
                tactic_count: result.tactic_count,
                technique_count: result.technique_count,
            }))
        }
        Ok(outcome) => {
            let reason = match outcome {
                MitreSyncOutcome::AlreadyRunning => "already_running",
                MitreSyncOutcome::AlreadyCurrent => "already_current",
                MitreSyncOutcome::RetryBackoff => "retry_backoff",
                MitreSyncOutcome::Synced(_) => unreachable!(),
            };
            state.emit_audit(
                AuditEvent::builder(AuditSource::Mitre, MITRE_CATALOG_SYNCED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("mitre_catalog", None, None)
                    .client_context(&client)
                    .success(false)
                    .details(serde_json::json!({
                        "release": expected_release,
                        "source_url": expected_source_url,
                        "source_sha256": expected_source_sha256,
                        "result": reason,
                    }))
                    .build(),
            );
            Err((
                StatusCode::CONFLICT,
                "MITRE catalog synchronization is already in progress".to_string(),
            ))
        }
        Err(error) => {
            tracing::error!(%error, "Manual MITRE catalog sync failed");
            state.emit_audit(
                AuditEvent::builder(AuditSource::Mitre, MITRE_CATALOG_SYNCED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("mitre_catalog", None, None)
                    .client_context(&client)
                    .success(false)
                    .details(serde_json::json!({
                        "release": expected_release,
                        "source_url": expected_source_url,
                        "source_sha256": expected_source_sha256,
                        "error": error.to_string(),
                    }))
                    .build(),
            );
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "MITRE catalog synchronization failed".to_string(),
            ))
        }
    }
}

#[derive(Serialize, utoipa::ToSchema)]
// Schema renamed for the spec only (NAN-2270): handlers::enrichment has its own SyncResponse, and the
// OpenAPI component registry is flat. The Rust name stays.
#[schema(as = MitreSyncResponse)]
pub struct SyncResponse {
    pub success: bool,
    pub release: String,
    pub source_sha256: String,
    pub tactic_count: i32,
    pub technique_count: i32,
}

/// Query parameters for MITRE coverage endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct CoverageQueryParams {
    /// Comma-separated list of severities to filter by (e.g., "critical,high")
    pub severity: Option<String>,
    /// Comma-separated list of modes to filter by (e.g., "alerting,live")
    pub mode: Option<String>,
    /// How much to return. `full` (the default) lists every technique with its
    /// rules and data sources. `summary` returns the same `tactics` and
    /// `summary` numbers with an empty `techniques` list; the number of
    /// techniques without a rule is
    /// `summary.total_techniques - summary.covered_techniques`.
    #[param(inline)]
    pub view: Option<CoverageView>,
}

/// How much of the coverage data to return.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageView {
    #[default]
    Full,
    Summary,
}

/// Split a comma-separated filter, dropping blanks.
fn comma_list(value: Option<&str>) -> Option<Vec<String>> {
    value.map(|s| s.split(',').map(str::trim).filter(|v| !v.is_empty()).map(str::to_string).collect())
}

/// Get MITRE ATT&CK coverage data
/// Shows which techniques are covered by detection rules
#[utoipa::path(
    get,
    path = "/api/mitre/coverage",
    tag = "mitre",
    params(CoverageQueryParams),
    responses(
        (status = 200, description = "MITRE ATT&CK coverage data", body = MitreCoverageResponse),
        (status = 403, description = "Forbidden - Missing permission: mitre:view and detections:view"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_mitre_coverage(
    Extension(auth): Extension<AuthContext>,
    State(state): State<AppState>,
    Query(params): Query<CoverageQueryParams>,
) -> Result<Json<MitreCoverageResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::MITRE_VIEW)
        .map_err(|(status, json)| (status, json.0.message))?;
    // Composite operation: the per-technique coverage payload enumerates the
    // detection inventory (rule id, name, severity, mode, source_type) parsed
    // from private rule queries. Require `detections:view` in addition to
    // `mitre:view` so a MITRE-only caller that GET /api/rules/{id} correctly
    // denies cannot enumerate protected detections here (NAN-2106 / CWE-862).
    check_permission(&auth, permissions::DETECTIONS_VIEW)
        .map_err(|(status, json)| (status, json.0.message))?;

    let repo = MitreRepository::new(state.pool.clone());
    let severity_filter = comma_list(params.severity.as_deref());
    let mode_filter = comma_list(params.mode.as_deref());
    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await.map_err(|error| {
        tracing::error!(%error, "Failed to load the caller's visible rules");
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to load detection rules".to_string())
    })?;

    // The summary carries no data-source readiness, so it needs no telemetry
    // probe. It holds counts only, behind the same two permissions.
    if params.view.unwrap_or_default() == CoverageView::Summary {
        let summary = repo
            .get_coverage_summary(
                severity_filter.as_deref(),
                mode_filter.as_deref(),
                visible.as_deref(),
            )
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to get coverage data: {}", e),
                )
            })?;
        return Ok(Json(summary));
    }

    let configured_source_types = repo.configured_source_types().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to get configured telemetry sources: {}", e),
        )
    })?;
    // NAN-1801 / NAN-5850: the viewer's effective deny set scopes both the
    // readiness probe and the mapped `source_types` each data source lists.
    let deny_set = auth.effective_source_deny_set();
    let now = chrono::Utc::now();
    let telemetry = if configured_source_types.is_empty() {
        TelemetryReadinessSnapshot::observed(
            configured_source_types,
            std::collections::HashMap::new(),
            now,
        )
    } else if let Some(ref nano) = state.nano_ocsf {
        // NAN-6081: Zero-ClickHouse readiness probe against `nanostore` segment metadata
        // (O(segments), RBAC-scoped by the viewer's effective deny set).
        nanostore_mitre_telemetry_snapshot(
            nano.for_tenant(auth.explicit_tenant_id()),
            configured_source_types,
            &deny_set,
            now,
        )
        .await
    } else {
        let requested_sources: Vec<String> = configured_source_types.iter().cloned().collect();
        // NAN-1801 (P3 side-doors): the readiness probe reads the
        // per-source `logs_per_source_5m` rollup, so scope it by the
        // viewer's effective deny set — a viewer denied a source (or
        // lacking `audit:view`) must not recover that source's last-seen
        // timestamp here. Denied sources fall out of the stats map and
        // render as "unknown" readiness; an empty deny set (unrestricted
        // viewer) emits byte-identical SQL.
        let stats = match tokio::time::timeout(
            TELEMETRY_READINESS_QUERY_TIMEOUT,
            state
                .log_telemetry_service
                .stats_by_source_type(
                    &requested_sources,
                    TELEMETRY_READINESS_LOOKBACK_HOURS,
                    &deny_set,
                ),
        )
        .await
        {
            Ok(Ok(stats)) => Some(stats),
            Ok(Err(error)) => {
                tracing::warn!(
                    error = %error,
                    configured_source_count = requested_sources.len(),
                    "MITRE telemetry readiness unavailable; returning unknown readiness"
                );
                None
            }
            Err(_) => {
                tracing::warn!(
                    configured_source_count = requested_sources.len(),
                    timeout_seconds = TELEMETRY_READINESS_QUERY_TIMEOUT.as_secs(),
                    "MITRE telemetry readiness timed out; returning unknown readiness"
                );
                None
            }
        };

        match stats {
            Some(stats) => {
                let last_seen_by_source_type = stats
                    .into_iter()
                    .filter_map(|(source_type, stats)| {
                        stats
                            .last_event_at
                            .map(|last_seen| (source_type, last_seen))
                    })
                    .collect();
                TelemetryReadinessSnapshot::observed(
                    configured_source_types,
                    last_seen_by_source_type,
                    now,
                )
            }
            None => TelemetryReadinessSnapshot::unavailable(configured_source_types, now),
        }
    }
    .with_denied_source_types(&deny_set);

    let coverage = repo
        .get_coverage(
            severity_filter.as_deref(),
            mode_filter.as_deref(),
            visible.as_deref(),
            &telemetry,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to get coverage data: {}", e),
            )
        })?;

    Ok(Json(coverage))
}

/// Query parameters for the quarantined-mapping listing.
#[derive(Deserialize, utoipa::IntoParams)]
pub struct QuarantineQuery {
    /// Include mappings a later sync already restored. Defaults to false, so
    /// the listing shows only rules whose mapping is still missing.
    #[serde(default)]
    pub include_repaired: bool,
    /// Maximum rows to return (1-500, default 100).
    pub limit: Option<i64>,
}

/// Detection-rule MITRE mappings a catalog sync could not resolve.
#[derive(Serialize, utoipa::ToSchema)]
pub struct QuarantineResponse {
    pub mappings: Vec<MitreQuarantinedMapping>,
    /// Mappings still missing a resolution — the number worth acting on.
    pub unrepaired_count: usize,
}

/// `mitre:view` shows which mappings were lost, not which rules exist
/// (NAN-6317).
fn scope_rule_identity(auth: &AuthContext, mappings: &mut [MitreQuarantinedMapping]) {
    if auth.has_permission(permissions::DETECTIONS_VIEW) {
        return;
    }
    for mapping in mappings {
        mapping.rule_id = None;
        mapping.rule_name = None;
    }
}

/// List detection-rule MITRE mappings dropped by a catalog sync.
///
/// NAN-1918: before this endpoint existed the quarantine table had no reader at
/// all, so a sync that renumbered techniques destroyed rule mappings with no
/// operator-visible trace beyond a log line carrying a bare count.
///
/// Without `detections:view` the rows carry no rule id or name.
#[utoipa::path(
    get,
    path = "/api/mitre/quarantine",
    tag = "mitre",
    params(QuarantineQuery),
    responses(
        (status = 200, description = "Quarantined MITRE mappings", body = QuarantineResponse),
        (status = 403, description = "Forbidden - Missing permission: mitre:view"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_quarantined_mappings(
    Extension(auth): Extension<AuthContext>,
    State(state): State<AppState>,
    Query(params): Query<QuarantineQuery>,
) -> Result<Json<QuarantineResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::MITRE_VIEW)
        .map_err(|(status, json)| (status, json.0.message))?;

    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await.map_err(|error| {
        tracing::error!(%error, "Failed to load the caller's visible rules");
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to load detection rules".to_string())
    })?;
    let repo = MitreRepository::new(state.pool.clone());
    let mut mappings = repo
        .list_quarantined_mappings(params.include_repaired, limit, visible.as_deref())
        .await
        .map_err(|error| {
            tracing::error!(%error, "Failed to list quarantined MITRE mappings");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to list quarantined MITRE mappings".to_string(),
            )
        })?;

    scope_rule_identity(&auth, &mut mappings);

    let unrepaired_count = mappings
        .iter()
        .filter(|mapping| mapping.repaired_at.is_none())
        .count();

    Ok(Json(QuarantineResponse {
        mappings,
        unrepaired_count,
    }))
}

/// Build a MITRE ATT&CK [`TelemetryReadinessSnapshot`] directly from `nanostore`
/// segment metadata (`O(segments)` header-only scan, fail-closed `ScopeSet` RBAC).
pub(crate) async fn nanostore_mitre_telemetry_snapshot(
    nano: std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    configured_source_types: std::collections::HashSet<String>,
    deny_set: &std::collections::BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> TelemetryReadinessSnapshot {
    let requested_sources: Vec<String> = configured_source_types.iter().cloned().collect();
    let scope = nanosiem_core::auth::ScopeSet::from_denied(deny_set.clone());
    let requested_len = requested_sources.len();

    let activity = match tokio::time::timeout(
        TELEMETRY_READINESS_QUERY_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            nano.source_activity(
                Some(&requested_sources),
                TELEMETRY_READINESS_LOOKBACK_HOURS,
                &scope,
                now,
            )
        }),
    )
    .await
    {
        Ok(Ok(rows)) => Some(rows),
        Ok(Err(error)) => {
            tracing::warn!(
                error = %error,
                configured_source_count = requested_len,
                "Nanostore MITRE telemetry readiness worker failed; returning unknown readiness"
            );
            None
        }
        Err(_) => {
            tracing::warn!(
                configured_source_count = requested_len,
                timeout_seconds = TELEMETRY_READINESS_QUERY_TIMEOUT.as_secs(),
                "Nanostore MITRE telemetry readiness timed out; returning unknown readiness"
            );
            None
        }
    };

    match activity {
        Some(rows) => {
            let last_seen_by_source_type = rows
                .into_iter()
                .filter_map(|row| row.last_seen.map(|ts| (row.route_key, ts)))
                .collect();
            TelemetryReadinessSnapshot::observed(
                configured_source_types,
                last_seen_by_source_type,
                now,
            )
        }
        None => TelemetryReadinessSnapshot::unavailable(configured_source_types, now),
    }
}

/// OpenAPI documentation for MITRE ATT&CK endpoints
pub struct MitreApiDoc;

impl utoipa::OpenApi for MitreApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(
            paths(
                get_mitre_data,
                get_mitre_coverage,
                sync_mitre_data,
                get_quarantined_mappings,
            ),
            components(schemas(
                MitreDataResponse,
                MitreSyncState,
                SyncResponse,
                DataSource,
                DataSourceReadiness,
                QuarantineResponse,
                MitreQuarantinedMapping,
            )),
            tags(
                (name = "mitre", description = "MITRE ATT&CK framework integration endpoints")
            )
        )]
        struct ApiDoc;

        ApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_data_source_json_exposes_truthful_readiness_contract() {
        let active = DataSource {
            id: "process_process_creation".to_string(),
            name: "Process: Process Creation".to_string(),
            mapping_known: true,
            configured: true,
            readiness: DataSourceReadiness::Active,
            last_seen_at: Some(chrono::DateTime::UNIX_EPOCH),
            connected: true,
            source_types: vec!["windows_sysmon".to_string()],
        };
        let stale = DataSource {
            readiness: DataSourceReadiness::Stale,
            last_seen_at: None,
            connected: false,
            ..active.clone()
        };
        let unknown = DataSource {
            configured: true,
            readiness: DataSourceReadiness::Unknown,
            last_seen_at: None,
            connected: false,
            ..active.clone()
        };

        let active_json = serde_json::to_value(active).expect("serialize active source");
        let stale_json = serde_json::to_value(stale).expect("serialize stale source");
        let unknown_json = serde_json::to_value(unknown).expect("serialize unknown source");

        assert_eq!(active_json["readiness"], "active");
        assert_eq!(active_json["mapping_known"], true);
        assert_eq!(active_json["configured"], true);
        assert_eq!(active_json["connected"], true);
        assert_eq!(stale_json["readiness"], "stale");
        assert_eq!(stale_json["last_seen_at"], serde_json::Value::Null);
        assert_eq!(stale_json["connected"], false);
        assert_eq!(unknown_json["readiness"], "unknown");
        assert_eq!(unknown_json["connected"], false);
        // NAN-5850: the mapped source types ride along on every source.
        assert_eq!(active_json["source_types"], serde_json::json!(["windows_sysmon"]));
    }

    #[tokio::test]
    async fn mitre_coverage_nanostore_readiness_tracks_active_stale_and_enforces_rbac() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::collections::{BTreeSet, HashSet};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("nano_mitre_cov_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let ts = (now - Duration::minutes(5)).timestamp_millis();
        let make = |st: &str, rand: u64| {
            let payload = serde_json::json!({
                "class_uid": 1007,
                "message": "process created",
                "time": ts,
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, rand),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id(st),
                source_type: st.to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("mitre.seg"),
            vec![make("windows_sysmon", 1), make("restricted_feed", 2)],
            WriterConfig {
                segment_id: "mitre".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "mitre.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let configured: HashSet<String> = [
            "windows_sysmon".to_string(),
            "silent_firewall".to_string(),
            "restricted_feed".to_string(),
        ]
        .into_iter()
        .collect();
        let deny_set: BTreeSet<String> = ["restricted_feed".to_string()].into_iter().collect();

        let snapshot =
            nanostore_mitre_telemetry_snapshot(Arc::clone(&nano), configured, &deny_set, now)
                .await
                .with_denied_source_types(&deny_set);

        let (active_cfg, active_readiness, active_seen) =
            snapshot.readiness_for(&["windows_sysmon"]);
        assert!(active_cfg);
        assert_eq!(active_readiness, DataSourceReadiness::Active);
        assert!(active_seen.is_some());

        let (stale_cfg, stale_readiness, stale_seen) =
            snapshot.readiness_for(&["silent_firewall"]);
        assert!(stale_cfg);
        assert_eq!(stale_readiness, DataSourceReadiness::Stale);
        assert!(stale_seen.is_none());

        // Denied source must never leak its configuration or last_seen timestamp.
        let (denied_cfg, denied_readiness, denied_seen) =
            snapshot.readiness_for(&["restricted_feed"]);
        assert!(!denied_cfg);
        assert_eq!(denied_readiness, DataSourceReadiness::Unknown);
        assert!(denied_seen.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NAN-6317: `mitre:view` alone does not name detection rules.
    #[test]
    fn quarantined_mappings_name_rules_only_with_detections_view() {
        let caller = |perms: &[&str], roles: &[&str]| {
            let mut auth = AuthContext::from_api_key(&nanosiem_core::auth::api_key::ApiKeyInfo {
                id: uuid::Uuid::now_v7(),
                user_id: Some(uuid::Uuid::now_v7()),
                name: "test".into(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                agent_lane: false,
            });
            auth.claims.roles = roles.iter().map(ToString::to_string).collect();
            auth
        };
        let (view, rules) = (permissions::MITRE_VIEW, permissions::DETECTIONS_VIEW);
        for (who, auth, named) in [
            ("admin", caller(&[view, rules, permissions::SETTINGS_SYSTEM], &[]), true),
            ("viewer", caller(&[view, rules], &[]), true),
            ("tenant user", caller(&[view, rules], &["tenant:acme"]), true),
            ("mitre:view only", caller(&[view], &[]), false),
            ("tenant user, mitre:view only", caller(&[view], &["tenant:acme"]), false),
        ] {
            let mut rows = vec![MitreQuarantinedMapping {
                id: 1,
                rule_id: Some(uuid::Uuid::now_v7()),
                rule_name: Some("secret_rule".into()),
                original_tactics: vec!["TA0002".into()],
                original_techniques: vec!["T1086".into()],
                reason: "technique deprecated".into(),
                quarantined_at: chrono::Utc::now(),
                repaired_at: None,
                repaired_tactics: None,
                repaired_techniques: None,
            }];
            scope_rule_identity(&auth, &mut rows);
            assert_eq!(rows[0].rule_name.is_some(), named, "{who}");
            assert_eq!(rows[0].rule_id.is_some(), named, "{who}");
            assert_eq!(rows[0].original_techniques, ["T1086"], "{who}: the row itself stays");
        }
        let handler = include_str!("mitre.rs")
            .split_once("pub async fn get_quarantined_mappings(")
            .unwrap()
            .1
            .split_once("\n}\n")
            .unwrap()
            .0;
        assert!(handler.contains("scope_rule_identity(&auth, &mut mappings)"));
    }
}
