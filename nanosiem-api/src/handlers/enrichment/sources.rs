// SPDX-License-Identifier: AGPL-3.0-or-later

//! Enrichment source management handlers

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, ENRICHMENT_DISABLED, ENRICHMENT_ENABLED,
};
use nanosiem_core::auth::permissions;

use super::sanitize_config;
use super::types::*;
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// List all enrichment sources
#[utoipa::path(
    get,
    path = "/api/enrichment/sources",
    tag = "enrichment",
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    ),
    responses(
        (status = 200, description = "List of enrichment sources", body = EnrichmentSourcesResponse),
        (status = 403, description = "Forbidden - missing permission"),
    )
)]
pub async fn list_enrichment_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<EnrichmentSourcesResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let enrichment = state.enrichment.read().await;
    let sources = enrichment
        .list_sources()
        .await
        .map_err(|e| ApiError::InternalError(format!("Failed to list sources: {}", e)))?;

    let sources = sources
        .into_iter()
        .map(|s| EnrichmentSourceInfo {
            id: s.id,
            name: s.name,
            source_type: s.source_type,
            description: s.description,
            enabled: s.enabled,
            last_sync_at: s.last_sync_at.map(|t| t.to_rfc3339()),
            last_sync_status: s.last_sync_status,
            record_count: s.record_count,
            deprovisioned_count: s.deprovisioned_count,
            config: sanitize_config(s.config),
        })
        .collect();

    Ok(Json(EnrichmentSourcesResponse { sources }))
}

/// Enable an enrichment source
#[utoipa::path(
    post,
    path = "/api/enrichment/sources/{id}/enable",
    tag = "enrichment",
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    ),
    params(
        ("id" = String, Path, description = "Source ID")
    ),
    responses(
        (status = 200, description = "Source enabled successfully", body = serde_json::Value),
        (status = 403, description = "Forbidden - missing permission"),
        (status = 404, description = "Source not found"),
    )
)]
pub async fn enable_enrichment_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(source_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let enrichment = state.enrichment.read().await;
    enrichment
        .repository()
        .set_source_enabled(&source_id, true)
        .await
        .map_err(|e| ApiError::NotFound(format!("Source not found: {}", e)))?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_ENABLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", None, Some(source_id.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("Source {} enabled", source_id)
    })))
}

/// Disable an enrichment source
#[utoipa::path(
    post,
    path = "/api/enrichment/sources/{id}/disable",
    tag = "enrichment",
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    ),
    params(
        ("id" = String, Path, description = "Source ID")
    ),
    responses(
        (status = 200, description = "Source disabled successfully", body = serde_json::Value),
        (status = 403, description = "Forbidden - missing permission"),
        (status = 404, description = "Source not found"),
    )
)]
pub async fn disable_enrichment_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(source_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let enrichment = state.enrichment.read().await;
    enrichment
        .repository()
        .set_source_enabled(&source_id, false)
        .await
        .map_err(|e| ApiError::NotFound(format!("Source not found: {}", e)))?;

    // NAN-1117: the ip_enrichment_dict source is now ClickHouse and can't join
    // PG's `enabled` flag. To preserve the legacy "disable -> enrichment blanks"
    // UX, tombstone this source's CH payload rows so the dict drops them, then
    // reload the dict so the change takes effect immediately rather than after
    // its LIFETIME. Best-effort: a CH hiccup must not fail the config write.
    // NAN-6019: skip ClickHouse tombstoning/dictionary reload in stateless nano-ocsf mode.
    if state.nano_ocsf.is_none() && !nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        if let Err(e) = enrichment.clear_ip_enrichments_for_source(&source_id).await {
            tracing::warn!(source_id = %source_id, error = %e, "Failed to tombstone CH IP enrichment rows on disable");
        } else {
            let on_cluster = nanosiem_core::db::dual_pool::on_cluster_clause();
            if let Err(e) =
                nanosiem_core::enrichment::ip_geo::reload_pair(
                    state.dual_pool.clickhouse_admin(),
                    state.dual_pool.clickhouse(),
                    &on_cluster,
                )
                .await
            {
                tracing::warn!(error = %format!("{e:#}"), "Failed to reload the IP geo dictionaries after disable");
            }
        }
    }
    drop(enrichment);

    state.emit_audit(
        AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_DISABLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", None, Some(source_id.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("Source {} disabled", source_id)
    })))
}

/// Get enrichment statistics
#[utoipa::path(
    get,
    path = "/api/enrichment/stats",
    tag = "enrichment",
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    ),
    responses(
        (status = 200, description = "Enrichment statistics", body = EnrichmentStatsResponse),
        (status = 403, description = "Forbidden - missing permission"),
    )
)]
pub async fn get_enrichment_stats(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<EnrichmentStatsResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        let enabled_sources = {
            let enrichment = state.enrichment.read().await;
            enrichment
                .repository()
                .count_enabled_sources()
                .await
                .map_err(|e| ApiError::InternalError(format!("Failed to get stats: {}", e)))?
        };
        // Mythos f027: enrichment hit stats read only the caller's tenant.
        let hits = if let Some(ref nano) = state.nano_ocsf {
            nano.for_tenant(auth.explicit_tenant_id())
                .enrichment_hit_stats(&auth.effective_viewer_scope(), chrono::Utc::now())
                .await
                .unwrap_or_default()
        } else {
            Default::default()
        };
        return Ok(Json(EnrichmentStatsResponse {
            enabled_sources,
            total_ip_records: i64::try_from(hits.unique_enriched_ips).unwrap_or(i64::MAX),
        }));
    }

    let enrichment = state.enrichment.read().await;
    let stats = enrichment
        .get_stats()
        .await
        .map_err(|e| ApiError::InternalError(format!("Failed to get stats: {}", e)))?;

    Ok(Json(EnrichmentStatsResponse {
        enabled_sources: stats.enabled_sources,
        total_ip_records: stats.total_ip_records,
    }))
}

#[cfg(test)]
mod nano_ocsf_enrichment_sources_tests {
    use chrono::{Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    #[tokio::test]
    async fn nano_ocsf_enrichment_stats_read_live_hits_and_enforce_rbac() {
        let dir = std::env::temp_dir().join(format!("nano_enrich_src_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(5)).timestamp_millis();

        let mk = |st: &str, ip: &str, rand: u64| {
            let payload = json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": ip, "location": { "country": "DE" } }
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 4001, 1, rand),
                event_time_ms: ts,
                ingest_time_ms: ts + 2,
                class_uid: 4001,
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
            &dir.join("es.seg"),
            vec![
                mk("firewall", "9.9.9.9", 1),
                mk("secret_net", "4.4.4.4", 2),
            ],
            WriterConfig {
                segment_id: "es".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "es.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = ScopeSet::from_denied(["secret_net".to_string()].into_iter().collect());
        let stats = nano.enrichment_hit_stats(&restricted, now).await.unwrap();
        assert_eq!(stats.unique_enriched_ips, 1);

        let all = nano
            .enrichment_hit_stats(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();
        assert_eq!(all.unique_enriched_ips, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
