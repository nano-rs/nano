// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prevalence data export handler (CSV/JSON)

use nanosiem_core::csv_safe::escape_field as escape_csv;
use axum::{
    Extension,
    extract::{Query, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use tracing::error;

use crate::middleware::{AuthContext, check_permission};
use crate::state::AppState;
use nanosiem_core::auth::permissions;

use super::types::ExportQuery;
use nanosiem_search::nano_ocsf::prevalence_cutover::export_prevalence_allows;
use super::{
    MAX_EXPORT_ARTIFACTS, effective_artifact_scope, parse_artifact_type, parse_time_window,
    redact_prevalence_data_list_for_tenant,
};

/// Maximum serialized bytes allowed for a single prevalence export response (25 MiB).
const PREVALENCE_EXPORT_MAX_BYTES: usize = 25 * 1024 * 1024;

/// Process-global concurrency semaphore bounding simultaneous high-memory
/// prevalence exports so concurrent callers cannot OOM an API replica.
fn prevalence_export_semaphore() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::env::var("PREVALENCE_EXPORT_MAX_CONCURRENT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .max(1);
        std::sync::Arc::new(tokio::sync::Semaphore::new(permits))
    })
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "export byte limit exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// GET /api/prevalence/export
///
/// Export rare artifacts as CSV or JSON.
/// Requirements: 9.1, 9.2, 9.3, 9.4
#[utoipa::path(
    get,
    path = "/api/prevalence/export",
    tag = "prevalence",
    params(ExportQuery),
    responses(
        (status = 200, description = "Exported prevalence data", body = String, content_type = "text/csv"),
        (status = 403, description = "Forbidden - Missing permission: prevalence:export"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn export_prevalence(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ExportQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_EXPORT).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:export".to_string(),
        )
    })?;

    let _export_permit = prevalence_export_semaphore()
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many prevalence exports in flight; try again shortly".to_string(),
            )
        })?;

    let time_window = parse_time_window(params.window.as_deref());
    let artifact_type = parse_artifact_type(params.artifact_type.as_deref());
    let format = params.format.as_deref().unwrap_or("csv");

    let caller_tenant = auth.explicit_tenant_id();
    let mut filtered = if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = nanosiem_core::prevalence::PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let internal = nanosiem_core::internal_domains::effective(&state.pool).await;
        let viewer_scope = auth.effective_viewer_scope();

        nano.prevalence_export_rows(
            artifact_type,
            time_window,
            config.rarity_threshold,
            params.max_prevalence,
            MAX_EXPORT_ARTIFACTS,
            &config,
            &internal,
            &viewer_scope,
        )
        .await
        .map_err(|e| {
            error!("Failed to get artifacts for export (nano-ocsf): {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        })?
    } else {
        let dual_pool = state.dual_pool();

        // Create service with database config for hot-reload support (Requirement 8.5)
        let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
            dual_pool.clickhouse_search().clone(),
            dual_pool.table_names(),
            &state.pool,
        )
        .await;

        // Default to the CONFIGURED rarity threshold (P1 audit — was hardcoded 3, so
        // a tenant that raised the threshold got an export cut at the wrong bound).
        // NAN-6140: the default bound is strict `< rarity_threshold`, the same as `is_rare`;
        // an explicit `max_prevalence` stays an inclusive ceiling.
        let rarity_threshold = prevalence_service.get_config().await.rarity_threshold;
        let max_prevalence = params.max_prevalence;
        let scope = effective_artifact_scope(&auth);

        // Get rare artifacts (limited to MAX_EXPORT_ARTIFACTS)
        let artifacts = prevalence_service
            .get_rare_artifacts(
                artifact_type,
                time_window,
                MAX_EXPORT_ARTIFACTS as i64,
                &scope,
            )
            .await
            .map_err(|e| {
                error!("Failed to get artifacts for export: {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?;

        // Filter by max_prevalence
        artifacts
            .into_iter()
            .filter(|a| {
                a.host_count.is_some_and(|count| {
                    export_prevalence_allows(count, rarity_threshold, max_prevalence)
                })
            })
            .collect()
    };

    redact_prevalence_data_list_for_tenant(&mut filtered, caller_tenant.as_deref()).await;

    match format {
        "json" => {
            let mut writer = BoundedVecWriter {
                buf: Vec::new(),
                limit: PREVALENCE_EXPORT_MAX_BYTES,
            };
            serde_json::to_writer_pretty(&mut writer, &filtered).map_err(|e| {
                if e.io_error_kind() == Some(std::io::ErrorKind::WriteZero) {
                    (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Prevalence export exceeds the 25 MiB limit; narrow the window or filters"
                            .to_string(),
                    )
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                }
            })?;

            Ok((
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"prevalence_export.json\"",
                    ),
                ],
                writer.buf,
            )
                .into_response())
        }
        _ => {
            // Default to CSV
            let mut csv_data = String::from(
                "artifact,type,host_count,total_occurrences,first_seen,last_seen,is_rare,prevalence_score\n",
            );

            for artifact in &filtered {
                let row = format!(
                    "{},{},{},{},{},{},{},{}\n",
                    escape_csv(&artifact.artifact),
                    artifact.artifact_type,
                    artifact.host_count.map(|count| count.to_string()).unwrap_or_default(),
                    artifact.total_occurrences,
                    artifact.first_seen.to_rfc3339(),
                    artifact.last_seen.to_rfc3339(),
                    artifact.is_rare,
                    artifact.prevalence_score,
                );
                if csv_data.len().saturating_add(row.len()) > PREVALENCE_EXPORT_MAX_BYTES {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Prevalence export exceeds the 25 MiB limit; narrow the window or filters"
                            .to_string(),
                    ));
                }
                csv_data.push_str(&row);
            }

            Ok((
                [
                    (header::CONTENT_TYPE, "text/csv"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"prevalence_export.csv\"",
                    ),
                ],
                csv_data,
            )
                .into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{escape_csv, export_prevalence_allows};

    #[test]
    fn export_default_bound_is_strict_like_is_rare() {
        // Default (no `max_prevalence`): strictly below the rarity threshold.
        assert!(export_prevalence_allows(2, 3, None));
        assert!(!export_prevalence_allows(3, 3, None));
        assert!(!export_prevalence_allows(0, 0, None));
        // Explicit ceiling stays inclusive.
        assert!(export_prevalence_allows(3, 3, Some(3)));
        assert!(!export_prevalence_allows(4, 3, Some(3)));
    }

    #[test]
    fn prevalence_csv_neutralizes_formulas_and_quotes_cells() {
        assert_eq!(escape_csv("=cmd"), "'=cmd");
        assert_eq!(escape_csv("evil,\"hash\""), "\"evil,\"\"hash\"\"\"");
        // Formula leads behind whitespace / control characters are neutralized too.
        for payload in [" =1+1", "\t=1+1", "\r@SUM(A1)", "-1+1"] {
            assert!(escape_csv(payload).trim_start_matches('"').starts_with('\''), "{payload:?}");
        }
    }

    #[test]
    fn prevalence_csv_exports_v261_artifact_type_names_cleanly() {
        use nanosiem_core::prevalence::ArtifactType;

        for (ty, expected) in [
            (ArtifactType::RegisteredDomain, "registered_domain"),
            (ArtifactType::SrcIp, "src_ip"),
            (ArtifactType::WebSrcIp, "web_src_ip"),
            (ArtifactType::ProcessName, "process_name"),
            (ArtifactType::ParentChildProcess, "parent_child_process"),
        ] {
            assert_eq!(ty.to_string(), expected);
        }
        // Parent->child arrows contain no leading formula trigger and survive CSV escaping intact.
        assert_eq!(
            escape_csv("winword.exe->powershell.exe"),
            "winword.exe->powershell.exe"
        );
    }
}
