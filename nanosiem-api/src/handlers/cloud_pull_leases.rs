// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloud Pull multi-replica lease inspection endpoint (D12 / NAN-6104).
//!
//! Exposes `GET /api/source-configurations/cloud-pull/leases` so operators and
//! the Sources UI can monitor active `nano-connector-runner` replica ownership,
//! lease expirations, event throughput counters, and sanitized poll errors from
//! `public.cloud_pull_leases`.

use axum::{
    extract::{Query, State},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use nanosiem_core::auth::permissions;
use nanosiem_parsers::source_configs::RoutingRule;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Query parameters for `GET /api/source-configurations/cloud-pull/leases`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListCloudPullLeasesQuery {
    /// Optional filter by source configuration `config_type` (e.g. `aws_s3`, `kafka`).
    pub config_type: Option<String>,
    /// Optional filter to return only leases whose `lease_until > NOW()`.
    pub active_only: Option<bool>,
    /// Optional filter by `source_config_id`.
    pub source_config_id: Option<Uuid>,
    /// Maximum rows returned (default `200`, clamped `1..=1000`).
    pub limit: Option<i64>,
}

/// One cloud pull replica ownership lease row joined with its `source_configurations` metadata.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct CloudPullLeaseSummary {
    pub source_config_id: Uuid,
    pub source_name: String,
    pub config_type: String,
    pub enabled: bool,
    pub worker_id: String,
    pub status: String,
    pub active: bool,
    pub lease_until: DateTime<Utc>,
    pub last_poll_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub events_pulled_total: i64,
}

/// Response payload for `GET /api/source-configurations/cloud-pull/leases`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct CloudPullLeasesResponse {
    pub leases: Vec<CloudPullLeaseSummary>,
    pub total: usize,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct CloudPullLeaseDbRow {
    source_configuration_id: Uuid,
    source_name: String,
    config_type: String,
    default_source_type: Option<String>,
    enabled: bool,
    owner_node: String,
    status: String,
    leased_until: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    last_event_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    events_ingested: i64,
}

impl CloudPullLeaseDbRow {
    fn into_summary(self, now: DateTime<Utc>) -> CloudPullLeaseSummary {
        let active = self.leased_until > now;
        CloudPullLeaseSummary {
            source_config_id: self.source_configuration_id,
            source_name: self.source_name,
            config_type: self.config_type,
            enabled: self.enabled,
            worker_id: self.owner_node,
            status: self.status,
            active,
            lease_until: self.leased_until,
            last_poll_at: self.updated_at,
            last_event_at: self.last_event_at,
            last_error: self.last_error,
            events_pulled_total: self.events_ingested,
        }
    }
}

fn is_undefined_table_error(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db_err| db_err.code())
        .is_some_and(|code| code == "42P01")
}

/// Filter lease rows against the viewer's per-source RBAC deny set: any source
/// configuration whose routing rules or `default_source_type` reference a denied
/// source is omitted so restricted viewers never learn pull volume or errors for
/// denied sources. If a configuration has neither routing rules nor a
/// `default_source_type` (or its metadata is missing), fail closed when the
/// viewer has a non-empty deny set.
fn filter_leases_by_source_deny_set(
    leases: Vec<CloudPullLeaseSummary>,
    rules_by_config: &HashMap<Uuid, Vec<RoutingRule>>,
    default_source_types: &HashMap<Uuid, Option<String>>,
    deny_set: &BTreeSet<String>,
) -> Vec<CloudPullLeaseSummary> {
    if deny_set.is_empty() {
        return leases;
    }
    leases
        .into_iter()
        .filter(|lease| {
            let rules = rules_by_config
                .get(&lease.source_config_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if rules
                .iter()
                .any(|r| deny_set.contains(&r.target_source_type.trim().to_lowercase()))
            {
                return false;
            }

            let Some(default_st_opt) = default_source_types.get(&lease.source_config_id) else {
                // Fail closed when config metadata is unavailable.
                return false;
            };
            if let Some(default_st) = default_st_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if deny_set.contains(&default_st.to_lowercase()) {
                    return false;
                }
            } else if rules.is_empty() {
                // No routing rules and no default_source_type: fail closed for
                // restricted viewers so unclassified/unmapped pull streams cannot
                // leak telemetry or errors for denied sources.
                return false;
            }

            true
        })
        .collect()
}

/// List active and historical cloud pull worker leases
///
/// Returns per-source ownership leases, worker IDs, expiration timestamps,
/// ingested event counts, and sanitized errors from `public.cloud_pull_leases`.
#[utoipa::path(
    get,
    path = "/api/source-configurations/cloud-pull/leases",
    tag = "source-configurations",
    params(ListCloudPullLeasesQuery),
    responses(
        (status = 200, description = "Cloud pull replica leases", body = CloudPullLeasesResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_cloud_pull_leases(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListCloudPullLeasesQuery>,
) -> Result<Json<CloudPullLeasesResponse>, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_CONFIGS_VIEW)?;

    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let config_type = query
        .config_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let active_only = query.active_only.unwrap_or(false);

    let rows_res: Result<Vec<CloudPullLeaseDbRow>, sqlx::Error> = sqlx::query_as(
        "SELECT
             l.source_configuration_id,
             sc.name AS source_name,
             sc.config_type,
             sc.default_source_type,
             sc.enabled,
             l.owner_node,
             l.status,
             l.leased_until,
             l.updated_at,
             l.last_event_at,
             l.last_error,
             l.events_ingested
         FROM public.cloud_pull_leases l
         INNER JOIN public.source_configurations sc
             ON sc.id = l.source_configuration_id
         WHERE ($1::text IS NULL OR sc.config_type = $1)
           AND ($2::uuid IS NULL OR l.source_configuration_id = $2)
           AND (NOT $3::bool OR l.leased_until > NOW())
         ORDER BY l.updated_at DESC, sc.name ASC
         LIMIT $4",
    )
    .bind(config_type)
    .bind(query.source_config_id)
    .bind(active_only)
    .bind(limit)
    .fetch_all(&state.pool)
    .await;

    let rows = match rows_res {
        Ok(rows) => rows,
        Err(ref err) if is_undefined_table_error(err) => {
            tracing::debug!(
                "cloud_pull_leases table absent in database; returning empty lease list"
            );
            return Ok(Json(CloudPullLeasesResponse {
                leases: Vec::new(),
                total: 0,
            }));
        }
        Err(err) => {
            tracing::error!(error = %err, "Failed to query cloud_pull_leases");
            return Err(ApiError::DatabaseError(
                "Failed to query cloud pull leases".to_string(),
            ));
        }
    };

    let default_source_types: HashMap<Uuid, Option<String>> = rows
        .iter()
        .map(|row| (row.source_configuration_id, row.default_source_type.clone()))
        .collect();

    let now = Utc::now();
    let mut leases: Vec<CloudPullLeaseSummary> = rows
        .into_iter()
        .map(|row| row.into_summary(now))
        .collect();

    let deny_set = auth.effective_source_deny_set();
    if !deny_set.is_empty() && !leases.is_empty() {
        let ids: Vec<Uuid> = leases.iter().map(|l| l.source_config_id).collect();
        match state.source_config_service.list_rules_for_configs(&ids).await {
            Ok(rules_by_config) => {
                leases = filter_leases_by_source_deny_set(
                    leases,
                    &rules_by_config,
                    &default_source_types,
                    &deny_set,
                );
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Failed to resolve routing rules for cloud pull lease RBAC filtering; failing closed"
                );
                leases.clear();
            }
        }
    }

    let total = leases.len();
    Ok(Json(CloudPullLeasesResponse { leases, total }))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(list_cloud_pull_leases),
    components(schemas(CloudPullLeaseSummary, CloudPullLeasesResponse))
)]
pub struct CloudPullLeasesApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn make_rule(source_config_id: Uuid, target_source_type: &str) -> RoutingRule {
        RoutingRule {
            id: Uuid::new_v4(),
            source_configuration_id: source_config_id,
            priority: 10,
            match_field: "bucket".to_string(),
            match_type: "default".to_string(),
            match_value: None,
            target_source_type: target_source_type.to_string(),
            created_at: Utc::now(),
            fires_24h: None,
            last_fired_at: None,
        }
    }

    #[test]
    fn d12_cloud_pull_lease_row_maps_active_and_expired_status_and_fields() {
        let now = Utc::now();
        let id_active = Uuid::new_v4();
        let active_row = CloudPullLeaseDbRow {
            source_configuration_id: id_active,
            source_name: "prod-cloudtrail-s3".to_string(),
            config_type: "aws_s3".to_string(),
            default_source_type: Some("aws_cloudtrail".to_string()),
            enabled: true,
            owner_node: "runner-pod-0".to_string(),
            status: "running".to_string(),
            leased_until: now + Duration::seconds(30),
            updated_at: now - Duration::seconds(5),
            last_event_at: Some(now - Duration::seconds(2)),
            last_error: None,
            events_ingested: 12_345,
        };
        let active_summary = active_row.into_summary(now);
        assert_eq!(active_summary.source_config_id, id_active);
        assert_eq!(active_summary.worker_id, "runner-pod-0");
        assert!(active_summary.active);
        assert_eq!(active_summary.events_pulled_total, 12_345);
        assert!(active_summary.last_error.is_none());

        let expired_row = CloudPullLeaseDbRow {
            source_configuration_id: Uuid::new_v4(),
            source_name: "stale-kafka".to_string(),
            config_type: "kafka".to_string(),
            default_source_type: None,
            enabled: true,
            owner_node: "runner-pod-dead".to_string(),
            status: "error".to_string(),
            leased_until: now - Duration::seconds(10),
            updated_at: now - Duration::seconds(60),
            last_event_at: None,
            last_error: Some("connection timed out".to_string()),
            events_ingested: 99,
        };
        let expired_summary = expired_row.into_summary(now);
        assert!(!expired_summary.active);
        assert_eq!(
            expired_summary.last_error.as_deref(),
            Some("connection timed out")
        );
    }

    #[test]
    fn d12_cloud_pull_leases_filter_respects_source_deny_set() {
        let now = Utc::now();
        let allowed_id = Uuid::new_v4();
        let denied_id = Uuid::new_v4();
        let leases = vec![
            CloudPullLeaseSummary {
                source_config_id: allowed_id,
                source_name: "public-logs".into(),
                config_type: "aws_s3".into(),
                enabled: true,
                worker_id: "node-a".into(),
                status: "running".into(),
                active: true,
                lease_until: now + Duration::seconds(30),
                last_poll_at: now,
                last_event_at: Some(now),
                last_error: None,
                events_pulled_total: 100,
            },
            CloudPullLeaseSummary {
                source_config_id: denied_id,
                source_name: "restricted-audit".into(),
                config_type: "aws_s3".into(),
                enabled: true,
                worker_id: "node-b".into(),
                status: "running".into(),
                active: true,
                lease_until: now + Duration::seconds(30),
                last_poll_at: now,
                last_event_at: Some(now),
                last_error: None,
                events_pulled_total: 200,
            },
        ];

        let mut rules_by_config = HashMap::new();
        rules_by_config.insert(allowed_id, vec![make_rule(allowed_id, "aws_vpc_flow")]);
        rules_by_config.insert(denied_id, vec![make_rule(denied_id, "audit_logs")]);

        let mut default_source_types = HashMap::new();
        default_source_types.insert(allowed_id, None);
        default_source_types.insert(denied_id, None);

        let mut deny_set = BTreeSet::new();
        deny_set.insert("audit_logs".to_string());

        let visible = filter_leases_by_source_deny_set(
            leases.clone(),
            &rules_by_config,
            &default_source_types,
            &deny_set,
        );
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].source_config_id, allowed_id);

        // Unrestricted viewer sees all leases.
        let all_visible = filter_leases_by_source_deny_set(
            leases,
            &rules_by_config,
            &default_source_types,
            &BTreeSet::new(),
        );
        assert_eq!(all_visible.len(), 2);
    }

    #[test]
    fn cloud_pull_leases_filter_hides_denied_default_source_type_and_fails_closed() {
        let now = Utc::now();
        let make_lease = |id: Uuid, name: &str| CloudPullLeaseSummary {
            source_config_id: id,
            source_name: name.into(),
            config_type: "aws_s3".into(),
            enabled: true,
            worker_id: "node-a".into(),
            status: "running".into(),
            active: true,
            lease_until: now + Duration::seconds(30),
            last_poll_at: now,
            last_event_at: Some(now),
            last_error: None,
            events_pulled_total: 42,
        };

        let allowed_default_only = Uuid::new_v4();
        let denied_default_only = Uuid::new_v4();
        let denied_default_case_mismatch = Uuid::new_v4();
        let mixed_allowed_rule_denied_default = Uuid::new_v4();
        let unrouted_no_default = Uuid::new_v4();
        let missing_metadata = Uuid::new_v4();

        let leases = vec![
            make_lease(allowed_default_only, "allowed-default"),
            make_lease(denied_default_only, "denied-default"),
            make_lease(denied_default_case_mismatch, "denied-default-upper"),
            make_lease(mixed_allowed_rule_denied_default, "mixed-denied-default"),
            make_lease(unrouted_no_default, "unrouted-no-default"),
            make_lease(missing_metadata, "missing-metadata"),
        ];

        let mut rules_by_config = HashMap::new();
        rules_by_config.insert(
            mixed_allowed_rule_denied_default,
            vec![make_rule(mixed_allowed_rule_denied_default, "aws_vpc_flow")],
        );

        let mut default_source_types = HashMap::new();
        default_source_types.insert(allowed_default_only, Some("aws_vpc_flow".to_string()));
        default_source_types.insert(denied_default_only, Some("audit_logs".to_string()));
        default_source_types.insert(
            denied_default_case_mismatch,
            Some("  AUDIT_LOGS  ".to_string()),
        );
        default_source_types.insert(
            mixed_allowed_rule_denied_default,
            Some("audit_logs".to_string()),
        );
        default_source_types.insert(unrouted_no_default, None);
        // `missing_metadata` intentionally omitted from `default_source_types`.

        let mut deny_set = BTreeSet::new();
        deny_set.insert("audit_logs".to_string());

        let visible = filter_leases_by_source_deny_set(
            leases,
            &rules_by_config,
            &default_source_types,
            &deny_set,
        );
        assert_eq!(visible.len(), 1, "only allowed default_source_type should remain");
        assert_eq!(visible[0].source_config_id, allowed_default_only);
    }

    #[test]
    fn d12_cloud_pull_leases_permission_gate_requires_source_configs_view() {
        use nanosiem_core::auth::api_key::ApiKeyInfo;
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;

        let jwt = |perms: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                exp: Utc::now().timestamp() + 60,
                iat: Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };
        let api_key = |perms: &[&str]| {
            AuthContext::from_api_key(&ApiKeyInfo {
                id: Uuid::now_v7(),
                name: "leases-test-key".to_string(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                user_id: Some(Uuid::now_v7()),
                agent_lane: false,
            })
        };

        assert!(ensure_permission(&jwt(&[]), permissions::SOURCE_CONFIGS_VIEW).is_err());
        assert!(ensure_permission(&api_key(&[]), permissions::SOURCE_CONFIGS_VIEW).is_err());
        assert!(
            ensure_permission(
                &jwt(&[permissions::SOURCE_CONFIGS_VIEW]),
                permissions::SOURCE_CONFIGS_VIEW
            )
            .is_ok()
        );
        assert!(
            ensure_permission(
                &api_key(&[permissions::SOURCE_CONFIGS_VIEW]),
                permissions::SOURCE_CONFIGS_VIEW
            )
            .is_ok()
        );
    }
}
