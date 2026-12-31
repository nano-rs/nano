// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity resolution endpoint: resolve IP → hostname/user/context
//!
//! Lightweight GET endpoint that resolves an IP address to its most recent
//! identity observation from the `identity_observations` ClickHouse table,
//! enriched with user registry data via `dictGetOrDefault`.

use axum::{Json, extract::State};
use nanosiem_core::auth::permissions;
use nanosiem_core::search::service::{bind_source_scope, source_scope_bound_predicate};
use serde::{Deserialize, Serialize};

use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError};

/// Query parameters for identity resolution
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct IdentityResolveParams {
    /// IP address to resolve
    pub ip: String,
    /// Optional timestamp (ISO8601) for temporal context. Defaults to now.
    pub timestamp: Option<String>,
}

/// Candidate host/user binding observed on the queried IP inside the `[-20m, +20m]`
/// non-DHCP reassignment confidence window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct IdentityCandidateDto {
    /// Candidate hostname (GDPR-redacted at read time when applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Candidate username (GDPR-redacted at read time when applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Raw telemetry source type that produced the candidate observation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Classified identity provenance (`dhcp`, `fdr_aidmaster`, `edr_observed`, `auth_observed`,
    /// `network_observed`, `static_asset`)
    pub identity_source: String,
    /// Priority tier (`100` static asset, `90` DHCP, `85` EDR/FDR, `75` auth, `65` network)
    pub priority: u8,
    /// Interval start (epoch milliseconds)
    pub valid_from_ms: i64,
    /// Interval end (epoch milliseconds)
    pub valid_to_ms: i64,
    /// Distance in seconds between the queried timestamp and this candidate interval
    pub gap_secs: i64,
}

impl From<nano_spool::storage::entity_directory::IdentityCandidate> for IdentityCandidateDto {
    fn from(c: nano_spool::storage::entity_directory::IdentityCandidate) -> Self {
        Self {
            hostname: c.hostname,
            user: c.user,
            source: c.source,
            identity_source: c.identity_source,
            priority: c.priority,
            valid_from_ms: c.valid_from_ms,
            valid_to_ms: c.valid_to_ms,
            gap_secs: c.gap_secs,
        }
    }
}

/// Response from identity resolution
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IdentityResolveResponse {
    /// The queried IP address
    pub ip: String,
    /// Resolved hostname
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Resolved user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Confidence level: high, medium, low, ambiguous, stale, none
    pub confidence: String,
    /// When the identity observation was recorded
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    /// Log source type the observation was derived from (the `metadata.log_source`
    /// of the event that carried the `src_endpoint.ip`↔`device.hostname` pairing, e.g.
    /// `windows_event_log`, `sysmon`, `crowdstrike_fdr_aidmaster`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Classified identity provenance (`dhcp`, `fdr_aidmaster`, `edr_observed`, `auth_observed`,
    /// `network_observed`, `static_asset`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<String>,
    /// Confidence level computed by the entity directory reassignment guard
    /// (`high`, `medium`, `low`, `ambiguous`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_confidence: Option<String>,
    /// `true` when >=2 distinct non-DHCP hosts were observed on this IP inside `[-20m, +20m]`
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reassignment_suspected: bool,
    /// Gap in seconds between the queried timestamp and the winning identity interval
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_gap_secs: Option<i64>,
    /// Deduplicated candidate hosts observed on this IP inside `[-20m, +20m]`
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub identity_candidates: Vec<IdentityCandidateDto>,
    /// Fully qualified domain name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// Display name from user registry
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Department from user registry
    #[serde(skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    /// Email from user registry
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Job title from user registry
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to an identity resolution response.
async fn redact_identity_response(
    resp: &mut IdentityResolveResponse,
    tenant_id: Option<&str>,
) {
    let Some((_caller_tenant, tombstones, salt)) =
        crate::load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    redact_identity_response_with_tombstones(resp, &tombstones, salt.as_deref());
}

fn redact_identity_response_with_tombstones(
    resp: &mut IdentityResolveResponse,
    tombstones: &[nanosiem_core::search::external_executor::GdprTombstone],
    salt: Option<&str>,
) {
    if tombstones.is_empty() {
        return;
    }
    let redactor = nanosiem_core::search::external_executor::GdprRedactor::new(tombstones, salt);
    let matches_tombstone = |val: &str| redactor.names_subject(val);
    // Fable R1 P2-10a: If ANY identity attribute (`ip`, `hostname`, `user`, `fqdn`,
    // `display_name`, `email`, `department`, `title`) OR ANY candidate (`hostname`, `user`)
    // matches an active GDPR Art. 17 tombstone, drop the ENTIRE profile, candidates, and
    // binding so secondary profile attributes (`display_name`, `email`, `department`, `title`)
    // of an erased subject can NEVER be returned.
    let any_erased = matches_tombstone(&resp.ip)
        || resp.hostname.as_deref().is_some_and(matches_tombstone)
        || resp.user.as_deref().is_some_and(matches_tombstone)
        || resp.fqdn.as_deref().is_some_and(matches_tombstone)
        || resp.display_name.as_deref().is_some_and(matches_tombstone)
        || resp.email.as_deref().is_some_and(matches_tombstone)
        || resp.department.as_deref().is_some_and(matches_tombstone)
        || resp.title.as_deref().is_some_and(matches_tombstone)
        || resp.identity_candidates.iter().any(|cand| {
            cand.hostname.as_deref().is_some_and(matches_tombstone)
                || cand.user.as_deref().is_some_and(matches_tombstone)
        });

    if any_erased {
        resp.hostname = None;
        resp.user = None;
        resp.confidence = "none".to_string();
        resp.observed_at = None;
        resp.source = None;
        resp.identity_source = None;
        resp.identity_confidence = None;
        resp.reassignment_suspected = false;
        resp.identity_gap_secs = None;
        resp.identity_candidates.clear();
        resp.fqdn = None;
        resp.display_name = None;
        resp.department = None;
        resp.email = None;
        resp.title = None;
    }
    // A longer name with an erased one in it keeps its profile, but the name is masked.
    let mask = |val: &mut String| {
        if let Some(masked) = redactor.mask(val) {
            *val = masked;
        }
    };
    mask(&mut resp.ip);
    for val in [
        &mut resp.hostname,
        &mut resp.user,
        &mut resp.fqdn,
        &mut resp.display_name,
        &mut resp.email,
        &mut resp.department,
        &mut resp.title,
    ] {
        val.iter_mut().for_each(mask);
    }
    for candidate in &mut resp.identity_candidates {
        candidate.hostname.iter_mut().for_each(mask);
        candidate.user.iter_mut().for_each(mask);
    }
}

/// Resolve an IP address to identity context
///
/// GET /api/identity/resolve?ip=10.0.1.42&timestamp=2024-01-15T12:00:00Z
///
/// Returns the most recent, highest-priority identity observation for the given IP,
/// enriched with user registry metadata (display name, department, email, title).
#[utoipa::path(
    get,
    path = "/api/identity/resolve",
    tag = "identity",
    params(IdentityResolveParams),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Identity resolution result", body = IdentityResolveResponse),
        (status = 400, description = "Invalid IP address", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing enrichments:view permission", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn resolve_identity(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    axum::extract::Query(params): axum::extract::Query<IdentityResolveParams>,
) -> Result<Json<IdentityResolveResponse>, SearchError> {
    // NAN-1801: identity resolution exposes hostname/user/email/department/title
    // for arbitrary IPs — gate it like its nanosiem-api twin (enrichments:view),
    // not bearer-only.
    if !auth.claims.has_permission(permissions::ENRICHMENTS_VIEW) {
        return Err(SearchError::Forbidden(format!(
            "Missing permission: {}",
            permissions::ENRICHMENTS_VIEW
        )));
    }

    // Validate IP address (prevent injection — only valid IPs pass through)
    let ip = params.ip.trim().to_string();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(SearchError::BadRequest(format!(
            "Invalid IP address: {}",
            ip
        )));
    }

    // Parse timestamp or default to now
    let (reference_dt, reference_time) = if let Some(ref ts) = params.timestamp {
        // Validate ISO8601 timestamp
        let parsed = chrono::DateTime::parse_from_rfc3339(ts).map_err(|_| {
            SearchError::BadRequest(format!("Invalid timestamp: {}", ts))
        })?;
        (
            parsed.with_timezone(&chrono::Utc),
            format!("toDateTime64('{}', 3, 'UTC')", ts),
        )
    } else {
        (chrono::Utc::now(), "now64(3)".to_string())
    };

    // NAN-1801: fold the viewer's source-scope deny-set into the query.
    let scope = crate::handlers::search::effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();

    // NAN-6084: native `nano_ocsf` identity resolution over nanostore OCSF segments
    // (+ optional best-effort PG `user_registry` enrichment).
    if let Some(ref nano) = state.nano_ocsf {
        if let Some(obs) = nano
            .resolve_identity_ip_for_tenant(&ip, reference_dt, &scope, caller_tenant.as_deref())
            .await?
        {
            let age_seconds = (reference_dt - obs.observed_at).num_seconds().max(0);
            // Preserve EntityDirectorySnapshot's non-DHCP confidence guard ("ambiguous" / "low" /
            // gap-capped "medium") — NEVER overwrite it upward with naive age-only logic.
            let confidence = obs
                .identity_confidence
                .clone()
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| {
                    match age_seconds {
                        s if s < 3600 => "high",
                        s if s < 14400 => "medium",
                        s if s < 86400 => "low",
                        _ => "stale",
                    }
                    .to_string()
                });
            // Fable R1 P2-12: Use the tenant-correct `obs.*` profile fields already resolved by
            // `resolve_identity_ip_for_tenant`, and only fall back to tenant-scoped
            // `enrich_user_registry_metadata_for_tenant` when missing (never `"default"`).
            let (fallback_dn, fallback_dept, fallback_email, fallback_title) =
                if obs.display_name.is_none()
                    || obs.department.is_none()
                    || obs.email.is_none()
                    || obs.title.is_none()
                {
                    match obs.user.as_deref() {
                        Some(u) => {
                            nano.enrich_user_registry_metadata_for_tenant(
                                u,
                                caller_tenant.as_deref(),
                            )
                            .await
                        }
                        None => (None, None, None, None),
                    }
                } else {
                    (None, None, None, None)
                };
            let display_name = obs.display_name.or(fallback_dn);
            let department = obs.department.or(fallback_dept);
            let email = obs.email.or(fallback_email);
            let title = obs.title.or(fallback_title);
            let fqdn = obs
                .hostname
                .as_deref()
                .filter(|h| h.contains('.'))
                .map(str::to_string);
            let identity_candidates: Vec<IdentityCandidateDto> = obs
                .identity_candidates
                .into_iter()
                .map(IdentityCandidateDto::from)
                .collect();
            let mut resp = IdentityResolveResponse {
                ip,
                hostname: obs.hostname,
                user: obs.user,
                confidence: confidence.clone(),
                observed_at: Some(obs.observed_at.to_rfc3339()),
                source: obs.source,
                identity_source: obs.identity_source,
                identity_confidence: obs.identity_confidence.or(Some(confidence)),
                reassignment_suspected: obs.reassignment_suspected,
                identity_gap_secs: obs.identity_gap_secs,
                identity_candidates,
                fqdn,
                display_name,
                department,
                email,
                title,
            };
            redact_identity_response(&mut resp, caller_tenant.as_deref()).await;
            return Ok(Json(resp));
        }
        let mut resp = IdentityResolveResponse {
            ip,
            hostname: None,
            user: None,
            confidence: "none".to_string(),
            observed_at: None,
            source: None,
            identity_source: None,
            identity_confidence: None,
            reassignment_suspected: false,
            identity_gap_secs: None,
            identity_candidates: Vec::new(),
            fqdn: None,
            display_name: None,
            department: None,
            email: None,
            title: None,
        };
        redact_identity_response(&mut resp, caller_tenant.as_deref()).await;
        return Ok(Json(resp));
    }
    // NAN-5793: bound — the query below binds `scope.deny_set()`.
    let scope_predicate = source_scope_bound_predicate("source", scope.deny_set())
        .map(|pred| format!("\n    AND ({pred})"))
        .unwrap_or_default();

    // Query identity_observations for the most recent highest-priority observation.
    // IP is validated above as a valid IP address so it is safe to interpolate.
    let identity_table = state.dual_pool.table_names().read("identity_observations");
    let sql = format!(
        r#"SELECT
    ip,
    hostname,
    fqdn,
    user,
    source,
    source_priority,
    observed_at,
    dateDiff('second', observed_at, {reference_time}) AS age_seconds,
    dictGetOrDefault('nanosiem.user_registry_dict', 'display_name', lower(user), '') AS display_name,
    dictGetOrDefault('nanosiem.user_registry_dict', 'department', lower(user), '') AS department,
    dictGetOrDefault('nanosiem.user_registry_dict', 'email', lower(user), '') AS email,
    dictGetOrDefault('nanosiem.user_registry_dict', 'title', lower(user), '') AS title
FROM {identity_table}
PREWHERE ip = '{ip}'
    AND observed_at <= {reference_time}{scope_predicate}
ORDER BY source_priority DESC, observed_at DESC
LIMIT 1"#,
        identity_table = identity_table,
        ip = ip,
        reference_time = reference_time,
        scope_predicate = scope_predicate,
    );

    let ch_client = state.dual_pool.clickhouse();
    let mut cursor = bind_source_scope(ch_client.query(&sql), scope.deny_set())
        .fetch_bytes("JSONEachRow")
        .map_err(|e| {
            tracing::error!(error = %e, ip = %ip, "Identity resolution ClickHouse query error");
            SearchError::InternalError("Failed to query identity data".to_string())
        })?;

    let mut response_bytes = Vec::new();
    // NAN-1429 sweep: propagate a mid-stream ClickHouse error instead of
    // treating it as EOF — the old loop silently degraded a failed lookup
    // into a "no identity found" 200 response.
    loop {
        match cursor.next().await {
            Ok(Some(chunk)) => response_bytes.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(e) => {
                tracing::error!(error = %e, ip = %ip, "Identity resolution query failed mid-stream");
                return Err(SearchError::InternalError(
                    "Failed to query identity data".to_string(),
                ));
            }
        }
    }

    let response_str = String::from_utf8(response_bytes).map_err(|e| {
        SearchError::InternalError(format!("Invalid UTF-8 in identity response: {}", e))
    })?;

    // Parse the first (and only) JSON line
    if let Some(line) = response_str.lines().next() {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
            let age_seconds = json
                .get("age_seconds")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<i64>().ok())
                .or_else(|| json.get("age_seconds").and_then(|v| v.as_i64()))
                .unwrap_or(i64::MAX);

            let confidence = match age_seconds {
                s if s < 3600 => "high",
                s if s < 14400 => "medium",
                s if s < 86400 => "low",
                _ => "stale",
            };

            let opt_str = |key: &str| -> Option<String> {
                json.get(key)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
            };

            let mut resp = IdentityResolveResponse {
                ip: ip.clone(),
                hostname: opt_str("hostname"),
                user: opt_str("user"),
                confidence: confidence.to_string(),
                observed_at: opt_str("observed_at"),
                source: opt_str("source"),
                identity_source: None,
                identity_confidence: None,
                reassignment_suspected: false,
                identity_gap_secs: None,
                identity_candidates: Vec::new(),
                fqdn: opt_str("fqdn"),
                display_name: opt_str("display_name"),
                department: opt_str("department"),
                email: opt_str("email"),
                title: opt_str("title"),
            };
            redact_identity_response(&mut resp, caller_tenant.as_deref()).await;
            return Ok(Json(resp));
        }
    }

    // No observation found
    let mut resp = IdentityResolveResponse {
        ip,
        hostname: None,
        user: None,
        confidence: "none".to_string(),
        observed_at: None,
        source: None,
        identity_source: None,
        identity_confidence: None,
        reassignment_suspected: false,
        identity_gap_secs: None,
        identity_candidates: Vec::new(),
        fqdn: None,
        display_name: None,
        department: None,
        email: None,
        title: None,
    };
    redact_identity_response(&mut resp, caller_tenant.as_deref()).await;
    Ok(Json(resp))
}

// ============================================================================
// OpenAPI Sub-Doc
// ============================================================================

use utoipa::OpenApi;

/// OpenAPI sub-document for identity resolution endpoints
#[derive(OpenApi)]
#[openapi(
    paths(resolve_identity),
    components(schemas(IdentityResolveResponse, IdentityCandidateDto))
)]
pub struct IdentityApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_response_redacts_candidate_hostnames_and_users() {
        let mut resp = IdentityResolveResponse {
            ip: "10.50.1.77".to_string(),
            hostname: Some("erased-laptop".to_string()),
            user: Some("erased.user".to_string()),
            confidence: "ambiguous".to_string(),
            observed_at: Some("2026-12-14T12:00:00Z".to_string()),
            source: Some("crowdstrike_fdr_aidmaster".to_string()),
            identity_source: Some("fdr_aidmaster".to_string()),
            identity_confidence: Some("ambiguous".to_string()),
            reassignment_suspected: true,
            identity_gap_secs: Some(600),
            identity_candidates: vec![
                IdentityCandidateDto {
                    hostname: Some("erased-laptop".to_string()),
                    user: Some("erased.user".to_string()),
                    source: Some("crowdstrike_fdr_aidmaster".to_string()),
                    identity_source: "fdr_aidmaster".to_string(),
                    priority: 85,
                    valid_from_ms: 1_770_000_000_000,
                    valid_to_ms: 1_770_000_000_000,
                    gap_secs: 600,
                },
                IdentityCandidateDto {
                    hostname: Some("other-laptop".to_string()),
                    user: Some("bob".to_string()),
                    source: Some("crowdstrike_fdr_aidmaster".to_string()),
                    identity_source: "fdr_aidmaster".to_string(),
                    priority: 85,
                    valid_from_ms: 1_770_001_080_000,
                    valid_to_ms: 1_770_001_080_000,
                    gap_secs: 480,
                },
            ],
            fqdn: Some("erased-laptop.corp.local".to_string()),
            display_name: Some("Alice Erased".to_string()),
            department: Some("Executive".to_string()),
            email: Some("alice.hidden@corp.local".to_string()),
            title: Some("CFO".to_string()),
        };

        let tombstones = vec![
            nanosiem_core::search::external_executor::GdprTombstone {
                tenant_id: "default".to_string(),
                subject_identifier: "erased-laptop".to_string(),
                subject_hash: None,
                subject_type: "hostname".to_string(),
                request_id: uuid::Uuid::nil(),
            },
            nanosiem_core::search::external_executor::GdprTombstone {
                tenant_id: "default".to_string(),
                subject_identifier: "erased.user".to_string(),
                subject_hash: None,
                subject_type: "username".to_string(),
                request_id: uuid::Uuid::nil(),
            },
        ];
        redact_identity_response_with_tombstones(&mut resp, &tombstones, None);

        // P2-10a: entire profile, binding, and candidates must be dropped when ANY field or
        // candidate matches a GDPR tombstone (never leaking email/display_name/department/title).
        assert_eq!(resp.confidence, "none");
        assert!(resp.hostname.is_none());
        assert!(resp.user.is_none());
        assert!(resp.fqdn.is_none());
        assert!(resp.display_name.is_none());
        assert!(resp.department.is_none());
        assert!(resp.email.is_none());
        assert!(resp.title.is_none());
        assert!(resp.observed_at.is_none());
        assert!(resp.source.is_none());
        assert!(resp.identity_source.is_none());
        assert!(resp.identity_confidence.is_none());
        assert!(!resp.reassignment_suspected);
        assert!(resp.identity_gap_secs.is_none());
        assert!(resp.identity_candidates.is_empty());
    }

    #[test]
    fn fable_p2_10_tombstone_on_candidate_only_drops_entire_profile_and_candidates() {
        let mut resp = IdentityResolveResponse {
            ip: "10.50.1.88".to_string(),
            hostname: Some("clean-host".to_string()),
            user: Some("clean.user".to_string()),
            confidence: "ambiguous".to_string(),
            observed_at: Some("2026-12-14T12:00:00Z".to_string()),
            source: Some("crowdstrike_fdr_aidmaster".to_string()),
            identity_source: Some("fdr_aidmaster".to_string()),
            identity_confidence: Some("ambiguous".to_string()),
            reassignment_suspected: true,
            identity_gap_secs: Some(120),
            identity_candidates: vec![IdentityCandidateDto {
                hostname: Some("erased-host".to_string()),
                user: Some("someone".to_string()),
                source: Some("dhcp".to_string()),
                identity_source: "dhcp".to_string(),
                priority: 90,
                valid_from_ms: 1_770_000_000_000,
                valid_to_ms: 1_770_000_000_000,
                gap_secs: 60,
            }],
            fqdn: None,
            display_name: Some("Clean User".to_string()),
            department: Some("Ops".to_string()),
            email: Some("clean@corp.local".to_string()),
            title: Some("Engineer".to_string()),
        };
        let tombstones = vec![nanosiem_core::search::external_executor::GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "erased-host".to_string(),
            subject_hash: None,
            subject_type: "hostname".to_string(),
            request_id: uuid::Uuid::nil(),
        }];
        // NAN-6331: a longer name with an erased one in it keeps its profile, with the name masked.
        let mut other = vec![tombstones[0].clone()];
        other[0].subject_identifier = "clean".to_string();
        resp.display_name = None;
        redact_identity_response_with_tombstones(&mut resp, &other, None);
        assert_eq!(resp.title.as_deref(), Some("Engineer"));
        assert_eq!(resp.user.as_deref(), Some("[REDACTED:GDPR].user"));
        assert_eq!(resp.identity_candidates.len(), 1);

        redact_identity_response_with_tombstones(&mut resp, &tombstones, None);
        assert_eq!(resp.confidence, "none");
        assert!(resp.hostname.is_none());
        assert!(resp.display_name.is_none());
        assert!(resp.email.is_none());
        assert!(resp.identity_candidates.is_empty());
    }
}
