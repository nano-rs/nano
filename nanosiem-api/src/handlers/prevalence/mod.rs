// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prevalence Tracking API Handlers
//!
//! REST API endpoints for querying prevalence data for file hashes and domains.
//! Requirements: 4.1, 4.2, 4.3, 7.1, 7.2, 7.3, 9.1, 9.2, 9.3, 9.4
//!
//! Split into focused submodules by domain:
//! - `types` — request/response types and query parameters
//! - `lookups` — single artifact and bulk prevalence lookups
//! - `discovery` — rare, new, scatter, and query-based artifact exploration
//! - `export` — CSV/JSON export
//! - `settings` — prevalence configuration management

mod discovery;
#[cfg(test)]
mod query_artifacts_filter_tests;
mod export;
mod lookups;
mod settings;
mod types;

pub use discovery::*;
pub use export::*;
pub use lookups::*;
pub use settings::*;
pub use types::*;

use nanosiem_core::prevalence::{
    ArtifactDetailResponse, ArtifactExplorerResponse, ArtifactType, PrevalenceData,
    PrevalenceScatterData, TimeWindow,
};
use nanosiem_core::search::external_executor::GdprRedactor;

async fn load_gdpr_redactor_for_tenant(
    tenant_id: Option<&str>,
) -> Option<GdprRedactor> {
    use nanosiem_core::search::external_executor::{
        current_gdpr_tenant, global_gdpr_redaction_cache, normalize_gdpr_tenant_id,
        resolve_default_gdpr_tenant_id,
    };

    let caller_tenant = tenant_id
        .map(normalize_gdpr_tenant_id)
        .or_else(current_gdpr_tenant)
        .unwrap_or_else(resolve_default_gdpr_tenant_id);
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if tombstones.is_empty() {
        return None;
    }
    Some(GdprRedactor::new(&tombstones, cache.salt().as_deref()))
}

fn scrub_gdpr_string(value: &mut String, redactor: &GdprRedactor) {
    if let Some(masked) = redactor.mask(value) {
        *value = masked;
    }
}

fn scrub_gdpr_opt_string(value: &mut Option<String>, redactor: &GdprRedactor) {
    if let Some(s) = value.as_mut() {
        scrub_gdpr_string(s, redactor);
    }
}

/// Whether an item with this label stays. It goes only when the label certainly names an erased
/// subject. Otherwise the label is masked where it could.
fn keep_with_masked_label(label: &mut String, redactor: &GdprRedactor) -> bool {
    let keep = !redactor.names_subject(label);
    if keep {
        scrub_gdpr_string(label, redactor);
    }
    keep
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to a single [`PrevalenceData`].
///
/// When the artifact label itself matches an erasure rule, wipe all prevalence statistics
/// (`host_count`, `total_occurrences`, timestamps, rarity score) by replacing the record with an
/// empty redacted placeholder rather than leaking telemetry counts under a masked label.
pub(super) async fn redact_prevalence_data_for_tenant(
    data: &mut PrevalenceData,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    if !keep_with_masked_label(&mut data.artifact, &redactor) {
        *data = PrevalenceData::empty(
            nanosiem_core::search::external_executor::GDPR_REDACTED_PLACEHOLDER.to_string(),
            data.artifact_type,
        );
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to a list of [`PrevalenceData`],
/// dropping every row whose artifact label itself matches an active erasure tombstone.
pub(super) async fn redact_prevalence_data_list_for_tenant(
    items: &mut Vec<PrevalenceData>,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    items.retain_mut(|item| keep_with_masked_label(&mut item.artifact, &redactor));
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to [`ArtifactExplorerResponse`]
/// (including responses served from `explorer_page_cache`).
///
/// Any artifact row whose label itself matches an erasure rule is DROPPED completely and the
/// headline totals (`total`, `rare_count`, `new_count`, `high_risk_asset_count`, `has_more`) are
/// decremented accordingly. Surviving rows have their inline context fields scrubbed in place.
pub(super) async fn redact_explorer_response_for_tenant(
    resp: &mut ArtifactExplorerResponse,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    let cutoff_24h = chrono::Utc::now() - chrono::Duration::hours(24);
    let mut dropped_total = 0usize;
    let mut dropped_rare = 0usize;
    let mut dropped_new = 0usize;
    let mut dropped_high_risk = 0usize;

    resp.artifacts.retain_mut(|item| {
        if !keep_with_masked_label(&mut item.artifact, &redactor) {
            dropped_total += 1;
            let is_rare = item.is_rare || item.host_count < resp.rarity_threshold;
            if is_rare {
                dropped_rare += 1;
            }
            if item.first_seen >= cutoff_24h {
                dropped_new += 1;
            }
            if is_rare && item.last_seen >= cutoff_24h {
                dropped_high_risk += 1;
            }
            return false;
        }
        if let Some(ctx) = item.context.as_mut() {
            scrub_gdpr_opt_string(&mut ctx.top_file_name, &redactor);
            scrub_gdpr_opt_string(&mut ctx.top_process_name, &redactor);
            scrub_gdpr_opt_string(&mut ctx.top_command_line, &redactor);
            scrub_gdpr_opt_string(&mut ctx.country, &redactor);
            scrub_gdpr_opt_string(&mut ctx.asn, &redactor);
            scrub_gdpr_opt_string(&mut ctx.asn_org, &redactor);
            scrub_gdpr_opt_string(&mut ctx.top_source_type, &redactor);
        }
        true
    });

    if dropped_total > 0 {
        resp.total = resp.total.saturating_sub(dropped_total);
        resp.rare_count = resp.rare_count.saturating_sub(dropped_rare);
        resp.new_count = resp.new_count.saturating_sub(dropped_new);
        resp.high_risk_asset_count = resp.high_risk_asset_count.saturating_sub(dropped_high_risk);
        let offset = usize::try_from(resp.offset.max(0)).unwrap_or(0);
        let limit = usize::try_from(resp.limit.max(0)).unwrap_or(0);
        resp.has_more = resp.total > offset.saturating_add(limit);
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to [`ArtifactDetailResponse`].
///
/// When the artifact label itself matches an erasure rule, clear all drilldown arrays
/// (`top_hosts`, `top_users`, `source_types`, `processes`, `top_file_names`, `network`, `geo`,
/// `threat_intel`) so no host/user/activity metadata is returned for an erased subject.
/// When the artifact itself is not erased, drop any erased `top_hosts` / `top_users` rows and
/// scrub secondary strings in remaining fields.
pub(super) async fn redact_detail_response_for_tenant(
    resp: &mut ArtifactDetailResponse,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    if !keep_with_masked_label(&mut resp.artifact, &redactor) {
        resp.artifact =
            nanosiem_core::search::external_executor::GDPR_REDACTED_PLACEHOLDER.to_string();
        resp.top_hosts.clear();
        resp.top_users.clear();
        resp.source_types.clear();
        resp.processes.clear();
        resp.top_file_names.clear();
        resp.network.clear();
        resp.geo.clear();
        resp.threat_intel.clear();
        return;
    }
    resp.top_hosts
        .retain_mut(|h| keep_with_masked_label(&mut h.host, &redactor));
    resp.top_users
        .retain_mut(|u| keep_with_masked_label(&mut u.user, &redactor));
    for s in &mut resp.source_types {
        scrub_gdpr_string(&mut s.source_type, &redactor);
    }
    for p in &mut resp.processes {
        scrub_gdpr_string(&mut p.process_name, &redactor);
        scrub_gdpr_string(&mut p.command_line, &redactor);
    }
    for f in &mut resp.top_file_names {
        scrub_gdpr_string(&mut f.file_name, &redactor);
    }
    for n in &mut resp.network {
        scrub_gdpr_string(&mut n.protocol, &redactor);
    }
    for g in &mut resp.geo {
        scrub_gdpr_string(&mut g.country, &redactor);
        scrub_gdpr_string(&mut g.asn, &redactor);
    }
    for t in &mut resp.threat_intel {
        scrub_gdpr_string(&mut t.source, &redactor);
        scrub_gdpr_string(&mut t.verdict, &redactor);
        if let Some(details) = t.details.as_mut() {
            nanosiem_core::search::external_executor::redact_json(details, &redactor);
        }
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction across all 8 point arrays of
/// [`PrevalenceScatterData`], dropping any point whose artifact label matches an erasure rule.
pub(super) async fn redact_scatter_data_for_tenant(
    resp: &mut PrevalenceScatterData,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    for list in [
        &mut resp.hash_points,
        &mut resp.domain_points,
        &mut resp.ip_points,
        &mut resp.registered_domain_points,
        &mut resp.src_ip_points,
        &mut resp.web_src_ip_points,
        &mut resp.process_points,
        &mut resp.parent_child_points,
    ] {
        list.retain_mut(|pt| keep_with_masked_label(&mut pt.artifact, &redactor));
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction across all 8 point arrays of
/// [`QueryArtifactsResponse`], dropping any point whose artifact label matches an erasure rule.
pub(super) async fn redact_query_artifacts_response_for_tenant(
    resp: &mut QueryArtifactsResponse,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    for list in [
        &mut resp.hash_points,
        &mut resp.domain_points,
        &mut resp.ip_points,
        &mut resp.registered_domain_points,
        &mut resp.src_ip_points,
        &mut resp.web_src_ip_points,
        &mut resp.process_points,
        &mut resp.parent_child_points,
    ] {
        list.retain_mut(|pt| keep_with_masked_label(&mut pt.artifact, &redactor));
    }
}

/// One composition seam for every prevalence ARTIFACT read. `AuthContext` is
/// populated identically by JWT and API-key middleware.
///
/// NAN-2219: `ArtifactScope::from_scope` reads the scope's per-source RBAC half
/// and deliberately NOT the `audit:view` gate. The gate belongs to live rows —
/// the raw-logs drilldowns in `discovery.rs` still use
/// `effective_viewer_scope()` / `effective_source_deny_set()` for exactly that
/// reason. Folding it in here made every non-Admin `is_restricted()`, which
/// routed them onto the `*_prevalence_source_agg` tables that migration 170
/// shipped without a backfill; a miss there returns `PrevalenceData::empty`, so
/// every hash, domain and IP read back as `host_count: 0, is_rare: true,
/// first_seen: now` — prevalence inverted for every non-Admin, including on
/// tenants with no source scoping at all.
fn effective_artifact_scope(
    auth: &crate::middleware::AuthContext,
) -> nanosiem_core::auth::ArtifactScope {
    nanosiem_core::auth::ArtifactScope::from_scope(&auth.effective_viewer_scope())
}

/// Maximum artifacts per bulk request
const MAX_BULK_ARTIFACTS: usize = 100;

/// Maximum artifacts per export request
const MAX_EXPORT_ARTIFACTS: usize = 10_000;

/// Parse time window from query parameter
fn parse_time_window(window: Option<&str>) -> TimeWindow {
    window.and_then(TimeWindow::from_str).unwrap_or_default()
}

/// Parse artifact type from query parameter
fn parse_artifact_type(type_str: Option<&str>) -> Option<ArtifactType> {
    match type_str?.trim().to_ascii_lowercase().as_str() {
        "hash" | "hashes" | "file_hash" | "md5" | "hash_md5" => Some(ArtifactType::HashMd5),
        "sha256" | "hash_sha256" => Some(ArtifactType::HashSha256),
        "hash_unknown" => Some(ArtifactType::HashUnknown),
        "domain" | "domains" => Some(ArtifactType::Domain),
        "subdomain" => Some(ArtifactType::Subdomain),
        "registered_domain" | "registered_domains" | "etld" => {
            Some(ArtifactType::RegisteredDomain)
        }
        "ip" | "ips" | "ip_address" | "dst_ip" | "dest_ip" => Some(ArtifactType::IpAddress),
        "ip_private" | "ip_address_private" => Some(ArtifactType::IpAddressPrivate),
        "src_ip" | "src_ips" | "source_ip" => Some(ArtifactType::SrcIp),
        "web_src_ip" | "web_src_ips" | "web_ip" => Some(ArtifactType::WebSrcIp),
        "process" | "processes" | "process_name" => Some(ArtifactType::ProcessName),
        "parent_child" | "parent_child_process" => Some(ArtifactType::ParentChildProcess),
        _ => None,
    }
}

/// OpenAPI documentation for prevalence endpoints
pub struct PrevalenceApiDoc;

impl utoipa::OpenApi for PrevalenceApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(
            paths(
                get_hash_prevalence,
                get_domain_prevalence,
                get_bulk_prevalence,
                get_rare_artifacts,
                get_new_artifacts,
                get_artifact_explorer,
                get_artifact_detail,
                export_prevalence,
                get_scatter_data,
                get_query_artifacts,
                get_prevalence_settings,
                update_prevalence_settings,
            ),
            components(schemas(
                BulkPrevalenceRequest,
                QueryArtifactsRequest,
                QueryArtifactsResponse,
                ArtifactPoint,
                ScatterPlotRequest,
                ScatterArtifacts,
                PrevalenceResponse,
                BulkPrevalenceResponse,
                ArtifactListResponse,
                nanosiem_core::prevalence::ArtifactExplorerResponse,
                nanosiem_core::prevalence::ArtifactExplorerItem,
                nanosiem_core::prevalence::ArtifactDetailResponse,
                nanosiem_core::prevalence::ArtifactHostEntry,
                nanosiem_core::prevalence::ArtifactUserEntry,
                nanosiem_core::prevalence::ArtifactSourceEntry,
                nanosiem_core::prevalence::ArtifactProcessEntry,
                nanosiem_core::prevalence::ArtifactFileNameEntry,
                nanosiem_core::prevalence::ArtifactThreatIntelEntry,
                nanosiem_core::prevalence::ArtifactInlineContext,
                nanosiem_core::prevalence::ArtifactNetworkEntry,
                nanosiem_core::prevalence::ArtifactGeoEntry,
                nanosiem_core::prevalence::PrevalenceProductState,
                nanosiem_core::prevalence::PrevalenceCoverageState,
                PrevalenceSettingsResponse,
                UpdatePrevalenceSettingsRequest,
            )),
            tags(
                (name = "prevalence", description = "Prevalence tracking and analysis endpoints")
            )
        )]
        struct ApiDoc;

        ApiDoc::openapi()
    }
}

#[cfg(test)]
mod scope_tests {
    use super::effective_artifact_scope;
    use crate::middleware::AuthContext;
    use nanosiem_core::auth::api_key::ApiKeyInfo;
    use nanosiem_core::auth::permissions;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::{ScopeSet, TokenClaims};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    fn denied(values: &[&str]) -> ScopeSet {
        ScopeSet::from_denied(values.iter().map(|value| value.to_string()).collect())
    }

    fn session(permissions: &[&str], denied_sources: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: permissions.iter().map(|value| value.to_string()).collect(),
            exp: 0,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources = denied(denied_sources);
        auth
    }

    fn api_key(permissions: &[&str], denied_sources: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "prevalence-scope-probe".to_string(),
            permissions: permissions.iter().map(|value| value.to_string()).collect(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        auth.denied_sources = denied(denied_sources);
        auth
    }

    #[test]
    fn jwt_and_api_key_build_identical_prevalence_scope() {
        let permissions = [permissions::PREVALENCE_VIEW];
        let jwt = session(&permissions, &["secret_source"]);
        let key = api_key(&permissions, &["secret_source"]);

        assert_eq!(
            effective_artifact_scope(&jwt),
            effective_artifact_scope(&key)
        );
        let jwt_scope = effective_artifact_scope(&jwt);
        let values: BTreeSet<_> = jwt_scope
            .deny_bind_values()
            .iter()
            .map(String::as_str)
            .collect();
        // A genuinely source-scoped caller keeps its real per-source boundary
        // in the artifact scope.
        assert!(values.contains("secret_source"));
        // NAN-2219: the `audit:view` gate is NOT folded into the artifact
        // scope. It stays on the row-filter half, which the raw-logs
        // drilldowns in `discovery.rs` use.
        assert!(!values.contains("audit"));
        assert!(auth_row_filter_denies_audit(&jwt));
    }

    fn auth_row_filter_denies_audit(auth: &AuthContext) -> bool {
        auth.effective_viewer_scope().deny_set().contains("audit")
    }

    #[test]
    fn audit_view_and_no_source_denies_preserve_system_fast_path() {
        let auth = session(
            &[permissions::PREVALENCE_VIEW, permissions::AUDIT_VIEW],
            &[],
        );
        assert!(effective_artifact_scope(&auth).is_unrestricted());
    }

    /// NAN-2219 (the bug): an ordinary analyst on a tenant with an EMPTY
    /// `restricted_source_types` registry has no per-source boundary at all.
    /// They must NOT be artifact-restricted — that is what routed them onto the
    /// unbackfilled `*_prevalence_source_agg` tables and made every artifact
    /// read back as first-seen and rare.
    #[test]
    fn unscoped_analyst_without_audit_view_is_not_artifact_restricted() {
        for auth in [
            session(&[permissions::PREVALENCE_VIEW], &[]),
            api_key(&[permissions::PREVALENCE_VIEW], &[]),
        ] {
            assert!(
                effective_artifact_scope(&auth).is_unrestricted(),
                "an unscoped caller lacking audit:view must keep the unrestricted \
                 prevalence fast path (NAN-2219)"
            );
            // …while still being denied audit ROWS on the live-data paths.
            assert!(auth_row_filter_denies_audit(&auth));
        }
    }

    /// A tenant that genuinely restricts `audit` through the registry puts it in
    /// the caller's per-source RBAC scope, so it is denied in BOTH halves —
    /// NAN-2219 must not weaken that.
    #[test]
    fn registry_restricted_audit_is_denied_in_the_artifact_scope_too() {
        let auth = session(
            &[permissions::PREVALENCE_VIEW, permissions::AUDIT_VIEW],
            &["audit"],
        );
        let artifact_scope = effective_artifact_scope(&auth);
        let values: BTreeSet<_> = artifact_scope
            .deny_bind_values()
            .iter()
            .map(String::as_str)
            .collect();
        assert!(values.contains("audit"));
        assert!(auth_row_filter_denies_audit(&auth));
    }

    #[test]
    fn parse_artifact_type_covers_all_eight_prevalence_kinds_and_aliases() {
        use super::parse_artifact_type;
        use nanosiem_core::prevalence::ArtifactType;

        for alias in ["hash", "hashes", "file_hash", "md5", "sha256", "hash_sha256"] {
            assert!(parse_artifact_type(Some(alias)).unwrap().is_hash(), "{alias}");
        }
        for alias in ["domain", "domains", "subdomain"] {
            assert!(parse_artifact_type(Some(alias)).unwrap().is_domain(), "{alias}");
        }
        for alias in ["registered_domain", "registered_domains", "etld"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::RegisteredDomain),
                "{alias}"
            );
        }
        for alias in ["ip", "ips", "ip_address", "dst_ip", "dest_ip"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::IpAddress),
                "{alias}"
            );
        }
        for alias in ["src_ip", "src_ips", "source_ip"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::SrcIp),
                "{alias}"
            );
        }
        for alias in ["web_src_ip", "web_src_ips", "web_ip"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::WebSrcIp),
                "{alias}"
            );
        }
        for alias in ["process", "processes", "process_name"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::ProcessName),
                "{alias}"
            );
        }
        for alias in ["parent_child", "parent_child_process"] {
            assert_eq!(
                parse_artifact_type(Some(alias)),
                Some(ArtifactType::ParentChildProcess),
                "{alias}"
            );
        }
        assert_eq!(parse_artifact_type(Some("unknown_kind")), None);
        assert_eq!(parse_artifact_type(None), None);
    }

    /// NAN-6331: an artifact with an erased name inside a longer one keeps its numbers.
    #[tokio::test]
    async fn an_erased_name_does_not_wipe_other_artifacts() {
        use super::{redact_prevalence_data_for_tenant, redact_prevalence_data_list_for_tenant};
        use nanosiem_core::prevalence::{ArtifactType, PrevalenceData};
        use nanosiem_core::search::external_executor::{record_active_gdpr_tombstone, GdprTombstone};

        let tenant = format!("nan6331-prev-{}", Uuid::new_v4());
        record_active_gdpr_tombstone(GdprTombstone {
            tenant_id: tenant.clone(),
            subject_identifier: "web".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: Uuid::new_v4(),
        });
        let item = |label: &str| {
            let mut data = PrevalenceData::empty(label.to_string(), ArtifactType::Domain);
            data.total_occurrences = 7;
            data
        };
        let mut one = item("web-prod-01");
        redact_prevalence_data_for_tenant(&mut one, Some(&tenant)).await;
        assert_eq!((one.artifact.as_str(), one.total_occurrences), ("[REDACTED:GDPR]-prod-01", 7));
        let mut list = vec![item("web"), item("web-prod-01"), item("webhook.example")];
        redact_prevalence_data_list_for_tenant(&mut list, Some(&tenant)).await;
        let labels: Vec<&str> = list.iter().map(|item| item.artifact.as_str()).collect();
        assert_eq!(labels, ["[REDACTED:GDPR]-prod-01", "webhook.example"]);
    }

    #[tokio::test]
    async fn gdpr_read_time_redaction_scrubs_all_prevalence_responses_and_cached_explorer_pages() {
        use super::{
            ArtifactPoint, QueryArtifactsResponse, redact_detail_response_for_tenant,
            redact_explorer_response_for_tenant, redact_prevalence_data_for_tenant,
            redact_prevalence_data_list_for_tenant, redact_query_artifacts_response_for_tenant,
            redact_scatter_data_for_tenant,
        };
        use chrono::Utc;
        use nanosiem_core::prevalence::{
            ArtifactDetailResponse, ArtifactExplorerItem, ArtifactExplorerResponse,
            ArtifactHostEntry, ArtifactInlineContext, ArtifactProcessEntry,
            ArtifactThreatIntelEntry, ArtifactType, ArtifactUserEntry, PrevalenceData,
            PrevalenceScatterData, PrevalenceScatterPoint,
        };
        use nanosiem_core::search::external_executor::{
            GDPR_REDACTED_PLACEHOLDER, GdprTombstone, record_active_gdpr_tombstone,
        };

        let erased_tenant = format!("gdpr-prev-api-{}", Uuid::new_v4());
        let other_tenant = format!("gdpr-prev-other-{}", Uuid::new_v4());
        let erased_ip = "198.51.100.201";
        let erased_domain = "erased-subject.example.org";
        let erased_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let erased_user = "alice.erased@example.org";

        for (ident, subject_type) in [
            (erased_ip, "ip"),
            (erased_domain, "domain"),
            (erased_hash, "hash"),
            (erased_user, "email"),
        ] {
            record_active_gdpr_tombstone(GdprTombstone {
                tenant_id: erased_tenant.clone(),
                subject_identifier: ident.to_string(),
                subject_hash: None,
                subject_type: subject_type.to_string(),
                request_id: Uuid::new_v4(),
            });
        }

        let now = Utc::now();

        // 1. Simulate a cached Explorer page returned by `explorer_page_cache` before compaction.
        let cached_explorer = ArtifactExplorerResponse {
            artifacts: vec![
                ArtifactExplorerItem {
                    artifact: erased_ip.to_string(),
                    artifact_type: ArtifactType::WebSrcIp,
                    host_count: 1,
                    total_occurrences: 5,
                    first_seen: now,
                    last_seen: now,
                    is_rare: true,
                    prevalence_score: 1,
                    daily_counts: vec![5],
                    daily_start: "2026-12-13".to_string(),
                    context: Some(ArtifactInlineContext {
                        top_command_line: Some(format!("curl https://{erased_domain} -u {erased_user}")),
                        top_file_name: Some(format!("{erased_hash}.bin")),
                        ..Default::default()
                    }),
                },
                ArtifactExplorerItem {
                    artifact: "203.0.113.9".to_string(),
                    artifact_type: ArtifactType::SrcIp,
                    host_count: 10,
                    total_occurrences: 20,
                    first_seen: now,
                    last_seen: now,
                    is_rare: false,
                    prevalence_score: 10,
                    daily_counts: vec![20],
                    daily_start: "2026-12-13".to_string(),
                    context: Some(ArtifactInlineContext {
                        top_command_line: Some(format!("curl https://{erased_domain} -u {erased_user}")),
                        top_file_name: Some(format!("{erased_hash}.bin")),
                        ..Default::default()
                    }),
                },
            ],
            total: 2,
            limit: 50,
            offset: 0,
            has_more: false,
            rarity_threshold: 3,
            rare_count: 1,
            new_count: 2,
            high_risk_asset_count: 1,
            counts_approximate: false,
            product_state: None,
        };
        let mut explorer_erased = cached_explorer.clone();
        let mut explorer_other = cached_explorer;
        redact_explorer_response_for_tenant(&mut explorer_erased, Some(&erased_tenant)).await;
        redact_explorer_response_for_tenant(&mut explorer_other, Some(&other_tenant)).await;

        // Erased artifact row MUST be dropped completely and counts decremented!
        assert_eq!(explorer_erased.artifacts.len(), 1);
        assert_eq!(explorer_erased.total, 1);
        assert_eq!(explorer_erased.rare_count, 0);
        assert_eq!(explorer_erased.new_count, 1);
        assert_eq!(explorer_erased.high_risk_asset_count, 0);
        assert_eq!(explorer_erased.artifacts[0].artifact, "203.0.113.9");
        // Surviving item's secondary inline context fields MUST still be scrubbed!
        let cmd = explorer_erased.artifacts[0]
            .context
            .as_ref()
            .and_then(|c| c.top_command_line.as_deref())
            .unwrap();
        assert!(!cmd.contains(erased_domain), "domain leaked in explorer cmd: {cmd}");
        assert!(!cmd.contains(erased_user), "user leaked in explorer cmd: {cmd}");
        // Other tenant must remain untouched.
        assert_eq!(explorer_other.artifacts.len(), 2);
        assert_eq!(explorer_other.total, 2);
        assert_eq!(explorer_other.artifacts[0].artifact, erased_ip);

        // 2a. Detail response when the artifact ITSELF is erased: wipe ALL associated metadata!
        let mut detail_erased_subject = ArtifactDetailResponse {
            artifact: erased_ip.to_string(),
            artifact_type: ArtifactType::WebSrcIp,
            top_hosts: vec![ArtifactHostEntry {
                host: "wks-finance-01".to_string(),
                count: 3,
                last_seen: now,
            }],
            top_users: vec![ArtifactUserEntry {
                user: "bob".to_string(),
                count: 2,
            }],
            source_types: vec![],
            processes: vec![ArtifactProcessEntry {
                process_name: "curl".to_string(),
                command_line: format!("curl http://{erased_ip}/payload"),
                count: 2,
                is_wrapper: false,
            }],
            top_file_names: vec![],
            network: vec![],
            geo: vec![],
            threat_intel: vec![ArtifactThreatIntelEntry {
                source: "feed".to_string(),
                verdict: format!("seen on {erased_domain}"),
                score: Some(80.0),
                details: Some(serde_json::json!({ "indicator": erased_ip })),
            }],
        };
        redact_detail_response_for_tenant(&mut detail_erased_subject, Some(&erased_tenant)).await;
        assert_eq!(detail_erased_subject.artifact, GDPR_REDACTED_PLACEHOLDER);
        assert!(detail_erased_subject.top_hosts.is_empty());
        assert!(detail_erased_subject.top_users.is_empty());
        assert!(detail_erased_subject.processes.is_empty());
        assert!(detail_erased_subject.threat_intel.is_empty());

        // 2b. Detail response for a non-erased artifact: DROP erased top_hosts/top_users and scrub secondary fields!
        let mut detail_safe_subject = ArtifactDetailResponse {
            artifact: "203.0.113.9".to_string(),
            artifact_type: ArtifactType::SrcIp,
            top_hosts: vec![
                ArtifactHostEntry {
                    host: erased_domain.to_string(),
                    count: 3,
                    last_seen: now,
                },
                ArtifactHostEntry {
                    host: "safe-host.local".to_string(),
                    count: 5,
                    last_seen: now,
                },
            ],
            top_users: vec![
                ArtifactUserEntry {
                    user: erased_user.to_string(),
                    count: 2,
                },
                ArtifactUserEntry {
                    user: "bob".to_string(),
                    count: 7,
                },
            ],
            source_types: vec![],
            processes: vec![ArtifactProcessEntry {
                process_name: "curl".to_string(),
                command_line: format!("curl http://{erased_ip}/payload"),
                count: 2,
                is_wrapper: false,
            }],
            top_file_names: vec![],
            network: vec![],
            geo: vec![],
            threat_intel: vec![ArtifactThreatIntelEntry {
                source: "feed".to_string(),
                verdict: format!("seen on {erased_domain}"),
                score: Some(80.0),
                details: Some(serde_json::json!({ "indicator": erased_ip })),
            }],
        };
        redact_detail_response_for_tenant(&mut detail_safe_subject, Some(&erased_tenant)).await;
        assert_eq!(detail_safe_subject.artifact, "203.0.113.9");
        assert_eq!(detail_safe_subject.top_hosts.len(), 1);
        assert_eq!(detail_safe_subject.top_hosts[0].host, "safe-host.local");
        assert_eq!(detail_safe_subject.top_users.len(), 1);
        assert_eq!(detail_safe_subject.top_users[0].user, "bob");
        assert!(!detail_safe_subject.processes[0].command_line.contains(erased_ip));
        assert!(!detail_safe_subject.threat_intel[0].verdict.contains(erased_domain));
        assert_eq!(
            detail_safe_subject.threat_intel[0].details.as_ref().unwrap()["indicator"],
            GDPR_REDACTED_PLACEHOLDER
        );

        // 3. Scatter data across all 8 arrays drops erased points completely.
        let mk_pt = |artifact: &str, artifact_type: ArtifactType| PrevalenceScatterPoint {
            artifact: artifact.to_string(),
            artifact_type,
            host_count: Some(1),
            first_seen: now,
            last_seen: now,
            total_occurrences: 1,
            is_rare: true,
            prevalence_score: 1,
        };
        let mut scatter = PrevalenceScatterData {
            hash_points: vec![mk_pt(erased_hash, ArtifactType::HashMd5)],
            domain_points: vec![mk_pt(erased_domain, ArtifactType::Domain)],
            ip_points: vec![mk_pt(erased_ip, ArtifactType::IpAddress)],
            registered_domain_points: vec![mk_pt(erased_domain, ArtifactType::RegisteredDomain)],
            src_ip_points: vec![mk_pt(erased_ip, ArtifactType::SrcIp)],
            web_src_ip_points: vec![mk_pt(erased_ip, ArtifactType::WebSrcIp)],
            process_points: vec![mk_pt("powershell.exe", ArtifactType::ProcessName)],
            parent_child_points: vec![mk_pt(
                "winword.exe->powershell.exe",
                ArtifactType::ParentChildProcess,
            )],
            rarity_threshold: 3,
            product_state: None,
        };
        redact_scatter_data_for_tenant(&mut scatter, Some(&erased_tenant)).await;
        assert!(scatter.hash_points.is_empty());
        assert!(scatter.domain_points.is_empty());
        assert!(scatter.ip_points.is_empty());
        assert!(scatter.registered_domain_points.is_empty());
        assert!(scatter.src_ip_points.is_empty());
        assert!(scatter.web_src_ip_points.is_empty());
        assert_eq!(scatter.process_points.len(), 1);
        assert_eq!(scatter.process_points[0].artifact, "powershell.exe");

        // 4. QueryArtifactsResponse across all 8 arrays drops erased points completely.
        let mk_ap = |artifact: &str| ArtifactPoint {
            artifact: artifact.to_string(),
            host_count: Some(1),
            first_seen: now.to_rfc3339(),
            last_seen: now.to_rfc3339(),
            total_occurrences: 1,
            is_rare: true,
            prevalence_score: 1,
        };
        let mut qa = QueryArtifactsResponse {
            hash_points: vec![mk_ap(erased_hash)],
            domain_points: vec![mk_ap(erased_domain)],
            ip_points: vec![mk_ap(erased_ip)],
            registered_domain_points: vec![mk_ap(erased_domain)],
            src_ip_points: vec![mk_ap(erased_ip)],
            web_src_ip_points: vec![mk_ap(erased_ip)],
            process_points: vec![mk_ap("cmd.exe")],
            parent_child_points: vec![mk_ap("winword.exe->cmd.exe")],
            rarity_threshold: 3,
            artifacts_truncated: false,
            product_state: None,
        };
        redact_query_artifacts_response_for_tenant(&mut qa, Some(&erased_tenant)).await;
        assert!(qa.hash_points.is_empty());
        assert!(qa.domain_points.is_empty());
        assert!(qa.ip_points.is_empty());
        assert!(qa.registered_domain_points.is_empty());
        assert!(qa.src_ip_points.is_empty());
        assert!(qa.web_src_ip_points.is_empty());
        assert_eq!(qa.process_points.len(), 1);
        assert_eq!(qa.process_points[0].artifact, "cmd.exe");

        // 5. Single & list PrevalenceData (lookups, rare, new, export).
        let mut single = PrevalenceData {
            artifact: erased_hash.to_string(),
            artifact_type: ArtifactType::HashMd5,
            host_count: Some(42),
            total_occurrences: 999,
            first_seen: now - chrono::Duration::days(5),
            last_seen: now,
            is_rare: false,
            prevalence_score: 42,
        };
        redact_prevalence_data_for_tenant(&mut single, Some(&erased_tenant)).await;
        assert_eq!(single.artifact, GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(single.host_count, Some(0));
        assert_eq!(single.total_occurrences, 0);
        assert_eq!(single.prevalence_score, 0);

        let mut list = vec![
            PrevalenceData::empty(erased_ip.to_string(), ArtifactType::WebSrcIp),
            PrevalenceData::empty("safe.example.net".to_string(), ArtifactType::Domain),
        ];
        redact_prevalence_data_list_for_tenant(&mut list, Some(&erased_tenant)).await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].artifact, "safe.example.net");
    }
}
