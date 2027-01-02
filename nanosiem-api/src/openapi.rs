// SPDX-License-Identifier: AGPL-3.0-or-later

//! OpenAPI/Swagger documentation for the NanoSIEM API
//!
//! Provides a complete OpenAPI 3.1 spec served via Swagger UI.
//! All handler annotations are composed here via programmatic merging of sub-docs.

use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::error::{ErrorDetail, ErrorResponse};
use crate::handlers;

/// Root OpenAPI document for the NanoSIEM API.
///
/// Defines only the top-level info, tags, security, and shared schemas.
/// Handler sub-docs are merged programmatically in [`build_openapi`].
#[derive(OpenApi)]
#[openapi(
    info(
        title = "NanoSIEM API",
        description = "REST API for NanoSIEM - a lightweight Security Information and Event Management system.\n\nAuthenticate using either:\n- **Bearer JWT** via the Authorization header\n- **API Key** via the X-API-Key header",
        version = "0.1.0",
        license(name = "MIT"),
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "health", description = "Health check endpoints"),
        (name = "setup", description = "First-run system setup"),
        (name = "auth", description = "Authentication (login, logout, token refresh, password reset)"),
        (name = "mfa", description = "Multi-factor authentication (TOTP enrollment, verification, management)"),
        (name = "users", description = "User management"),
        (name = "groups", description = "Group management"),
        (name = "roles", description = "Role and permission management"),
        (name = "api_keys", description = "API key management"),
        (name = "sessions", description = "Session management"),
        (name = "audit", description = "Audit log viewing and export"),
        (name = "airgap", description = "Air-gapped offline bundle import (signed parsers / IP & IOC enrichment / license)"),
        (name = "oidc", description = "OIDC provider configuration and authentication"),
        (name = "search", description = "Search queries, saved searches, field stats, and asset events (served by the search microservice on port 3002)"),
        (name = "search_history", description = "Per-user search history"),
        (name = "fields", description = "Field metadata and UDM schema"),
        (name = "detections", description = "Detection rule lifecycle (create, test, promote, trigger)"),
        (name = "alerts", description = "Alert management and triage"),
        (name = "cases", description = "Case management, wall entries, and alert correlation"),
        (name = "incidents", description = "Incident management (groups related cases into campaigns)"),
        (name = "entities", description = "Entity context (risk, alerts, cases for a given entity)"),
        (name = "enrichment", description = "IP/IOC enrichment sources (IPInfo, ThreatFox, TOR)"),
        (name = "identity", description = "Identity provider sync (Entra ID, Google Workspace, AD) and user directory"),
        (name = "agent_enrichment", description = "AI-powered threat intelligence provider settings"),
        (name = "custom_enrichment", description = "User-defined TypeScript enrichments"),
        (name = "prevalence", description = "Artifact prevalence tracking and analysis"),
        (name = "baselines", description = "Continuous OCSF baselining, correlated anomaly episodes, and entity/route baselines (nano/spool only)"),
        (name = "calibration", description = "Per-stratum shadow quantile calibration for live bake-in detection rules and custom baselines"),
        (name = "risk", description = "Entity risk scoring and analytics"),
        (name = "mitre", description = "MITRE ATT&CK framework data and coverage"),
        (name = "log_sources", description = "Log source configuration, VRL validation, and deployment"),
        (name = "source_configs", description = "Source infrastructure configuration and routing rules"),
        (name = "source_scopes", description = "Per-source RBAC scope registry (restricted source_types) and group grants"),
        (name = "credentials", description = "Cloud credential management"),
        (name = "vector_native", description = "Vector native (:6000) mutual-TLS client certificate lifecycle"),
        (name = "dashboards", description = "Dashboard CRUD, panel queries, import/export"),
        (name = "artifacts", description = "Shared artifact-analysis store (specimen reports: verdict, deobfuscation, IOCs, MITRE)"),
        (name = "notebooks", description = "Investigation notebooks, entries, sharing, and tabs"),
        (name = "tuning", description = "Detection rule tuning (baselines, proposals, versions)"),
        (name = "melod", description = "meloD AI assistant (chat, parser, query, detection, dashboard generation)"),
        (name = "settings", description = "System settings (retention, storage, risk, AI providers, etc.)"),
        (name = "notifications", description = "User notifications"),
        (name = "feedback", description = "User feedback"),
        (name = "recent_activity", description = "Recent activity tracking (Continue Working feature)"),
        (name = "query_library", description = "Pre-built query library"),
        (name = "lookup", description = "Lookup table management, queries, and ingestion"),
        (name = "rule_repositories", description = "First-party nPL rule repository syncing and import"),
        (name = "parser_repositories", description = "External parser repository syncing and import"),
        (name = "parsers_forge", description = "Autonomous OCSF 1.10.0 Parser Forge synthesis, validation, drift repair, and lifecycle"),
        (name = "playbooks", description = "SOC investigation playbook library (markdown + slash-command format)"),
        (name = "hunts", description = "Active Hunter: scheduled autonomous threat hunts, sweeps, scored leads, and triage"),
        (name = "playbook_repositories", description = "External playbook repository syncing and import"),
        (name = "upload", description = "File upload and preview"),
        (name = "marketplace", description = "Enrichment marketplace (unified catalog, repos, install/uninstall)"),
        (name = "gdpr", description = "GDPR data subject anonymization"),
        (name = "ip_allowlist", description = "IP allowlist management for access control"),
        (name = "onboarding", description = "Onboarding wizard progress and status"),
        (name = "source_onboarding", description = "Source onboarding tracker (nano/spool + OCSF 1.10 readiness, planning, and CSV export)"),
        (name = "siem_migration", description = "SIEM Migration Hub (read-only vendor rule pullers, 4-Gate Synthetic Proof Engine, and verified rule import)"),
        (name = "siem_health", description = "SIEM health check reports and analysis"),
        (name = "system", description = "System overview and metrics"),
        (name = "system_health", description = "Durable system health lifecycles and external delivery"),
    ),
    components(schemas(ErrorResponse, ErrorDetail))
)]
pub struct ApiDoc;

/// Adds Bearer JWT and X-API-Key security schemes to the OpenAPI spec.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .description(Some("JWT access token from /api/auth/login"))
                        .build(),
                ),
            );
            components.add_security_scheme(
                "api_key",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                    "X-API-Key",
                    "API key for service-to-service authentication",
                ))),
            );
        }
    }
}

/// Build the complete OpenAPI spec by merging all handler sub-docs into the root.
///
/// We use the runtime `nest()` method (which accepts empty string paths) rather
/// than the `#[openapi(nest(...))]` macro attribute (which rejects empty paths).
pub fn build_openapi() -> utoipa::openapi::OpenApi {
    let mut spec = ApiDoc::openapi();
    let sub_docs = sub_docs();
    merge_sub_docs(&mut spec, sub_docs);
    finish_openapi(spec)
}

/// Every handler module's sub-doc, in merge order.
///
/// Split out of `build_openapi` so `verify_no_schema_name_collisions` can walk
/// the same list. Merging is `extend`, which silently OVERWRITES a duplicate
/// schema name with whichever sub-doc merges later — that is how
/// `/api/hunts/suppressions` came to be documented as returning SIEM-health's
/// `FindingSuppression` (NAN-2270). Nothing downstream can detect it: the spec
/// is internally consistent, just wrong.
#[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
fn sub_docs() -> Vec<utoipa::openapi::OpenApi> {
    // The vec is mutated below only on enterprise builds (to push meloD +
    // notebooks); open builds use it read-only.
    let mut sub_docs: Vec<utoipa::openapi::OpenApi> = vec![
        handlers::health::HealthApiDoc::openapi(),
        handlers::capabilities::CapabilitiesApiDoc::openapi(),
        handlers::setup::SetupApiDoc::openapi(),
        handlers::auth::AuthApiDoc::openapi(),
        handlers::mfa::MfaApiDoc::openapi(),
        handlers::users::UsersApiDoc::openapi(),
        handlers::groups::GroupsApiDoc::openapi(),
        handlers::roles::RolesApiDoc::openapi(),
        handlers::api_keys::ApiKeysApiDoc::openapi(),
        handlers::sessions::SessionsApiDoc::openapi(),
        handlers::audit::AuditApiDoc::openapi(),
        handlers::search::SearchApiDoc::openapi(),
        handlers::search_history::SearchHistoryApiDoc::openapi(),
        handlers::fields::FieldsApiDoc::openapi(),
        handlers::detections::DetectionsApiDoc::openapi(),
        handlers::alerts::AlertsApiDoc::openapi(),
        handlers::enrichment::EnrichmentApiDoc::openapi(),
        handlers::content_channels::ContentChannelsApiDoc::openapi(),
        handlers::identity::IdentityApiDoc::openapi(),
        handlers::prevalence::PrevalenceApiDoc::openapi(),
        // 2.7.3-rc.1 WS-D: Continuous OCSF baselines & episodes (open + enterprise, nano/spool only).
        handlers::baselines::BaselinesApiDoc::openapi(),
        // 2.7.3 GA: Dynamic baseline definitions & `baselines.main` pack sync (open + enterprise, nano/spool only).
        handlers::baseline_definitions::BaselineDefinitionsApiDoc::openapi(),
        // v2.7.4 NAN-6167: Per-stratum shadow quantile calibration for live rules & custom baselines (open + enterprise).
        handlers::calibration::CalibrationApiDoc::openapi(),
        handlers::mitre::MitreApiDoc::openapi(),
        handlers::log_sources::LogSourcesApiDoc::openapi(),
        // NAN-5132: background deploy jobs
        handlers::log_source_deploy_jobs::LogSourceDeployJobsApiDoc::openapi(),
        handlers::pipelines::PipelinesApiDoc::openapi(),
        handlers::pipeline_tap::PipelineTapApiDoc::openapi(),
        handlers::source_configs::SourceConfigsApiDoc::openapi(),
        // Per-source RBAC scope admin (NAN-1799) — core (open + enterprise).
        handlers::source_scopes::SourceScopesApiDoc::openapi(),
        handlers::credentials::CredentialsApiDoc::openapi(),
        // Connector pull feeds (NAN-4914) — open + enterprise.
        handlers::connector_feeds::ConnectorFeedsApiDoc::openapi(),
        // NAN-6186: Non-destructive pre-save live test for 3rd-party pull feeds (open + enterprise).
        handlers::connector_feeds_test_pull::ConnectorFeedsTestApiDoc::openapi(),
        handlers::dashboards::DashboardsApiDoc::openapi(),
        // Shared artifact-analysis store (NAN-1977) — core (open + enterprise);
        // the desktop Artifacts pane must work against open tenants.
        handlers::artifacts::ArtifactsApiDoc::openapi(),
        handlers::demo::DemoApiDoc::openapi(),
        handlers::tuning::TuningApiDoc::openapi(),
        handlers::settings::SettingsApiDoc::openapi(),
        handlers::notifications::NotificationsApiDoc::openapi(),
        handlers::feedback::FeedbackApiDoc::openapi(),
        handlers::folder_settings::FolderSettingsApiDoc::openapi(),
        handlers::recent_activity::RecentActivityApiDoc::openapi(),
        handlers::query_library::QueryLibraryApiDoc::openapi(),
        handlers::reports::ReportsApiDoc::openapi(),
        handlers::lookup::LookupApiDoc::openapi(),
        handlers::rule_repositories::RuleRepositoriesApiDoc::openapi(),
        handlers::detection_code_targets::DetectionCodeTargetsApiDoc::openapi(),
        handlers::git_integrations::GitIntegrationsApiDoc::openapi(),
        handlers::parser_repositories::ParserRepositoriesApiDoc::openapi(),
        handlers::marketplace::MarketplaceApiDoc::openapi(),
        #[cfg(feature = "enterprise")]
        handlers::marketplace::MarketplacePreviewApiDoc::openapi(),
        #[cfg(feature = "enterprise")]
        handlers::integrations::IntegrationsApiDoc::openapi(),
        handlers::upload::UploadApiDoc::openapi(),
        handlers::gdpr::GdprApiDoc::openapi(),
        handlers::ip_allowlist::IpAllowlistApiDoc::openapi(),
        // Lookup URL allowlist (NAN-5443) — open core.
        handlers::inputlookup_allowlist::InputLookupAllowlistApiDoc::openapi(),
        handlers::ingest_tokens::IngestTokensApiDoc::openapi(),
        handlers::vector_mtls::VectorMtlsApiDoc::openapi(),
        handlers::log_source_connect::LogSourceConnectApiDoc::openapi(),
        // NAN-6186: log source dependents discovery (open + enterprise).
        handlers::log_source_dependents::LogSourceDependentsApiDoc::openapi(),
        // NAN-6112: saved Add Feed progress (open core).
        handlers::add_feed_sessions::AddFeedSessionsApiDoc::openapi(),
        handlers::log_source_health_series::LogSourceHealthSeriesApiDoc::openapi(),
        // NAN-6187: per-source health alert rules ("Tell me when", open core).
        handlers::log_source_alerts::LogSourceAlertsApiDoc::openapi(),
        handlers::onboarding::OnboardingApiDoc::openapi(),
        handlers::siem_health::SiemHealthApiDoc::openapi(),
        handlers::siem_health_suppressions::SiemHealthSuppressionsApiDoc::openapi(),
        handlers::system_health::SystemHeadroomApiDoc::openapi(),
        handlers::system_health_events::SystemHealthEventsApiDoc::openapi(),
        handlers::observability_slos::ObservabilitySlosApiDoc::openapi(),
        handlers::observability_synthetics::ObservabilitySyntheticsApiDoc::openapi(),
        handlers::observability_metric_monitors::ObservabilityMetricMonitorsApiDoc::openapi(),
        handlers::system::SystemApiDoc::openapi(),
        handlers::vector_config_delivery::VectorConfigDeliveryApiDoc::openapi(),
        handlers::credential_keys::CredentialKeysApiDoc::openapi(),
        handlers::backup_status::BackupStatusApiDoc::openapi(),
        // NAN-6099: Register Parser Forge and ClickHouse-to-nanostore storage migration sub-docs.
        handlers::parsers_forge::ParsersForgeApiDoc::openapi(),
        // nano/etch parser change proposals, downstream impact analysis, and verified migrations (open + enterprise).
        handlers::etch_impact::EtchImpactApiDoc::openapi(),
        handlers::storage_migration::StorageMigrationApiDoc::openapi(),
        handlers::source_onboarding::SourceOnboardingApiDoc::openapi(),
        handlers::siem_migration::SiemMigrationApiDoc::openapi(),
    ];

    // Enterprise-only sub-docs. Their handler modules (`melod`, `notebooks`,
    // `risk`) and the `nanosiem-enterprise::*` types they reference are gated
    // behind the `enterprise` feature, so the registrations have to live
    // here too — open builds simply omit these endpoints from the spec.
    #[cfg(feature = "enterprise")]
    {
        // License / phone-home (NAN-1193): stripped from the open edition, so
        // the open spec omits the /api/license path entirely.
        sub_docs.push(handlers::license::LicenseApiDoc::openapi());
        // NAN-5170: "Usage reported to nano" + offline usage-record export.
        sub_docs.push(handlers::license_usage::LicenseUsageApiDoc::openapi());
        // Phase 3.2 (NAN-744): cases + incidents lifted to enterprise.
        sub_docs.push(handlers::cases::CasesApiDoc::openapi());
        sub_docs.push(handlers::incidents::IncidentsApiDoc::openapi());
        sub_docs.push(handlers::notebooks::NotebooksApiDoc::openapi());
        sub_docs.push(handlers::playbooks::PlaybooksApiDoc::openapi());
        sub_docs.push(handlers::hunts::HuntsApiDoc::openapi());
        // NAN-5859 Actors: 27 path templates under /api/hunts.
        sub_docs.push(handlers::hunts::ActorsApiDoc::openapi());
        sub_docs.push(handlers::playbook_repositories::PlaybookRepositoriesApiDoc::openapi());
        sub_docs.push(handlers::melod::MelodApiDoc::openapi());
        sub_docs.push(handlers::settings::ai_providers::CliHarnessApiDoc::openapi());
        sub_docs.push(handlers::risk::RiskApiDoc::openapi());
        sub_docs.push(handlers::risk_watchlists::RiskWatchlistsApiDoc::openapi());
        sub_docs.push(handlers::entity_context::EntityContextApiDoc::openapi());
        sub_docs.push(handlers::agent_enrichment::AgentEnrichmentApiDoc::openapi());
        sub_docs.push(handlers::custom_enrichment::CustomEnrichmentApiDoc::openapi());
        sub_docs.push(handlers::integration_generation::IntegrationGenerationApiDoc::openapi());
        // /api/enrichment/agent/lookup lives inside handlers::enrichment but
        // its handler + supporting types are cfg-gated for enterprise (Phase
        // 3.3); keep the doc alongside the handler.
        sub_docs.push(handlers::enrichment::EnrichmentAgentApiDoc::openapi());
        // OIDC / SSO — open-core split (NAN-745). Gated alongside the
        // handler module; the open spec omits these paths entirely.
        sub_docs.push(handlers::oidc::OidcApiDoc::openapi());
        // Air-gapped bundle import (NAN-1201) — enterprise only.
        sub_docs.push(handlers::airgap::parsers::AirgapParsersApiDoc::openapi());
        // Air-gapped rule + playbook bundle import (NAN-1220) — enterprise only.
        sub_docs.push(handlers::airgap::rules::AirgapRulesApiDoc::openapi());
        sub_docs.push(handlers::airgap::playbooks::AirgapPlaybooksApiDoc::openapi());
        // Observability ↔ Security convergence cross-link (NAN-1542) — gated to
        // enterprise in NAN-1544. The open spec omits this path entirely.
        sub_docs
            .push(handlers::observability_service_signals::ObservabilityServiceSignalsApiDoc::openapi());
        // Generic enterprise extension surfaces (registered inside
        // nanosiem-enterprise; see `extension_routes`).
        sub_docs.extend(nanosiem_enterprise::handlers::extension_api_docs());
        // Opt-in MSSP Enclave Adapter endpoints (dormant 404 unless env configured).
        sub_docs.push(handlers::mssp_enclave::MsspEnclaveApiDoc::openapi());
    }

    sub_docs
}

fn merge_sub_docs(spec: &mut utoipa::openapi::OpenApi, sub_docs: Vec<utoipa::openapi::OpenApi>) {
    for sub in sub_docs {
        // Merge paths
        spec.paths.paths.extend(sub.paths.paths);

        // Merge components (schemas, etc.)
        if let Some(sub_components) = sub.components {
            if let Some(ref mut components) = spec.components {
                components.schemas.extend(sub_components.schemas);
            } else {
                spec.components = Some(sub_components);
            }
        }
    }
}

fn finish_openapi(mut spec: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {

    // Merge search service endpoints (nanosiem-search, port 3002)
    let search_spec = nanosiem_search::openapi::build_openapi();
    spec.paths.paths.extend(search_spec.paths.paths);
    if let Some(search_components) = search_spec.components {
        if let Some(ref mut components) = spec.components {
            components.schemas.extend(search_components.schemas);
        } else {
            spec.components = Some(search_components);
        }
    }

    spec
}

/// Build the Swagger UI service that serves the interactive docs.
pub fn swagger_ui() -> utoipa_swagger_ui::SwaggerUi {
    utoipa_swagger_ui::SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", build_openapi())
}

/// True for the API paths whose response shapes cross the desktop's typed
/// hunting/playbook boundary.
///
/// Hunts remain a subtree; the library adds only its repository read and the
/// one repository action the desktop exposes. Keeping the repository's edit,
/// catalog and per-file import surfaces out of this contract avoids turning a
/// focused drift gate into a second copy of the full OpenAPI document.
#[cfg(feature = "enterprise")]
fn is_desktop_wire_path(path: &str) -> bool {
    path.starts_with("/api/hunts")
        || matches!(
            path,
            "/api/playbook-repositories"
                | "/api/playbook-repositories/{id}/sync-and-import"
                | "/api/playbook-imports/{playbook_id}/upstream-update"
                | "/api/playbook-imports/{playbook_id}/upstream-update/apply"
        )
}

/// Schemas included even though no selected desktop path references them directly.
///
/// Both are the READ shapes behind columns the models declare as untyped
/// `serde_json::Value`, so the `$ref` walk alone can never reach them:
///
/// * `Hunt.steps` serializes `playbooks.parsed_steps`, which the playbook
///   parser writes as a `ParsedStepTree`.
/// * `HuntProfile.fingerprint` serializes the stored org fingerprint, which
///   recon writes as an `OrgFingerprint` (NOT `ProfileFingerprint` — that is
///   the agent's submission shape and never comes back on a read).
///
/// They are pulled in explicitly so the desktop can type those fields against
/// the shapes the server actually stores and serves.
#[cfg(feature = "enterprise")]
const DESKTOP_WIRE_EXTRA_SCHEMAS: &[&str] = &["ParsedStepTree", "OrgFingerprint"];

/// The scoped OpenAPI document the desktop's generated TypeScript wire types
/// are built from (NAN-2263, NAN-2312): every `/api/hunts` path plus the
/// repository collection and sync/import action,
/// with the schemas transitively reachable from them.
///
/// # Why a scoped spec rather than the whole thing
///
/// * The full spec differs between the open and enterprise editions (meloD,
///   notebooks, cases…), so a committed copy of it could never be asserted
///   from both test matrices. The hunts surface ships only in the enterprise
///   edition (its tables live in the enterprise migration overlay), so this
///   spec, its export (`export_openapi --desktop-wire`) and its drift test are
///   enterprise-only; CI runs `openapi::tests` under `--features enterprise`.
/// * The committed `docs/api/openapi.json` is refreshed on a different cadence
///   and for a different consumer (the docs RAG); coupling the desktop's
///   compile-time guarantee to it would make that refresh a breaking change.
///
/// Paths and schemas are emitted through `BTreeMap` so the output is sorted
/// and byte-stable regardless of `serde_json`'s `preserve_order` feature.
#[cfg(feature = "enterprise")]
pub fn desktop_wire_spec() -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};

    fn collect_refs(value: &serde_json::Value, into: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(reference)) = map.get("$ref") {
                    if let Some(name) = reference.strip_prefix("#/components/schemas/") {
                        into.insert(name.to_string());
                    }
                }
                for nested in map.values() {
                    collect_refs(nested, into);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_refs(item, into);
                }
            }
            _ => {}
        }
    }

    let full = serde_json::to_value(build_openapi()).expect("serialize OpenAPI spec");
    let all_schemas = full["components"]["schemas"]
        .as_object()
        .expect("spec has components.schemas");

    let paths: BTreeMap<String, serde_json::Value> = full["paths"]
        .as_object()
        .expect("spec has paths")
        .iter()
        .filter(|(path, _)| is_desktop_wire_path(path))
        .map(|(path, item)| (path.clone(), item.clone()))
        .collect();

    let mut needed: BTreeSet<String> = DESKTOP_WIRE_EXTRA_SCHEMAS
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    for item in paths.values() {
        collect_refs(item, &mut needed);
    }

    // Transitive closure over `$ref` until no schema pulls in another.
    let mut schemas: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    loop {
        let pending: Vec<String> = needed
            .iter()
            .filter(|name| !schemas.contains_key(*name))
            .cloned()
            .collect();
        if pending.is_empty() {
            break;
        }
        for name in pending {
            let schema = all_schemas
                .get(&name)
                .unwrap_or_else(|| panic!("desktop wire spec references unknown schema {name}"))
                .clone();
            collect_refs(&schema, &mut needed);
            schemas.insert(name, schema);
        }
    }

    serde_json::json!({
        "openapi": full["openapi"],
        "info": {
            "title": "nano desktop hunting + playbook wire seam",
            "description": "GENERATED — do not edit. The API paths used by nano-desktop's Hunting and Playbook Library surfaces, plus transitively referenced schemas. Regenerate with: cargo run -p nanosiem-api --bin export_openapi -- --desktop-wire > nano-desktop/openapi/hunts-wire.json",
            "version": full["info"]["version"],
        },
        "paths": paths,
        "components": { "schemas": schemas },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::openapi::path::HttpMethod;

    #[test]
    fn verify_openapi_spec_generates() {
        let spec = build_openapi();
        // Ensure spec has paths
        assert!(
            !spec.paths.paths.is_empty(),
            "OpenAPI spec should have paths"
        );
    }

    #[test]
    fn verify_rule_lifecycle_transition_contract() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize generated spec");
        let schema = &spec["components"]["schemas"]["RuleLifecycleTransitionRequest"];
        assert!(
            schema
                .get("required")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|required| required.iter().any(|field| field == "expected_mode")),
            "expected_mode must be required whenever a lifecycle body is sent"
        );
        assert!(
            schema["properties"]["expected_mode"]["$ref"] == "#/components/schemas/RuleMode",
            "expected_mode must document the RuleMode guard"
        );

        for (path, transitions) in [
            (
                "/api/rules/{id}/promote",
                ["staging to live", "live to alerting"],
            ),
            (
                "/api/rules/{id}/demote",
                ["alerting to live", "live to staging"],
            ),
        ] {
            let operation = &spec["paths"][path]["post"];
            let body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
                ["oneOf"]
                .as_array()
                .expect("optional lifecycle body must use oneOf");
            assert!(
                body_schema.iter().any(|schema| {
                    schema["$ref"] == "#/components/schemas/RuleLifecycleTransitionRequest"
                }),
                "{path} must document the optimistic-concurrency body"
            );
            assert!(
                body_schema
                    .iter()
                    .any(|schema| schema["type"] == "null"),
                "{path} must document the deprecated bodyless compatibility contract"
            );
            assert!(
                operation["requestBody"]
                    .get("required")
                    .is_none_or(|required| required == false),
                "{path} request body must remain optional"
            );
            assert!(
                operation["responses"].get("409").is_some(),
                "{path} must document stale expected_mode as 409 Conflict"
            );
            assert!(
                operation["responses"].get("400").is_some(),
                "{path} must document an invalid expected_mode body"
            );
            assert!(
                operation["description"]
                    .as_str()
                    .is_some_and(|description| description.contains("Legacy bodyless")
                        && description.contains("expected_mode")
                        && description.contains("30 seconds")
                        && description.contains("2027-02-07")),
                "{path} must explain guarded/retry compatibility and its sunset"
            );
            assert!(
                operation["responses"]["200"]["headers"]
                    .get("Deprecation")
                    .is_some(),
                "{path} must document the deprecation response header"
            );
            assert!(
                operation["responses"]["200"]["headers"]
                    .get("Sunset")
                    .is_some(),
                "{path} must document the bodyless compatibility sunset"
            );
            assert!(
                operation["responses"]["200"]["headers"]
                    .get("X-Nano-Lifecycle-Replayed")
                    .is_some(),
                "{path} must document replay suppression"
            );
            let success = operation["responses"]["200"]["description"]
                .as_str()
                .expect("200 response description");
            for transition in transitions {
                assert!(
                    success.contains(transition),
                    "{path} must document {transition}: {success}"
                );
            }
        }

        for path in ["/api/rules/{id}/pause", "/api/rules/{id}/resume"] {
            let operation = &spec["paths"][path]["post"];
            let body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
                ["oneOf"]
                .as_array()
                .expect("optional lifecycle body must use oneOf");
            assert!(
                body_schema.iter().any(|schema| {
                    schema["$ref"] == "#/components/schemas/RuleLifecycleTransitionRequest"
                }),
                "{path} must document the optimistic-concurrency body"
            );
            assert!(
                body_schema.iter().any(|schema| schema["type"] == "null"),
                "{path} must document the deprecated bodyless compatibility contract"
            );
            assert!(
                operation["requestBody"]
                    .get("required")
                    .is_none_or(|required| required == false),
                "{path} request body must remain optional"
            );
            assert!(
                operation["responses"].get("409").is_some(),
                "{path} must document stale expected_mode as 409 Conflict"
            );
            assert!(
                operation["responses"].get("400").is_some(),
                "{path} must document an invalid expected_mode body"
            );
            assert!(
                operation["description"]
                    .as_str()
                    .is_some_and(|description| description.contains("Legacy bodyless")
                        && description.contains("expected_mode")
                        && description.contains("idempotent no-op")
                        && description.contains("2027-02-07")),
                "{path} must explain guarded/idempotent compatibility and its sunset"
            );
            for header in [
                "Deprecation",
                "Sunset",
                "Warning",
                "X-Nano-Lifecycle-Replayed",
            ] {
                assert!(
                    operation["responses"]["200"]["headers"]
                        .get(header)
                        .is_some(),
                    "{path} must document the {header} response header"
                );
            }
        }
    }

    #[test]
    fn verify_log_source_transport_ownership_contract() {
        let generated = serde_json::to_value(build_openapi()).expect("serialize generated spec");

        // NAN-2169: read the checked-in spec at RUNTIME, not via include_str!.
        // The open-core strip drops everything under docs/ except img/
        // (tools/sync-to-nano-mirror.sh), so a compile-time include makes this
        // test unbuildable in the mirror tree and fails sync-mirror before it
        // can push. The generated spec is asserted in both editions; the
        // checked-in half is additive and only runs where the file survives.
        let checked_in_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/api/openapi.json");
        let checked_in: Option<serde_json::Value> = match std::fs::read_to_string(checked_in_path) {
            Ok(raw) => Some(serde_json::from_str(&raw).expect("parse checked-in spec")),
            // Only a genuinely absent file means "stripped tree". Any other IO
            // error (permissions, read fault) must stay loud — silently skipping
            // would turn this into a half-test that still reports green.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => panic!("read checked-in spec {checked_in_path}: {err}"),
        };

        let mut specs = vec![("generated", generated)];
        match checked_in {
            Some(spec) => specs.push(("checked-in", spec)),
            None => eprintln!(
                "skipping checked-in spec assertions: {checked_in_path} absent (open-core stripped tree)"
            ),
        }

        for (label, spec) in specs {
            let schemas = &spec["components"]["schemas"];
            for schema_name in ["LogSource", "NewLogSource", "UpdateLogSource"] {
                let properties = schemas[schema_name]["properties"]
                    .as_object()
                    .unwrap_or_else(|| panic!("{label} spec missing {schema_name}.properties"));
                for retired in ["source_config", "credential_id", "parser_only"] {
                    assert!(
                        !properties.contains_key(retired),
                        "{label} {schema_name} retained retired field {retired}"
                    );
                }
            }

            let source_config_properties = schemas["NewSourceConfiguration"]["properties"]
                .as_object()
                .unwrap_or_else(|| {
                    panic!("{label} spec missing NewSourceConfiguration.properties")
                });
            assert!(
                source_config_properties.contains_key("credential_id"),
                "{label} source-configuration contract lost active credential_id"
            );
        }
    }

    #[test]
    fn verify_openapi_path_count() {
        let spec = build_openapi();
        let path_count = spec.paths.paths.len();
        eprintln!("OpenAPI spec has {path_count} paths (includes merged search service endpoints)");

        // Enterprise builds register the full handler set including meloD,
        // notebooks, risk analytics, agent + custom enrichment, and (post
        // Phase 3.2 of NAN-744) cases + incidents + case-grouping settings;
        // open builds omit those. The enterprise→open delta is roughly:
        // - ai_providers settings (~14) + meloD endpoints (~25) +
        //   notebooks endpoints (~26) + risk page endpoints (~7) +
        //   risk-decay settings (~2) +
        //   agent_enrichment + custom_enrichment + agent lookup (~24) +
        //   cases (~32) + queues + queue-routing-rules (~11) +
        //   incidents (~5) + case-grouping settings (~6) ≈ ~150.
        // Open clears ~366; enterprise ~470 (floors, current values higher).
        // NAN-1093 added 2 enterprise paths: /inbox-counts + /inbox-incidents.
        // NAN-1201 added 3 enterprise paths: air-gap parsers/enrichment/license import.
        // NAN-1220 added 2 enterprise paths: air-gap rules/playbooks import.
        // NAN-1232 removed 1 shared path: /api/news (dead cybersecurity news feed).
        // NAN-1241 (OCSF Phase 3b) added 1 shared path: /api/schema/fields
        // (profile-aware field universe), counted in both editions.
        // NAN-1519 added 1 shared path: /api/settings/ai-usage (AI usage ledger
        // detail — per-agent/daily/recent breakdowns), counted in both editions.
        // NAN-1528 added 2 shared search-service paths (merged below):
        // GET /api/search/trace/{trace_id} + POST /api/search/metrics/timeseries
        // (OpenTelemetry trace waterfall + metric series), counted in both editions.
        // NAN-1534 added 2 shared search-service paths (merged below):
        // GET /api/search/traces (recent-traces list) + GET /api/search/metrics/names
        // (OTLP explorers — Traces table + Metrics dropdown), counted in both editions.
        // NAN-1536 added 4 shared paths (Observability console): 2 search-service
        // (GET /api/search/services + GET /api/search/services/{service} — services
        // overview + service detail, merged below) and 2 api-service SLO paths
        // (/api/observability/slos + /api/observability/slos/{id} — SLO CRUD),
        // counted in both editions.
        // NAN-1538 added 2 shared api-service paths (Observability synthetics):
        // /api/observability/synthetics + /api/observability/synthetics/{id}.
        // NAN-1537 added 2 shared search-service paths: GET /api/search/infra/hosts
        // + GET /api/search/rum.
        // NAN-1540 added 3 shared paths (Metrics v2): GET /api/search/metrics/tags
        // + /api/observability/metric-monitors + .../{id} (monitor CRUD).
        // NAN-1542 added 1 api-service path (Observability ↔ Security
        // convergence): GET /api/observability/services/{service}/security-signals.
        // NAN-1544 re-gated that convergence path to ENTERPRISE only — it now
        // counts in the enterprise spec only, dropping the open floor by 1.
        // NAN-1580 added 1 shared search-service path (merged below):
        // POST /api/search/retro (IOC retro-hunt rollup), counted in both editions.
        // NAN-1745 added 4 shared paths (detection-as-code push targets):
        // /api/detection-code-targets, /{id}, /{id}/token, /{id}/test — both editions.
        // NAN-1790 added 2 shared paths (notification channels): GET + PUT
        // /api/settings/notifications/config (deep-link base URL), both editions.
        // NAN-1792 added 1 ENTERPRISE path: /api/settings/risk-notables
        // (GET + PUT — risk-notable thresholds/cooldown config).
        // NAN-1793 added 9 shared paths (scheduled reports): /api/reports (GET,
        // POST), /api/reports/{id} (GET, PUT, DELETE), /api/reports/{id}/run,
        // /api/reports/{id}/runs, /api/reports/runs/{run_id}, and
        // /api/reports/artifacts/{artifact_id}/download — counted in both editions.
        // NAN-1791 added 4 shared paths (auto retro-hunt rules): POST
        // /api/rules/retro-hunt, GET /api/rules/retro-hunt/feeds, GET+PUT
        // /api/rules/{id}/retro-hunt (one path), GET /api/rules/{id}/retro-hunt/runs
        // — counted in both editions.
        // NAN-1799 +6 source-scope paths (per-source RBAC admin CRUD, shared/core):
        // 6 operations across 5 distinct path templates —
        // GET+POST /api/source-scopes/restricted (one template, two methods),
        // DELETE /api/source-scopes/restricted/{source_type},
        // GET /api/source-scopes/restricted/{source_type}/grants,
        // POST /api/source-scopes/grants,
        // DELETE /api/source-scopes/grants/{source_type}/{group_id}.
        // Floor bumped by 6 (operation count, matching the ledger convention);
        // the floors are loose lower bounds so this stays a valid minimum.
        // Counted in both editions.
        // NAN-1806 removed 1 ENTERPRISE path: GET /api/risk/thresholds (the
        // retired RiskNotableScheduler's candidate view; consumer-free after
        // NAN-1805 made risk alerting a dataset=risk detection rule). The
        // enterprise floor nets 513 + 6 (NAN-1799) − 1 (NAN-1806) = 518; the
        // open edition never had the thresholds path.
        // NAN-1977 added 2 shared path templates (artifact-analysis store):
        // /api/artifacts (GET, POST) + /api/artifacts/{id} (GET, PUT, DELETE) —
        // counted in both editions, so both floors bump by 2 (518→520, 408→410).
        // NAN-1981 added 1 ENTERPRISE path: GET /api/risk/notable-count (count of
        // entities at/above the risk-notable thresholds — the Home "matter"
        // number). Enterprise floor 520 + 1 = 521; open edition has no risk page.
        // NAN-2189 added 3 ENTERPRISE path templates for integration collectors:
        // /api/integrations/instances (GET, POST), /api/integrations/instances/{id}
        // (GET, PUT, DELETE) and /api/integrations/instances/{id}/run (POST).
        // Enterprise-only — collectors need egress and the wasm sandbox runtime, neither
        // of which the open edition ships. Enterprise floor 521 + 3 = 524.
        // NAN-2238 added 20 shared path templates (Active Hunter), counted in
        // both editions. A hunt definition is a `playbooks` row and the whole
        // surface is registered ungated, matching how playbooks itself ships:
        //   /api/hunts/summary, /api/hunts, /api/hunts/{id},
        //   /api/hunts/{id}/sweeps, /api/hunts/{id}/toggle,
        //   /api/hunts/runners, /api/hunts/runners/{id}/heartbeat,
        //   /api/hunts/runners/{id}/claim,
        //   /api/hunts/sweeps/{id}, /api/hunts/sweeps/{id}/report,
        //   /api/hunts/leads, /api/hunts/leads/{id},
        //   /api/hunts/leads/{id}/promote, /api/hunts/leads/{id}/dismiss,
        //   /api/hunts/suppressions, /api/hunts/suppressions/{id},
        //   /api/hunts/profile, /api/hunts/rule-ideas,
        //   /api/hunts/rule-ideas/{id}/send, /api/hunts/rule-ideas/{id}/reject.
        // Enterprise floor 524 + 20 = 544; open floor 410 + 20 = 430.
        //
        // Recon generation added 1 more shared path template:
        //   /api/hunts/profile/run.
        // Enterprise floor 544 + 1 = 545; open floor 430 + 1 = 431.
        //
        // Reworking recon from a closed job into agent-driven primitives added
        // 3 more shared path TEMPLATES:
        //   /api/hunts/profile/census (POST), /api/hunts/profile/surface (POST)
        //   and /api/hunts/drafts (POST).
        // `POST /api/hunts/profile` is a fourth new OPERATION but reuses the
        // template `GET /api/hunts/profile` already contributes, and this
        // assertion counts templates — so the floor moves by 3, not 4.
        // Enterprise floor 545 + 3 = 548; open floor 431 + 3 = 434.
        //
        // NAN-2239 then added 2 shared path templates (hunt knowledge), counted
        // in both editions alongside the rest of the hunts surface:
        //   /api/hunts/knowledge (GET recall + POST record — one template, two
        //   operations) and /api/hunts/knowledge/{id}/revoke (POST).
        // Enterprise floor 548 + 2 = 550; open floor 434 + 2 = 436.
        //
        // NAN-2264 then added 1 shared path template, the Antigravity sweep
        // waiver: /api/hunts/runners/{id}/agy-waiver (POST grant + DELETE
        // revoke — one template, two operations, so the floor moves by 1).
        // Enterprise floor 550 + 1 = 551; open floor 436 + 1 = 437.
        // NAN-2282 added 5 shared system-health path templates: events,
        // summary, acknowledge, resolve, and delivery history.
        // NAN-2281 then added 4 ENTERPRISE templates for authoring bounded custom
        // API collectors: /api/integrations/custom/validate,
        // /api/integrations/custom/preview, /api/integrations/custom, and
        // /api/integrations/custom/{id}. Open is unchanged.
        // NAN-2306 added 2 shared hunt-report audit receipt templates:
        // /api/hunts/report-branding-events and /api/hunts/{id}/report-exports.
        // PDF bytes and branding remain device-local; both paths count in both editions.
        // NAN-1931 adds 2 shared path templates (internal Vector config
        // generation delivery for the managed consumer sidecar):
        //   GET /api/internal/vector-config/current/manifest
        //   GET /api/internal/vector-config/generations/{generation}/files/{path}
        // Counted in both editions — the delivery endpoint is not gated.
        // Enterprise floor 562 + 2 = 564; open floor 444 + 2 = 446.
        // NAN-3064 adds /api/rules/scheduling-lag (GET) to both builds.
        // Enterprise floor 564 + 1 = 565; open 446 + 1 = 447.
        // NAN-4907 adds 6 shared ingest-token path templates (open core, both
        // editions): /api/internal/otlp-auth, /api/ingest-tokens (GET/POST),
        // /api/ingest-tokens/install-token, and /api/ingest-tokens/{credential_id}/
        // {bind,rotate,revoke}. Enterprise 565 + 6 = 571; open 447 + 6 = 453.
        // Enterprise extension routes (generic seam) add 3 ENTERPRISE templates.
        // Enterprise floor 571 + 3 = 574; open is unchanged.
        // NAN-4915 adds the merged search-service template
        // /api/search/jobs/{job_id}/results (GET) to both builds
        // (POST /api/search/jobs shares the existing /api/search/jobs template).
        // Enterprise floor 574 + 1 = 575; open 453 + 1 = 454.
        // NAN-3812 (lane E) adds /api/me/field-usage (GET) to both builds;
        // NAN-3226 adds the ENTERPRISE /api/settings/internal-domains (GET/PUT).
        // Enterprise floor 575 + 2 = 577; open 454 + 1 = 455.
        // NAN-4911 P2: the extension seam adds 10 more ENTERPRISE templates.
        // Enterprise floor 577 + 10 = 587; open is unchanged.
        // NAN-4912 adds 4 open-core connect-first templates (both editions):
        // /api/log-sources/connect-status, /api/log-sources/{id}/connect-status,
        // /api/log-sources/unassigned and /api/log-sources/unassigned/convert.
        // Enterprise floor 587 + 4 = 591; open 455 + 4 = 459.
        // NAN-4902 lane G: code-free IOC lists add 5 ENTERPRISE templates through
        // the same seam: /api/ioc-lists, /api/ioc-lists/{list_id},
        // /api/ioc-lists/{list_id}/publish, .../indicators, .../publications.
        // Enterprise floor 591 + 5 = 596; open is unchanged.
        // NAN-4911 P3: the extension seam adds 8 more ENTERPRISE templates.
        // Enterprise floor 596 + 8 = 604; open is unchanged.
        // NAN-4912 P3 adds the ENTERPRISE /api/melod/jobs/{job_id}/cancel (POST).
        // Enterprise floor 604 + 1 = 605; open is unchanged.
        // NAN-4911 P4: the extension seam adds 3 more ENTERPRISE templates.
        // Enterprise floor 605 + 3 = 608; open is unchanged.
        // NAN-4911 P6: the extension seam adds 3 more ENTERPRISE templates.
        // Enterprise floor 608 + 3 = 611; open is unchanged.
        // NAN-4914 adds 4 shared path templates (connector pull feeds):
        // /api/connector-specs, /api/connector-feeds (GET, POST),
        // /api/connector-feeds/{id} (GET, PATCH, DELETE) and
        // /api/connector-feeds/{id}/reset. Enterprise 611 + 4 = 615; open 459 + 4 = 463.
        // NAN-4926 (L3 risk port) adds 8 ENTERPRISE paths: seven
        // /api/risk/watchlists* templates and
        // /api/entities/{entity_type}/{entity_value}/risk-timeline.
        // Enterprise floor 615 + 8 = 623; open is unchanged.
        // NAN-4922 adds 3 open-core Log Sources templates (both editions):
        // /api/log-sources/ingest-endpoint, /api/log-sources/health-series and
        // /api/log-sources/{id}/health-series. Enterprise 615 + 3 = 618; open 463 + 3 = 466.
        // NAN-4928 adds POST /api/search/explanation/lookup (both editions; the
        // POST /api/fields/ext body variant shares the existing path).
        // NAN-4928 G13 adds the merged search route POST /api/search/tree-page.
        // NAN-4919 adds 4 open-core Nano Pipe templates (both editions):
        // /api/log-sources/{id}/pipe-capabilities, .../pipe-preview,
        // .../pipe-samples and .../pipe-tap.
        // NAN-4933 adds 3 open-core credential key ring templates (both
        // editions): /api/system/credential-keys (GET), .../rewrap (POST) and
        // .../{key_id}/retire (POST).
        // NAN-4925: 8 more ENTERPRISE templates through the extension seam.
        // All landed: enterprise 615 + 8 + 3 + 4 + 2 + 3 + 8 = 643; open 466 + 4 + 2 + 3 = 475.
        // NAN-4948 adds 3 open-core platform feed templates (both editions):
        // /api/enrichment/platform-feeds, .../check and .../import.
        // NAN-4931 (G18): threat-intel lookups add 4 ENTERPRISE templates through
        // the extension seam: /api/threat-intel/providers, .../providers/{provider},
        // /api/threat-intel/lookup and /api/threat-intel/indicator-lookup.
        // NAN-4931 (G22 review) adds /api/connector-feeds/{id}/adopt-spec (POST)
        // to both editions.
        // All landed: enterprise 643 + 3 + 4 + 1 = 651; open 475 + 3 + 1 = 479.
        // NAN-4929 L4 adds 3 ENTERPRISE paths: POST /api/melod/playbook/draft,
        // /api/melod/settings/ai-tuning (GET/PUT) and POST /api/melod/edit/turn.
        // All landed: enterprise 651 + 3 = 654.
        // NAN-4959 removes 3 paths from BOTH editions (IPinfo Lite is served
        // only from the signed platform feed bundle): POST
        // /api/enrichment/ipinfo/configure, POST /api/enrichment/ipinfo/sync
        // and /api/enrichment/sources/{id}/auto-sync (GET/POST).
        // enterprise 654 - 3 = 651; open 479 - 3 = 476.
        // NAN-4959 (review) also removes ENTERPRISE POST
        // /api/airgap/enrichment/import (legacy unfenced IP/IOC bundle import;
        // the platform feed bundle import replaces it): enterprise 651 - 1 = 650.
        // NAN-4955 adds 4 open-core content channel templates (both editions):
        // /api/content/channels, .../check, .../import and .../{channel}.
        // enterprise 650 + 4 = 654; open 476 + 4 = 480.
        // NAN-4973 adds /api/internal/vector-config/ingest-tokens (GET) to
        // both editions (the Helm chart's `http` ingest-token delivery).
        // All landed: enterprise 654 + 1 = 655; open 480 + 1 = 481.
        // NAN-4987 replaces the legacy offline-bundle license import with four
        // C05 path templates: import, renew, recovery request and recovery apply.
        // `/api/license` already existed. Enterprise 655 + 4 = 659.
        // NAN-5044 adds /api/settings/api-keys/owner-clamp (GET + PUT) to both
        // editions; NAN-5114 adds the enterprise `/api/license/update` banner
        // feed. Enterprise 659 + 1 + 1 = 661; open 481 + 1 = 482.
        // NAN-5136 adds ENTERPRISE POST
        // /api/settings/ai-providers/{provider}/discover-models (self-hosted
        // model discovery). Enterprise 661 + 1 = 662.
        // NAN-5170 adds ENTERPRISE GET /api/license/usage and
        // /api/license/usage/export. Enterprise 662 + 2 = 664.
        // NAN-5204 adds 2 shared (open core) templates: POST
        // /api/internal/backup-status (sidecar report) and GET
        // /api/system/backup-status. Enterprise 664 + 2 = 666; open 416 + 2 = 418.
        // NAN-5217 adds 3 shared (open core) templates: GET/POST
        // /api/settings/ingestion/pause, POST /api/settings/ingestion/resume and
        // GET /api/internal/ingest-admission. Enterprise 666 + 3 = 669; open
        // 418 + 3 = 421.
        // NAN-5272 removes the retired POST /api/sigma/convert from both
        // editions (open core registered a stub). Enterprise 669 - 1 = 668;
        // open 421 - 1 = 420.
        // NAN-5274 adds 14 ENTERPRISE templates through the extension seams:
        // eleven SCIM 2.0 protocol templates under /api/scim/v2/{provider}
        // (ServiceProviderConfig, ResourceTypes, ResourceTypes/{id}, Schemas,
        // Schemas/{id}, Users, Users/.search, Users/{id}, Groups,
        // Groups/.search, Groups/{id}) and three Settings templates
        // (/api/settings/oidc/{id}/scim, /api/settings/oidc/{id}/scim/token,
        // /api/settings/scim/group-sources). Enterprise 668 + 14 = 682; open
        // is unchanged.
        // NAN-5279 adds GET /api/log-sources/delivery-status to both editions:
        // enterprise 683, open 421.
        // NAN-5132 adds the two deploy-job GETs to both editions: 685 / 423.
        // NAN-5285 adds /api/internal/vector-config/install-lease (POST +
        // DELETE, one template) to both editions: 686 / 424.
        // NAN-5360 adds 3 ENTERPRISE Agent Lane templates through the extension
        // seam (/api/settings/agentlane, /api/settings/agentlane/tokens,
        // /api/settings/agentlane/tokens/{id}/revoke): 689; open unchanged.
        // The active-token cap adds PUT /api/settings/agentlane/limits: 690.
        // NAN-5362 adds the ENTERPRISE /api/settings/agentlane/usage: 691.
        // NAN-5363 adds the ENTERPRISE /api/settings/agentlane/schema: 692.
        // NAN-5379 adds 4 ENTERPRISE Evidence Pack templates (registered via
        // `extension_api_docs`): 696; open is unchanged.
        // NAN-5438 adds 4 ENTERPRISE pivt case-action templates
        // (/api/cases/{id}/ai-actions + approve/dismiss/undo): 700.
        // NAN-5443 adds the shared /api/settings/inputlookup-allowed-domains
        // (GET/PUT, one template) to both editions: 701 / 425.
        // NAN-5450 adds GET /api/system/disk-alert to both editions: 702 / 421.
        // NAN-5485 adds nano-search's POST /api/search/field-inventory: 703 / 422.
        // NAN-5546 adds the ENTERPRISE hunt lease renewal
        // (/api/hunts/runners/{id}/sweeps/{sweep_id}/renew): 704.
        // NAN-5547 adds the ENTERPRISE hunt pipeline reads
        // (/api/hunts/sweeps/{id}/context, /api/hunts/sweeps/{id}/tasks,
        // /api/hunts/funnel): 707.
        // NAN-5547 Part F adds the ENTERPRISE hunt templates
        // (/api/hunts/templates, /api/hunts/templates/{id}/instantiate): 709.
        // NAN-5548 adds 8 ENTERPRISE hunt reviewer templates
        // (/api/hunts/leads/{id}/reviews, /api/hunts/leads/{id}/review,
        // /api/hunts/leads/{id}/rulings, /api/hunts/escalations,
        // /api/hunts/escalations/{lead_id}/acknowledge, /api/hunts/rulings,
        // /api/hunts/{id}/calibration, /api/hunts/{id}/escalation-mode): 717.
        // NAN-5560 adds 11 ENTERPRISE campaign templates
        // (/api/hunts/campaigns, /api/hunts/campaigns/{id},
        // /api/hunts/campaigns/{id}/activate, …/deactivate, …/close,
        // …/hunts, …/hunts/{hunt_id}, …/events, …/rechecks,
        // /api/hunts/campaign-candidates, /api/hunts/leads/{id}/campaign): 729.
        // NAN-5575 adds the shared /api/search/sql-to-npl and
        // /api/search/sql-to-npl/batch (search service, both editions) and the
        // enterprise /api/melod/sql-to-npl AI fallback: 732 / 425.
        // NAN-5543 adds 2 ENTERPRISE hunt authoring templates
        // (/api/hunts/pivots/validate, /api/hunts/source-inventory): 734.
        // NAN-5581 adds 9 ENTERPRISE agent detection templates
        // (/api/hunts/agent-detections, …/settings, …/{id}/trips, …/{id}/pause,
        // …/{id}/resume, …/{id}/retire, /api/hunts/{id}/agent-detections,
        // …/gate, …/create): 743.
        // NAN-5561 adds 3 ENTERPRISE templates (/api/hunts/{id}/evals,
        // /api/hunts/evals/{eval_id}, /api/hunts/leads/counts): 746.
        // NAN-5643 adds 5 ENTERPRISE templates (/api/hunts/{id}/escalation-scope,
        // /api/hunts/escalations/{lead_id}/promote, …/dismiss,
        // /api/hunts/team-channels, /api/hunts/team-channels/{group_id}): 751.
        // NAN-5641 adds the ENTERPRISE /api/hunts/settings: 752.
        // NAN-5642 adds 4 ENTERPRISE charter templates (/api/hunts/charter, …/versions,
        // /api/hunts/{id}/charter, …/versions): 756.
        // NAN-5648 adds 2 ENTERPRISE templates
        // (/api/playbook-imports/{playbook_id}/upstream-update, …/apply): 758.
        // NAN-5675 adds 2 ENTERPRISE templates (/api/cases/{id}/tags,
        // /api/cases/{id}/tags/{tag}): 760.
        // NAN-5678 adds /api/log-sources/bulk-delete: 761 / 426.
        // NAN-5850 adds the ENTERPRISE /api/hunts/technique-coverage: 763.
        // NAN-5859 adds 27 ENTERPRISE Actors templates (timeline, undo,
        // attributions and decisions, indicators and decisions and IOC list,
        // notes and confirm / revoke, pin, reopen, unarchive, merge, split,
        // campaign-merges and apply / reject / undo, cases, case-actors,
        // campaign-review, campaign-lookup, actor-names preview): 790.
        // NAN-5810 review P1-1 adds /api/internal/vector-config/install-lease/v3
        // (POST + DELETE, one template) to both editions: 791 / 428.
        // NAN-5880 adds 8 ENTERPRISE Agent Lane templates: 6 Settings
        // (/api/settings/agentlane/network, …/certificate,
        // …/certificate/download, …/check-address, …/connection-test,
        // …/connection-test/{test_id}) and the gates' 2 internal ones
        // (/api/internal/agentlane/gate-config, …/gate-status): 799.
        // NAN-5903 adds /api/connector-feeds/plan to both editions: 800 / 429.
        // NAN-6099 registers ParsersForgeApiDoc (10 templates), StorageMigrationApiDoc
        // (5 templates), and POST /api/detections/{id}/circuit-breaker/reset (1 template)
        // to both editions: +16 -> enterprise 816 / open 445.
        // NAN-6107 adds /api/parsers/forge/profiles and /api/parsers/forge/profiles/sync:
        // +2 -> enterprise 818 / open 447.
        // NAN-6112 adds the saved Add Feed session templates to both editions
        // (/api/log-sources/add-feed-sessions and …/{id}): +2 -> enterprise 820 / open 449.
        // NAN-6110 adds the enterprise agent-models recommended + reset: +2 -> enterprise 822.
        // Internal ClickHouse -> nanostore cutover backfill auto-start & rollback pause add
        // POST /api/internal/storage-migration/{start,pause} to both editions: +2 -> enterprise 824 / open 451.
        // Proactive 85% headroom report adds GET /api/system/headroom to both editions: +1 -> enterprise 825 / open 452.
        // Persistent ClickHouse decommission-banner dismissal adds
        // POST /api/admin/storage-migration/dismiss to both editions: +1 -> enterprise 826 / open 453.
        // Escalation ELI5 adds ENTERPRISE POST /api/hunts/escalations/{lead_id}/eli5: +1 -> enterprise 827.
        // Pillar 4 (Sandboxed CLI Harness & Hunt Query Guardrails) adds ENTERPRISE
        // GET /api/settings/ai-providers/{provider}/harness-health (+1) and
        // POST /api/hunts/runners/{id}/sweeps/{sweep_id}/query (+1): +2 -> enterprise 829.
        // Enterprise hunt-runner extension action routes
        // (/api/hunts/runners/{id}/sweeps/{sweep_id}/actions{,/run,/artifacts/{artifact_id},/propose}):
        // +4 -> enterprise 833.
        // Enterprise runner API key admin rebind endpoint (/api/hunts/runners/{id}/rebind-key):
        // +1 -> enterprise 834.
        // nano/etch parser change proposals & impact analysis (EtchImpactApiDoc, both editions):
        // /api/parsers/forge/proposals, /preview, /{id}, /{id}/migrate, /{id}/items/{item_id},
        // /{id}/approve, /{id}/reject, /{id}/rollback: +8 -> enterprise 842 / open 461.
        // Enterprise custom HTTP SOAR packs + atomic egress allowlist entry upsert (SoarApiDoc):
        // /api/soar/custom-packs, /validate, /draft, /{name}, /api/soar/egress-allowlist/entries:
        // +5 -> enterprise 847.
        // Batch dashboard panel query endpoint (DashboardsApiDoc, both editions):
        // POST /api/dashboards/panels/batch-query: +1 -> enterprise 848 / open 462.
        // Easy Mode Parser IR compiler + OCSF schema catalog (ParsersForgeApiDoc, both editions):
        // POST /api/parsers/forge/compile-ir & GET /api/parsers/forge/schema: +2 -> enterprise 850 / open 464.
        // Opt-in MSSP Enclave Adapter (MsspEnclaveApiDoc, enterprise only):
        // POST /api/mssp-enclave/exchange, GET /api/mssp-enclave/session,
        // POST /api/mssp-enclave/session/end, GET /api/mssp-enclave/sessions,
        // POST /api/mssp-enclave/sessions/{grant_id}/revoke: +5 -> enterprise 855.
        // Single-compile batch VRL test (LogSourcesApiDoc, both editions):
        // POST /api/log-sources/test-vrl-batch: +1 -> enterprise 856 / open 465.
        // Source Onboarding Tracker (SourceOnboardingApiDoc, both editions):
        // /api/source-onboarding, /{source_key}, /export.csv (+3).
        // SIEM Migration Hub (SiemMigrationApiDoc, both editions):
        // /api/siem-migration/{vendors,pull,convert,import,sessions} (+5).
        // Total +8 -> enterprise 864 / open 473.
        // 2.7.3-rc.1 WS-D: BaselinesApiDoc (+7 paths in both editions):
        // /api/baselines/{episodes,episodes/{id},episodes/{id}/promote-case,
        // episodes/{id}/draft-rule,episodes/{id}/ruling,entity,routes} -> enterprise 871 / open 480.
        // 2.7.3 GA: BaselineDefinitionsApiDoc (+3 path templates in both editions):
        // /api/baselines/definitions (GET/POST), /api/baselines/definitions/{slug} (PATCH/DELETE),
        // /api/baselines/definitions/sync (POST) -> enterprise 874 / open 483.
        // 2.7.3-rc.5 Enterprise Baselining Maturity (+5 path templates in both editions):
        // /api/baselines/health (GET), /api/baselines/entity-tags (GET/POST),
        // /api/baselines/entity-tags/{id} (DELETE), /api/baselines/change-windows (GET/POST),
        // /api/baselines/change-windows/{id} (DELETE) -> enterprise 879 / open 488.
        // 2.7.4 Wave C (NAN-6155 / NAN-6158, enterprise only, +2 path templates):
        // GET /api/cases/{id}/entity-graph and POST /api/cases/{id}/closure-summary/draft
        // -> enterprise 881 / open 488.
        // v2.7.4 NAN-6167 Per-Stratum Shadow Quantile Calibration (+3 path templates in both editions):
        // /api/baselines/{id}/calibration (GET), /api/rules/{id}/calibration (GET),
        // /api/calibration/summary (GET) -> enterprise 884 / open 491.
        // NAN-6185 Cloudflare-safe async job polling (+1 open-core /api/parsers/forge/jobs/{job_id},
        // +1 enterprise /api/hunts/profile/run/jobs/{job_id}) -> enterprise 886 / open 492.
        // NAN-6186 Pre-save pull test + log source dependents (+3 path templates in both editions):
        // POST /api/connector-feeds/test, GET /api/log-sources/{id}/dependents,
        // GET /api/log-sources/dependents-preview -> enterprise 889 / open 495.
        // v2.7.5 NAN-6215 Shadow Investigator 2.0 calibration & explicit human rulings (+2 enterprise paths):
        // GET /api/cases/shadow-calibration and POST /api/cases/{id}/ai-ruling -> enterprise 891.
        // v2.7.5 NAN-6217 Shadow Investigator 2.0 Devil's-Advocate Judge gauntlet (+1 enterprise path):
        // GET /api/cases/{id}/shadow-gauntlet -> enterprise 892.
        // v2.7.5 NAN-6242 Hunts Actors AI-managed auto-file (+1 enterprise path):
        // POST /api/hunts/campaign-candidates/auto-file -> enterprise 893.
        // v2.7.7 NAN-6284 Provider-agnostic Decision AI settings & probe (+2 enterprise paths):
        // GET/PUT /api/settings/decision-ai and POST /api/settings/decision-ai/test -> enterprise 895.
        // v2.7.7 NAN-6301 Single-use cryptographic user invite links (+4 shared paths in both editions):
        // POST /api/users/invite, POST /api/users/{id}/invite, POST /api/auth/invite/preview,
        // POST /api/auth/invite/accept -> enterprise 899 / open 501.
        // v2.7.8 NAN-6444 Detection rule canary attack fixtures replay (+1 shared path in both editions):
        // POST /api/rules/{id}/canaries/test -> enterprise 900 / open 503.
        // v2.7.8 NAN-6442 Unified Customer Git/GitHub SIEM Integration (+8 shared paths in both editions):
        // /api/git/integrations, /api/git/integrations/{id}, /test, /sync, /runs,
        // /github-app/manifest, /github-app/callback, /api/webhooks/github -> enterprise 908 / open 511.
        // v2.7.8 NAN-6445 Tier-1 Decision AI deterministic 5% blind audit precision (+1 enterprise path):
        // GET /api/settings/decision-ai/audit-precision -> enterprise 909 / open 511.
        // v2.7.8 NAN-6446 Progressive Crystallization scorecard (+1 enterprise path):
        // GET /api/tuning/scorecard -> enterprise 910 / open 511.
        // v2.7.8 NAN-6456 Enterprise UI Self-Upgrades (+7 enterprise paths via extension_api_docs):
        // GET /api/system/updates/status, POST /api/system/updates/preflight,
        // POST /api/system/updates/start, GET /api/system/updates/runs,
        // GET /api/system/updates/runs/{id}, POST /api/system/updates/runs/{id}/rollback,
        // POST /api/system/updates/runs/{id}/resume -> enterprise 917 (open unchanged).
        // v2.7.8 NAN-6447 Expiring rule exception leases (+4 enterprise paths):
        // GET /api/tuning/exceptions, POST /api/tuning/exceptions/{id}/renew,
        // POST /api/tuning/exceptions/{id}/keep-permanent, POST /api/tuning/exceptions/{id}/remove
        // -> enterprise 921 / open 511.
        // v2.7.10 NAN-6533 Near-Real-Time Entity Fusion Settings & Case Wall Timeline (+2 enterprise paths):
        // GET/PUT /api/hunts/nrt-settings, GET /api/cases/{id}/fusion-timeline
        // -> enterprise 923 / open 511.
        #[cfg(feature = "enterprise")]
        let min_paths = 923;
        #[cfg(not(feature = "enterprise"))]
        // Open core excludes the hunts, playbooks and AI tuning surfaces along
        // with their enterprise-only relations (481 -> 415), plus NAN-5044's
        // owner-clamp path: 415 + 1 = 416; NAN-5204's two backup-status
        // paths: 416 + 2 = 418; NAN-5217's three ingestion-pause paths: 421;
        // NAN-5272 drops /api/sigma/convert: 420; NAN-5279 adds
        // /api/log-sources/delivery-status: 421. NAN-5132's two deploy-job
        // GETs: 423. NAN-5285's install-lease template: 424. NAN-5443's
        // lookup URL allowlist template: 425. NAN-5445 moves the five
        // storage-tiering paths to enterprise: 420.
        // NAN-5450's disk-alert: 421. NAN-5485's field inventory: 422.
        // NAN-5548's webhook event-types list: 423.
        // NAN-5575's two sql-to-npl search paths: 425.
        // NAN-5678's log-source bulk delete: 426.
        // NAN-5724's /api/system/deployment: 427.
        // NAN-5810 review P1-1's install-lease/v3 template: 428.
        // NAN-5903's /api/connector-feeds/plan: 429.
        // NAN-6099 registers ParsersForgeApiDoc (+10), StorageMigrationApiDoc (+5),
        // and /api/detections/{id}/circuit-breaker/reset (+1): 445.
        // NAN-6107 registers /api/parsers/forge/profiles and /api/parsers/forge/profiles/sync (+2): 447.
        // NAN-6112's two saved Add Feed session templates (+2): 449.
        // NAN-6110's agent-models recommended + reset are enterprise-only.
        // Internal ClickHouse -> nanostore cutover backfill auto-start & rollback pause (+2): 451.
        // Proactive 85% headroom report adds GET /api/system/headroom (+1): 452.
        // POST /api/admin/storage-migration/dismiss (+1): 453.
        // EtchImpactApiDoc registers 8 /api/parsers/forge/proposals* paths in both editions (+8): 461.
        // DashboardsApiDoc adds POST /api/dashboards/panels/batch-query in both editions (+1): 462.
        // ParsersForgeApiDoc adds /api/parsers/forge/compile-ir & /schema in both editions (+2): 464.
        // LogSourcesApiDoc adds POST /api/log-sources/test-vrl-batch in both editions (+1): 465.
        // SourceOnboardingApiDoc (+3) & SiemMigrationApiDoc (+5) in both editions (+8): 473.
        // BaselinesApiDoc (+7) in both editions: 480.
        // BaselineDefinitionsApiDoc (+3) in both editions: 483.
        // 2.7.3-rc.5 Enterprise Baselining Maturity (+5) in both editions: 488.
        // v2.7.4 NAN-6167 Per-Stratum Shadow Quantile Calibration (+3) in both editions: 491.
        // NAN-6185 Cloudflare-safe async forge job poll (/api/parsers/forge/jobs/{job_id}): 492.
        // NAN-6186 Pre-save pull test + log source dependents (+3) in both editions: 495.
        // v2.7.4 NAN-6187 Per-Source Health Alert Rules (+1) in both editions: 496.
        // NAN-6207 Stratified live-shape samples endpoint (GET /api/parsers/forge/samples) (+1): 497.
        // v2.7.7 NAN-6301 Single-use cryptographic user invite links (+4 shared paths): 501.
        // NAN-6308 PUT /api/dashboards/{id}/owner (+1) in both editions: 502.
        // v2.7.8 NAN-6444 POST /api/rules/{id}/canaries/test (+1) in both editions: 503.
        // v2.7.8 NAN-6442 Unified Customer Git/GitHub SIEM Integration (+8) in both editions: 511.
        let min_paths = 511;

        assert!(
            path_count >= min_paths,
            "Expected at least {min_paths} paths, got {path_count}"
        );
        #[cfg(feature = "enterprise")]
        assert!(
            !spec.paths.paths.contains_key("/api/airgap/license/import"),
            "generic content-bundle keys must not be exposed as a license authority"
        );
    }

    /// NAN-1918: the quarantine listing is the only operator-visible surface
    /// for mappings a catalog sync dropped. If it silently falls out of the
    /// spec it also falls out of the generated client.
    #[test]
    fn verify_mitre_quarantine_path_is_documented() {
        let spec = build_openapi();
        assert!(
            spec.paths.paths.contains_key("/api/mitre/quarantine"),
            "GET /api/mitre/quarantine must be registered in MitreApiDoc"
        );
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_rule_exception_ttl_paths_are_documented() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize generated spec");
        assert!(
            spec["paths"]["/api/tuning/exceptions"]["get"].is_object(),
            "GET /api/tuning/exceptions must be documented"
        );
        for path in [
            "/api/tuning/exceptions/{id}/renew",
            "/api/tuning/exceptions/{id}/keep-permanent",
            "/api/tuning/exceptions/{id}/remove",
        ] {
            assert!(
                spec["paths"][path]["post"].is_object(),
                "POST {path} must be documented"
            );
        }
        assert!(
            spec["components"]["schemas"]["ApproveProposalRequest"]["properties"]["ttl_days"]
                .is_object(),
            "ApproveProposalRequest.ttl_days must be documented in OpenAPI"
        );
    }

    #[test]
    fn verify_system_headroom_path_is_documented() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize generated spec");
        let op = &spec["paths"]["/api/system/headroom"]["get"];
        assert!(
            op.is_object(),
            "GET /api/system/headroom must be registered in SystemHeadroomApiDoc"
        );
        assert!(
            op["responses"]["403"]["description"]
                .as_str()
                .is_some_and(|d| d.contains("settings:system")),
            "GET /api/system/headroom must document admin settings:system 403"
        );
        for schema in ["HeadroomReport", "HeadroomItem", "HeadroomStatus", "HeadroomCategory"] {
            assert!(
                spec["components"]["schemas"].get(schema).is_some(),
                "OpenAPI spec missing schema {schema}"
            );
        }
    }

    #[test]
    fn verify_nan_6099_forge_migration_and_breaker_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/parsers/forge/profile",
            "/api/parsers/forge/compile-ir",
            "/api/parsers/forge/schema",
            "/api/parsers/forge/synth",
            "/api/parsers/forge/validate",
            "/api/parsers/forge/promote",
            "/api/parsers/forge/repair",
            "/api/parsers/forge/status",
            "/api/parsers/forge/samples",
            "/api/parsers/forge/jobs/{job_id}",
            "/api/parsers/forge/profiles",
            "/api/parsers/forge/profiles/sync",
            "/api/parsers/forge/{name}/revisions",
            "/api/parsers/forge/{name}/rollback",
            "/api/parsers/forge/{name}/status",
            "/api/parsers/forge/{name}",
            "/api/admin/storage-migration/status",
            "/api/admin/storage-migration/start",
            "/api/admin/storage-migration/pause",
            "/api/admin/storage-migration/prioritize",
            "/api/admin/storage-migration/throttle",
            "/api/admin/storage-migration/dismiss",
            "/api/internal/storage-migration/start",
            "/api/internal/storage-migration/pause",
            "/api/detections/{id}/circuit-breaker/reset",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered in build_openapi()"
            );
        }
    }

    #[test]
    fn verify_etch_impact_proposal_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/parsers/forge/proposals",
            "/api/parsers/forge/proposals/preview",
            "/api/parsers/forge/proposals/{id}",
            "/api/parsers/forge/proposals/{id}/migrate",
            "/api/parsers/forge/proposals/{id}/items/{item_id}",
            "/api/parsers/forge/proposals/{id}/approve",
            "/api/parsers/forge/proposals/{id}/reject",
            "/api/parsers/forge/proposals/{id}/rollback",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered via EtchImpactApiDoc in build_openapi()"
            );
        }
        let components = spec.components.expect("spec should have components");
        for schema in [
            "EtchFieldDiff",
            "EtchValidationReport",
            "EtchChangeProposal",
            "EtchImpactItem",
            "ListProposalsResponse",
            "ProposalDetailResponse",
            "PreviewImpactResponse",
            "MigrateProposalResponse",
            "UpdateImpactItemQueryResponse",
            "ApproveProposalResponse",
            "RejectProposalResponse",
            "RollbackProposalResponse",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing EtchImpactApiDoc schema {schema}"
            );
        }
    }

    #[test]
    fn verify_baseline_definitions_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/baselines/definitions",
            "/api/baselines/definitions/{slug}",
            "/api/baselines/definitions/sync",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered via BaselineDefinitionsApiDoc in build_openapi()"
            );
        }
        let components = spec.components.expect("spec should have components");
        for schema in [
            "BaselineDefinitionOrigin",
            "BaselineDefinitionMode",
            "BaselineWhereOp",
            "BaselineNormalizer",
            "BaselineDefinitionSpec",
            "BaselineDefinitionItem",
            "BaselineChannelSyncStatus",
            "BaselineDefinitionsListResponse",
            "CreateBaselineDefinitionRequest",
            "UpdateBaselineDefinitionRequest",
            "SyncBaselineDefinitionsResponse",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing BaselineDefinitionsApiDoc schema {schema}"
            );
        }
    }

    /// A duplicated `#[test]` attribute on the test above had been absorbing
    /// this one's, so from the day it was written until NAN-2055 this assertion
    /// never ran and the compiler reported it only as dead code. Restored.
    #[test]
    fn verify_openapi_has_security_schemes() {
        let spec = build_openapi();
        let components = spec.components.expect("spec should have components");
        assert!(
            components.security_schemes.contains_key("bearer_auth"),
            "Should have bearer_auth scheme"
        );
        assert!(
            components.security_schemes.contains_key("api_key"),
            "Should have api_key scheme"
        );
    }

    /// NAN-5412 — the Swagger UI router actually serves the page, its bundled
    /// assets and the spec it points at. A utoipa-swagger-ui major can move
    /// the embedded asset layout or the config route without a compile error.
    #[tokio::test]
    async fn verify_swagger_ui_serves_page_assets_and_spec() {
        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use tower::util::ServiceExt;

        let app: axum::Router = axum::Router::new().merge(swagger_ui());
        let fetch = |uri: &'static str| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                let body = to_bytes(response.into_body(), 64 * 1024 * 1024).await.unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };

        let (status, page) = fetch("/swagger-ui/").await;
        assert_eq!(status, StatusCode::OK, "/swagger-ui/ must render");
        assert!(page.contains("swagger-ui"), "index page is not the Swagger UI");
        let (status, bundle) = fetch("/swagger-ui/swagger-ui-bundle.js").await;
        assert_eq!(status, StatusCode::OK, "embedded Swagger UI bundle missing");
        assert!(bundle.len() > 100_000, "Swagger UI bundle is suspiciously small");
        let (status, init) = fetch("/swagger-ui/swagger-initializer.js").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            init.contains("/api-docs/openapi.json"),
            "the UI no longer points at the served spec"
        );
        let (status, spec) = fetch("/api-docs/openapi.json").await;
        assert_eq!(status, StatusCode::OK, "spec route must serve");
        let spec: serde_json::Value = serde_json::from_str(&spec).expect("served spec is JSON");
        assert_eq!(spec["openapi"], "3.1.0");
        assert!(spec["paths"].as_object().is_some_and(|p| !p.is_empty()));
    }

    /// NAN-5412 — OpenAPI 3.1 makes `description` REQUIRED on every Response
    /// Object. utoipa 5 emitted `"description": ""` for a response annotated
    /// without one; utoipa 6 omits the key, so an undescribed
    /// `(status = 200, body = T)` now yields an invalid spec that strict
    /// generators and validators reject. Every response must say what it means.
    #[test]
    fn verify_every_response_has_a_description() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize spec");
        let mut missing = Vec::new();
        for (path, item) in spec["paths"].as_object().expect("paths object") {
            for (method, op) in item.as_object().expect("path item object") {
                let Some(responses) = op.get("responses").and_then(|r| r.as_object()) else {
                    continue;
                };
                for (status, response) in responses {
                    // A `$ref` response inherits its description from the component.
                    if response.get("$ref").is_some() {
                        continue;
                    }
                    let described = response
                        .get("description")
                        .and_then(|d| d.as_str())
                        .is_some_and(|d| !d.trim().is_empty());
                    if !described {
                        missing.push(format!("{} {path} {status}", method.to_uppercase()));
                    }
                }
            }
        }
        missing.sort();
        assert!(
            missing.is_empty(),
            "{} response(s) have no description, which OpenAPI 3.1 requires. Add \
             `description = \"...\"` to each `(status = ..., ...)` entry:\n  {}",
            missing.len(),
            missing.join("\n  ")
        );
    }

    #[test]
    fn verify_ingestion_updates_document_optimistic_concurrency() {
        let spec = build_openapi();

        for path in ["/api/source-configurations/{id}", "/api/log-sources/{id}"] {
            let operation = spec
                .paths
                .get_path_operation(path, HttpMethod::Put)
                .unwrap_or_else(|| panic!("missing PUT operation for {path}"));
            assert!(
                operation.responses.responses.contains_key("409"),
                "{path} must document stale expected_updated_at as 409 Conflict"
            );
        }

        let components = spec.components.expect("spec should have components");
        for schema_name in ["UpdateSourceConfiguration", "UpdateLogSource"] {
            let schema = components
                .schemas
                .get(schema_name)
                .unwrap_or_else(|| panic!("missing {schema_name} schema"));
            let schema = serde_json::to_value(schema).expect("serialize OpenAPI schema");
            assert!(
                schema.pointer("/properties/expected_updated_at").is_some(),
                "{schema_name} must expose expected_updated_at"
            );
        }
    }

    #[test]
    fn verify_source_config_credential_use_contract() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize OpenAPI");
        for (path, method) in [
            ("/api/source-configurations", "post"),
            ("/api/source-configurations/{id}", "put"),
            ("/api/source-configurations/{id}/deploy", "post"),
            ("/api/source-configurations/deploy-all", "post"),
        ] {
            let description = spec["paths"][path][method]["responses"]["403"]["description"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} must document its 403 response"));
            assert!(
                description.contains("credentials:use"),
                "{method} {path} must document the credentials:use requirement"
            );
        }
    }

    /// NAN-2243 — the recon contract that keeps an agent's context intact.
    ///
    /// Both halves of this are spec-level facts a generated MCP client reads,
    /// and both regressed into a 371 KB tool result the last time they were
    /// only documented in prose:
    ///
    ///   1. `profile/surface` takes a `detail` parameter and its DEFAULT is the
    ///      bounded summary. A caller that says nothing must not get the matrix.
    ///   2. `census` and `huntable_surface` are not required on a save. They are
    ///      the deterministic halves; the agent authors neither, and requiring
    ///      them is what made it shuttle them back through its own context.
    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_recon_surface_is_bounded_by_default_and_the_save_needs_no_echo() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize OpenAPI");

        let parameters = spec["paths"]["/api/hunts/profile/surface"]["post"]["parameters"]
            .as_array()
            .expect("profile/surface must document its query parameters");
        let detail = parameters
            .iter()
            .find(|parameter| parameter["name"] == "detail")
            .expect("profile/surface must expose a `detail` parameter");
        assert_eq!(detail["in"], "query", "{detail}");
        assert_ne!(
            detail["required"], serde_json::json!(true),
            "`detail` must be optional — its default is the whole point: {detail}"
        );

        // The save's two deterministic halves are optional. `required` is either
        // absent entirely or names neither.
        let required = spec["components"]["schemas"]["SaveProfileRequest"]["required"].clone();
        let required: Vec<&str> = required
            .as_array()
            .map(|names| names.iter().filter_map(|n| n.as_str()).collect())
            .unwrap_or_default();
        for half in ["census", "huntable_surface"] {
            assert!(
                !required.contains(&half),
                "SaveProfileRequest must not require `{half}` — the server recomputes it.                  required = {required:?}"
            );
        }
        // And the judgement half it DOES author is still required, so an empty
        // body is not a valid profile.
        assert!(
            required.contains(&"fingerprint"),
            "SaveProfileRequest must still require the fingerprint: {required:?}"
        );
    }

    /// NAN-2270 — two handler modules may not name two DIFFERENT schemas the
    /// same thing.
    ///
    /// `merge_sub_docs` merges with `extend`, so a duplicate name is resolved by
    /// merge order and the loser vanishes without a word. That is not a
    /// hypothetical: `hunts::ListSuppressionsResponse` (`Vec<HuntSuppression>`)
    /// and `siem_health_suppressions::ListSuppressionsResponse`
    /// (`Vec<FindingSuppression>`) collided, and because SIEM health merges
    /// later, the spec claimed `/api/hunts/suppressions` returns
    /// `FindingSuppression`. The generated TypeScript then repeated it.
    ///
    /// Nothing downstream can catch this — the spec stays internally consistent
    /// and both drift gates pass, because the wrong contract is generated
    /// faithfully from the wrong spec. It has to be caught at the merge.
    ///
    /// The baseline this test shipped with (15 more collisions, 9 of them
    /// enterprise-only) is now empty: every one was resolved with
    /// `#[schema(as = …)]`, which renames the SCHEMA without touching the Rust
    /// type. Duplicate Rust names across modules are fine — it is only the
    /// OpenAPI component registry that is flat.
    #[test]
    fn verify_no_schema_name_collisions() {
        use std::collections::HashMap;

        let mut seen: HashMap<String, serde_json::Value> = HashMap::new();
        let mut conflicts: Vec<String> = Vec::new();

        for sub in sub_docs() {
            let Some(components) = sub.components else {
                continue;
            };
            for (name, schema) in components.schemas {
                let rendered =
                    serde_json::to_value(&schema).expect("serialize schema for comparison");
                match seen.get(&name) {
                    // Same name, same definition: harmless — a shared type
                    // pulled into two sub-docs resolves to one entry.
                    Some(existing) if *existing == rendered => {}
                    Some(_) => conflicts.push(name.clone()),
                    None => {
                        seen.insert(name, rendered);
                    }
                }
            }
        }

        conflicts.sort();
        conflicts.dedup();

        assert!(
            conflicts.is_empty(),
            "these schema names are defined DIFFERENTLY by more than one handler module, so the \
             later merge silently overwrites the earlier one and its endpoints end up documented \
             with the wrong body: {conflicts:?}\n\n\
             Fix with `#[schema(as = QualifiedName)]` on the less canonical type — that renames \
             the SCHEMA only, leaving the Rust type and every import untouched. Do NOT add an \
             exemption list."
        );
    }

    /// NAN-2271 — `docs/api/openapi.json` is the PUBLISHED API reference, a
    /// committed artifact of `tools/export-openapi.sh`. Nothing regenerated it,
    /// and nothing failed when it wasn't: it drifted to 74 paths and 174
    /// schemas behind the code before anyone noticed. Whole product surfaces —
    /// Active Hunter, observability, reports, source scopes, trace search —
    /// were simply absent from the docs.
    ///
    /// STRUCTURAL, not byte-exact, and deliberately so. Byte-exactness would
    /// force a 1.7 MB regeneration for a one-word description edit, and that
    /// churn is what gets a gate switched off. Comparing the path and schema
    /// SETS catches the failure that actually happened (endpoints missing
    /// entirely) without punishing field-level annotation work.
    ///
    /// Open build only: the script exports with default features, so under
    /// `--features enterprise` the fresh spec legitimately carries ~143 extra
    /// paths and comparing them would be meaningless.
    #[test]
    #[cfg(not(feature = "enterprise"))]
    fn verify_published_api_docs_are_current() {
        // `tools/sync-to-nano-mirror.sh` deletes ITSELF along with docs/, so its
        // absence is a precise "this tree was stripped" signal. Keyed on that
        // rather than on the spec being missing — a missing spec is exactly the
        // failure this test exists to catch, and must never be self-excusing.
        let repo_root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        if !std::path::Path::new(&format!("{repo_root}/tools/sync-to-nano-mirror.sh")).is_file() {
            eprintln!("skipping published API docs check: stripped tree (mirror)");
            return;
        }

        let committed_path = format!("{repo_root}/docs/api/openapi.json");
        let raw = std::fs::read_to_string(&committed_path).unwrap_or_else(|err| {
            panic!(
                "read published API spec {committed_path}: {err}\n\n\
                 This is a full checkout, so the file should be here. Regenerate it:\n  \
                 bash tools/export-openapi.sh"
            )
        });
        let committed: serde_json::Value =
            serde_json::from_str(&raw).expect("parse published API spec");
        let fresh = serde_json::to_value(build_openapi()).expect("serialize fresh spec");

        /// Sorted keys of the object at `pointer`, empty when absent.
        fn keys_at(spec: &serde_json::Value, pointer: &str) -> Vec<String> {
            let mut v: Vec<String> = spec
                .pointer(pointer)
                .and_then(|n| n.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            v.sort();
            v
        }

        let committed_paths = keys_at(&committed, "/paths");
        let fresh_paths = keys_at(&fresh, "/paths");
        let committed_schemas = keys_at(&committed, "/components/schemas");
        let fresh_schemas = keys_at(&fresh, "/components/schemas");

        // An empty side would make every comparison below pass or fail
        // vacuously; both specs must actually have content.
        assert!(
            !fresh_paths.is_empty() && !committed_paths.is_empty(),
            "one side has no paths at all (committed {}, fresh {}) — the comparison would be \
             meaningless",
            committed_paths.len(),
            fresh_paths.len()
        );

        let missing_paths: Vec<&String> =
            fresh_paths.iter().filter(|p| !committed_paths.contains(p)).collect();
        let stale_paths: Vec<&String> =
            committed_paths.iter().filter(|p| !fresh_paths.contains(p)).collect();
        let missing_schemas: Vec<&String> =
            fresh_schemas.iter().filter(|s| !committed_schemas.contains(s)).collect();
        let stale_schemas: Vec<&String> =
            committed_schemas.iter().filter(|s| !fresh_schemas.contains(s)).collect();

        assert!(
            missing_paths.is_empty()
                && stale_paths.is_empty()
                && missing_schemas.is_empty()
                && stale_schemas.is_empty(),
            "docs/api/openapi.json is STALE — the published API reference no longer matches the \
             code.\n\n\
             undocumented endpoints ({}): {missing_paths:?}\n\
             documented but gone ({}): {stale_paths:?}\n\
             undocumented schemas ({}): {missing_schemas:?}\n\
             documented but gone ({}): {stale_schemas:?}\n\n\
             Regenerate:\n  bash tools/export-openapi.sh\n\n\
             Then skim the diff — a newly appearing path is a surface you are about to publish.",
            missing_paths.len(),
            stale_paths.len(),
            missing_schemas.len(),
            stale_schemas.len(),
        );
    }

    /// NAN-2263 / NAN-2312 — the desktop's hunting and playbook-library
    /// TypeScript is GENERATED from
    /// `nano-desktop/openapi/hunts-wire.json`. If the server's wire shapes move
    /// and that file does not, the desktop compiles against a contract the
    /// server no longer honours — which is exactly how ~30 silent mismatches
    /// shipped with a green suite. This test regenerates the scoped spec and
    /// fails when the committed copy differs.
    ///
    /// The committed file lives in `nano-desktop/`, which the open-core strip
    /// removes (`tools/sync-to-nano-mirror.sh`), so — like
    /// `verify_log_source_transport_ownership_contract` (NAN-2169) — the file
    /// is read at RUNTIME and only a genuinely absent file skips the
    /// comparison. Any other IO error stays loud.
    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_desktop_wire_spec_is_current() {
        let generated = desktop_wire_spec();

        // Sanity floors first, so an over-narrow filter cannot make the
        // comparison below pass vacuously (an empty spec matching an empty
        // file guarantees nothing).
        let path_count = generated["paths"].as_object().map_or(0, |m| m.len());
        assert!(
            path_count >= 22,
            "desktop wire spec collapsed to {path_count} paths — the path filter broke"
        );
        for schema in [
            "Hunt",
            "HuntSummary",
            "HuntLead",
            "HuntLeadDetail",
            "HuntSweep",
            "HuntRuleIdea",
            "HuntSuppression",
            "HuntKnowledge",
            "HuntProfile",
            "ListLeadsResponse",
            "ListRuleIdeasResponse",
            "ParsedStepTree",
            "TrailStep",
            "Contribution",
            "CensusRow",
            "OrgFingerprint",
            "HuntableSurface",
            "PlaybookRepository",
            "ListPlaybookRepositoriesResponse",
            "SyncAndImportResponse",
        ] {
            assert!(
                generated["components"]["schemas"].get(schema).is_some(),
                "desktop wire spec lost schema {schema}"
            );
        }

        let committed_path =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../nano-desktop/openapi/hunts-wire.json");
        // Skip ONLY in the stripped mirror, which is identified by the whole
        // `nano-desktop/` tree being gone. A missing spec file inside a tree
        // that still HAS nano-desktop means the file was deleted or renamed —
        // that must fail, or the gate quietly becomes a no-op (the exact way
        // this check was already dead in CI).
        let desktop_root = concat!(env!("CARGO_MANIFEST_DIR"), "/../nano-desktop");
        if !std::path::Path::new(desktop_root).is_dir() {
            eprintln!(
                "skipping desktop wire spec drift check: {desktop_root} absent (open-core stripped tree)"
            );
            return;
        }
        let committed = std::fs::read_to_string(committed_path).unwrap_or_else(|err| {
            panic!(
                "read committed desktop wire spec {committed_path}: {err}\n\n\
                 nano-desktop/ exists, so this is NOT the stripped mirror — the spec was deleted \
                 or renamed. Regenerate it:\n  \
                 cargo run -p nanosiem-api --bin export_openapi -- --desktop-wire > nano-desktop/openapi/hunts-wire.json"
            )
        });
        let committed: serde_json::Value =
            serde_json::from_str(&committed).expect("parse committed desktop wire spec");

        // Value comparison, not text: `serde_json` map equality is
        // order-insensitive, so a feature set that changes key ordering
        // (preserve_order on/off) cannot fake drift.
        if committed != generated {
            panic!(
                "nano-desktop/openapi/hunts-wire.json is STALE — the server's desktop wire \
                 contract moved. Regenerate the spec and the TypeScript it feeds:\n\n  \
                 cargo run -p nanosiem-api --bin export_openapi -- --desktop-wire > nano-desktop/openapi/hunts-wire.json\n  \
                 (cd nano-desktop && npm run generate:api-types)\n\n\
                 then fix whatever the desktop compiler now rejects — each error is a real \
                 client/server mismatch, not noise."
            );
        }
    }

    #[test]
    fn verify_baselines_enterprise_maturity_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/baselines/health",
            "/api/baselines/entity-tags",
            "/api/baselines/entity-tags/{id}",
            "/api/baselines/change-windows",
            "/api/baselines/change-windows/{id}",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered via BaselinesApiDoc in build_openapi()"
            );
        }
        let components = spec.components.expect("spec should have components");
        for schema in [
            "BaselineHealthOverall",
            "RelationPrecisionHealth",
            "PackPrecisionHealth",
            "NoisyEntityHealth",
            "BaselineHealthResponse",
            "BaselineEntityTag",
            "BaselineEntityTagsListResponse",
            "UpsertBaselineEntityTagRequest",
            "BaselineChangeWindow",
            "BaselineChangeWindowsListResponse",
            "CreateBaselineChangeWindowRequest",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing BaselinesApiDoc schema {schema}"
            );
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_wave_c_case_entity_graph_and_closure_draft_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/cases/{id}/entity-graph",
            "/api/cases/{id}/closure-summary/draft",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered via CasesApiDoc in build_openapi()"
            );
        }
        let components = spec.components.expect("spec should have components");
        for schema in [
            "CaseEntityGraphResponse",
            "CaseEntityGraphNode",
            "CaseEntityGraphEdge",
            "CaseEntityGraphBaselineEpisode",
            "CaseStatusChangeResponse",
            "DraftClosureSummaryRequest",
            "DraftClosureSummaryResponse",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing CasesApiDoc Wave C schema {schema}"
            );
        }
    }

    #[test]
    fn verify_calibration_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/baselines/{id}/calibration",
            "/api/rules/{id}/calibration",
            "/api/calibration/summary",
        ] {
            assert!(
                spec.paths.paths.contains_key(expected),
                "{expected} must be registered via CalibrationApiDoc in build_openapi()"
            );
        }
        let components = spec.components.expect("spec should have components");
        for schema in [
            "CalibrationTargetKind",
            "CalibrationUnit",
            "CadenceBand",
            "EntityTier",
            "StratumFallbackLevel",
            "StratumKey",
            "CalibrationQuantiles",
            "CalibrationReadiness",
            "BaselineCalibrationResponse",
            "RuleCalibrationResponse",
            "CalibrationSummaryItem",
            "CalibrationSummaryResponse",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing CalibrationApiDoc schema {schema}"
            );
        }
        // P2-25: Verify `StratumKey` exposes OCSF `logSource` (never UDM `sourceType`).
        let stratum_json = serde_json::to_string(
            components
                .schemas
                .get("StratumKey")
                .expect("StratumKey schema present"),
        )
        .expect("serialize StratumKey schema");
        assert!(
            stratum_json.contains("\"logSource\""),
            "StratumKey schema must expose OCSF logSource: {stratum_json}"
        );
        assert!(
            !stratum_json.contains("\"sourceType\""),
            "StratumKey schema must not expose legacy sourceType: {stratum_json}"
        );
    }

    #[test]
    fn verify_log_source_volume_bands_and_alerts_paths_are_documented() {
        let spec = build_openapi();
        let path = "/api/log-sources/{id}/health-alerts";
        assert!(
            spec.paths.paths.contains_key(path),
            "{path} must be registered via LogSourceAlertsApiDoc in build_openapi()"
        );
        let item = &spec.paths.paths[path];
        assert!(item.get.is_some(), "GET {path} must be documented");
        assert!(item.put.is_some(), "PUT {path} must be documented");

        let components = spec.components.expect("spec should have components");
        for schema in [
            "SourceHourlyBucket",
            "SmartSourceHealthState",
            "LogSourceHealthAlertConfig",
            "UpdateLogSourceHealthAlertRequest",
            "LogSourceHealthAlertKind",
            "LogSourceConnectStatus",
            "LogSourceHealthSeries",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing NAN-6187 schema {schema}"
            );
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_nan_6215_shadow_calibration_paths_are_documented() {
        let spec = build_openapi();
        let cal = spec
            .paths
            .paths
            .get("/api/cases/shadow-calibration")
            .expect("GET /api/cases/shadow-calibration must be registered in CasesApiDoc");
        assert!(cal.get.is_some(), "GET /api/cases/shadow-calibration must be documented");

        let ruling = spec
            .paths
            .paths
            .get("/api/cases/{id}/ai-ruling")
            .expect("POST /api/cases/{id}/ai-ruling must be registered in CasesApiDoc");
        assert!(ruling.post.is_some(), "POST /api/cases/{{id}}/ai-ruling must be documented");

        let components = spec.components.expect("spec should have components");
        for schema in [
            "ReliabilityBucket",
            "AutonomyGateDirection",
            "HumanRuling",
            "RulingSource",
            "ShadowCalibrationThresholds",
            "WilsonGateEvaluation",
            "ShadowDispositionCalibration",
            "ShadowModelCalibration",
            "ShadowCalibrationReport",
            "ShadowVerdictRulingRecord",
            "RecordShadowAiRulingRequest",
            "RecordShadowAiRulingResponse",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing NAN-6215 schema {schema}"
            );
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_nan_6217_shadow_gauntlet_paths_are_documented() {
        let spec = build_openapi();
        let gauntlet = spec
            .paths
            .paths
            .get("/api/cases/{id}/shadow-gauntlet")
            .expect("GET /api/cases/{id}/shadow-gauntlet must be registered in CasesApiDoc");
        assert!(
            gauntlet.get.is_some(),
            "GET /api/cases/{{id}}/shadow-gauntlet must be documented"
        );

        let components = spec.components.expect("spec should have components");
        for schema in [
            "SecOpsProbeId",
            "ProbeStatus",
            "ProbeResult",
            "RequestedPivotKind",
            "RequestedPivot",
            "ShadowJudgeVerdictRecord",
            "ShadowGauntletReport",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing NAN-6217 schema {schema}"
            );
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_nan_6284_decision_ai_paths_are_documented() {
        let spec = build_openapi();
        let settings = spec
            .paths
            .paths
            .get("/api/settings/decision-ai")
            .expect("/api/settings/decision-ai must be registered in SettingsApiDoc");
        assert!(settings.get.is_some(), "GET /api/settings/decision-ai must be documented");
        assert!(settings.put.is_some(), "PUT /api/settings/decision-ai must be documented");

        let probe = spec
            .paths
            .paths
            .get("/api/settings/decision-ai/test")
            .expect("/api/settings/decision-ai/test must be registered in SettingsApiDoc");
        assert!(probe.post.is_some(), "POST /api/settings/decision-ai/test must be documented");

        let audit_precision = spec
            .paths
            .paths
            .get("/api/settings/decision-ai/audit-precision")
            .expect("/api/settings/decision-ai/audit-precision must be registered in SettingsApiDoc");
        assert!(
            audit_precision.get.is_some(),
            "GET /api/settings/decision-ai/audit-precision must be documented"
        );

        let components = spec.components.expect("spec should have components");
        for schema in [
            "DecisionAiProviderKind",
            "DecisionAiVerdict",
            "DecisionAiProbabilities",
            "DecisionAiProvenance",
            "DecisionAiSettingsResponse",
            "UpdateDecisionAiSettingsRequest",
            "TestDecisionAiRequest",
            "TestDecisionAiResponse",
            "DecisionAiAuditPrecisionResponse",
            "BlindAuditSurfacePrecision",
            "BlindAuditBySurface",
            "BlindAuditOverturnSummary",
            "BlindAuditSurface",
            "BlindAuditReviewerKind",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing NAN-6284 / NAN-6445 schema {schema}"
            );
        }

        // NAN-6445: DecisionAiProvenance includes `blind_audit_sample` and `original_tier1_verdict`.
        let prov_schema = serde_json::to_value(
            components
                .schemas
                .get("DecisionAiProvenance")
                .expect("DecisionAiProvenance schema"),
        )
        .expect("serialize DecisionAiProvenance schema");
        assert!(
            prov_schema["properties"].get("blind_audit_sample").is_some(),
            "DecisionAiProvenance schema missing blind_audit_sample: {prov_schema}"
        );
        assert!(
            prov_schema["properties"].get("original_tier1_verdict").is_some(),
            "DecisionAiProvenance schema missing original_tier1_verdict: {prov_schema}"
        );

        // NAN-6303: DecisionAiProviderKind enum includes `google_gemini` and `decisions_api`.
        let provider_schema = serde_json::to_value(
            components
                .schemas
                .get("DecisionAiProviderKind")
                .expect("DecisionAiProviderKind schema"),
        )
        .expect("serialize DecisionAiProviderKind schema");
        let variants = provider_schema["enum"]
            .as_array()
            .expect("DecisionAiProviderKind should serialize as enum array");
        for expected in ["cloudflare_workers_ai", "google_gemini", "decisions_api"] {
            assert!(
                variants.iter().any(|v| v.as_str() == Some(expected)),
                "DecisionAiProviderKind OpenAPI schema missing `{expected}`: {variants:?}"
            );
        }
    }

    #[test]
    fn verify_nan_6301_user_invite_paths_are_documented() {
        let spec = build_openapi();
        for expected in [
            "/api/users/invite",
            "/api/users/{id}/invite",
            "/api/auth/invite/preview",
            "/api/auth/invite/accept",
        ] {
            let item = spec
                .paths
                .paths
                .get(expected)
                .unwrap_or_else(|| panic!("{expected} must be registered in build_openapi()"));
            assert!(item.post.is_some(), "POST {expected} must be documented");
        }

        let components = spec.components.expect("spec should have components");
        for schema in [
            "InviteUserRequest",
            "RegenerateInviteRequest",
            "InviteUserResponse",
            "InvitePreviewRequest",
            "InvitePreviewResponse",
            "AcceptInviteRequest",
            "AcceptInviteResponse",
            "UserWithGroups",
        ] {
            assert!(
                components.schemas.contains_key(schema),
                "OpenAPI spec missing NAN-6301 schema {schema}"
            );
        }

        let collect_props = |schema_name: &str| -> std::collections::BTreeSet<String> {
            let val = serde_json::to_value(
                components
                    .schemas
                    .get(schema_name)
                    .unwrap_or_else(|| panic!("{schema_name} schema")),
            )
            .expect("serialize schema");
            let mut keys = std::collections::BTreeSet::new();
            if let Some(obj) = val.get("properties").and_then(|v| v.as_object()) {
                keys.extend(obj.keys().cloned());
            }
            if let Some(all_of) = val.get("allOf").and_then(|v| v.as_array()) {
                for branch in all_of {
                    if let Some(obj) = branch.get("properties").and_then(|v| v.as_object()) {
                        keys.extend(obj.keys().cloned());
                    }
                }
            }
            keys
        };

        let user_props = collect_props("User");
        let uwg_props = collect_props("UserWithGroups");
        assert!(uwg_props.contains("invite_pending"));
        assert!(uwg_props.contains("invite_expired"));
        assert!(user_props.contains("invite_expires_at") || uwg_props.contains("invite_expires_at"));
        assert!(
            !user_props.contains("invite_token_hash") && !uwg_props.contains("invite_token_hash"),
            "invite_token_hash must NEVER appear in OpenAPI User/UserWithGroups schemas"
        );
        assert!(
            !user_props.contains("password_hash") && !uwg_props.contains("password_hash"),
            "password_hash must NEVER appear in OpenAPI User/UserWithGroups schemas"
        );
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn verify_nrt_hunting_settings_and_case_fusion_timeline_paths_are_documented() {
        let spec = serde_json::to_value(build_openapi()).expect("serialize generated spec");
        assert!(
            spec["paths"]["/api/hunts/nrt-settings"]["get"].is_object(),
            "GET /api/hunts/nrt-settings must be documented"
        );
        assert!(
            spec["paths"]["/api/hunts/nrt-settings"]["put"].is_object(),
            "PUT /api/hunts/nrt-settings must be documented"
        );
        assert!(
            spec["paths"]["/api/cases/{id}/fusion-timeline"]["get"].is_object(),
            "GET /api/cases/{{id}}/fusion-timeline must be documented"
        );
        assert!(
            spec["components"]["schemas"]["NrtHuntingSettingsResponse"].is_object(),
            "NrtHuntingSettingsResponse schema must be registered"
        );
        assert!(
            spec["components"]["schemas"]["CaseFusionTimelineResponse"].is_object(),
            "CaseFusionTimelineResponse schema must be registered"
        );
    }
}
