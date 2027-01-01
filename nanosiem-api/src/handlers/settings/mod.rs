// SPDX-License-Identifier: AGPL-3.0-or-later

//! Settings endpoint handlers
//!
//! Split into focused submodules by domain:
//! - `retention` — PostgreSQL retention + ClickHouse storage
//! - `risk` — risk weight + decay + notable thresholds
//! - `tiering` — storage tiering status (enterprise, NAN-5445)
//! - `ai_providers` — multi-provider AI config, models, agents, catalog
//! - `operational` — org context, health monitoring, developer settings, search admission
//! - `webhooks` — webhook CRUD + test + deliveries
//! - `tier` — organization tier + usage

// AI provider credentials, agent-model bindings, and the model catalog all
// live in the enterprise meloD stack — they touch `state.melod_service` and
// `state.agent_config_registry`, both of which are cfg-gated. Open-core builds
// drop the entire `ai_providers` surface; the OpenAPI spec lists the same
// endpoints only on the enterprise build.
#[cfg(feature = "enterprise")]
pub(crate) mod ai_providers;
#[cfg(feature = "enterprise")]
pub(crate) mod decision_ai;
// NAN-3226: "Internal domains" (enterprise overlay migration 9000074).
#[cfg(feature = "enterprise")]
mod internal_domains;
pub mod etch_auto_heal;
mod ingestion;
mod operational;
mod retention;
mod risk;
#[cfg(feature = "enterprise")]
mod risk_enterprise;
mod tier;
// NAN-5445: storage tiering status is enterprise (stripped from the mirror).
#[cfg(feature = "enterprise")]
mod tiering;
mod webhooks;

#[cfg(feature = "enterprise")]
pub use ai_providers::*;
#[cfg(feature = "enterprise")]
pub use decision_ai::*;
#[cfg(feature = "enterprise")]
pub use internal_domains::*;
pub use etch_auto_heal::*;
pub use ingestion::*;
pub use operational::*;
pub use retention::*;
pub use risk::*;
#[cfg(feature = "enterprise")]
pub use risk_enterprise::*;
pub use tier::*;
#[cfg(feature = "enterprise")]
pub use tiering::*;
pub use webhooks::*;

use crate::error::ApiError;
use crate::state::AppState;

/// Guard: reject mutations when in managed deployment mode.
///
/// Only the `ai_providers` submodule consumes this in open-core builds —
/// keeping the cfg-gate avoids a dead-code warning when ai_providers is gated
/// out.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn check_not_managed(state: &AppState) -> Result<(), ApiError> {
    if state.config.deployment_mode.is_managed() {
        return Err(ApiError::Forbidden(
            "This setting is managed by the platform and cannot be modified. Contact support for changes.".to_string()
        ));
    }
    Ok(())
}

// ============================================================================
// OpenAPI Documentation
// ============================================================================

/// Settings API documentation
pub struct SettingsApiDoc;

#[cfg(feature = "enterprise")]
impl utoipa::OpenApi for SettingsApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use tiering::UpdateTieringRequest;
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(
            paths(
                retention::get_retention_config,
                retention::update_retention_config,
                retention::get_storage_stats,
                retention::run_retention_now,
                risk::get_risk_config,
                risk::update_risk_config,
                risk_enterprise::get_risk_decay_config,
                risk_enterprise::update_risk_decay_config,
                risk_enterprise::get_risk_notable_config,
                risk_enterprise::update_risk_notable_config,
                internal_domains::get_internal_domains,
                internal_domains::update_internal_domains,
                retention::get_storage_overview,
                ingestion::get_ingestion_pause,
                ingestion::pause_ingestion,
                ingestion::resume_ingestion,
                ingestion::ingest_admission,
                retention::get_clickhouse_storage_stats,
                retention::update_clickhouse_retention,
                retention::run_clickhouse_retention_now,
                tiering::get_tiering_config,
                tiering::update_tiering_config,
                tiering::set_tiering_credentials,
                tiering::test_tiering_connection,
                tiering::apply_tiering_config,
                tiering::get_tier_stats,
                operational::get_organizational_context,
                operational::update_organizational_context,
                // ai_providers + risk_decay endpoints below are enterprise-only.
                ai_providers::get_ai_availability,
                ai_providers::list_ai_providers,
                ai_providers::get_ai_provider,
                ai_providers::update_ai_provider,
                ai_providers::validate_ai_provider,
                ai_providers::discover_provider_models,
                ai_providers::list_agent_model_configs,
                ai_providers::get_recommended_agent_models,
                ai_providers::reset_agent_models_to_recommended,
                ai_providers::get_agent_model_config,
                ai_providers::update_agent_model_config,
                ai_providers::list_available_models,
                ai_providers::list_all_available_models,
                ai_providers::create_available_model,
                ai_providers::update_available_model,
                ai_providers::delete_available_model,
                ai_providers::sync_model_catalog,
                ai_providers::get_model_catalog_status,
                decision_ai::get_decision_ai_settings,
                decision_ai::update_decision_ai_settings,
                decision_ai::test_decision_ai_connection,
                decision_ai::get_decision_ai_audit_precision,
                operational::get_health_monitoring_settings,
                operational::update_health_monitoring_settings,
                operational::get_developer_settings,
                operational::update_developer_settings,
                webhooks::list_webhooks,
                webhooks::list_webhook_event_types,
                webhooks::create_webhook,
                webhooks::get_webhook,
                webhooks::update_webhook,
                webhooks::delete_webhook,
                webhooks::test_webhook,
                webhooks::list_webhook_deliveries,
                webhooks::get_notification_config,
                webhooks::update_notification_config,
                operational::get_search_admission_settings,
                operational::update_search_admission_settings,
                operational::get_search_query_limits,
                operational::update_search_query_limits,
                etch_auto_heal::get_etch_auto_heal_settings,
                etch_auto_heal::update_etch_auto_heal_settings,
                tier::get_tier_status,
                tier::set_tier,
                tier::update_tier_limits,
                tier::get_usage_history,
                tier::get_ai_usage_detail,
            ),
            components(
                schemas(
                    retention::RetentionConfigResponse,
                    retention::UpdateRetentionRequest,
                    retention::StorageStatsResponse,
                    risk::RiskConfigResponse,
                    risk::UpdateRiskConfigRequest,
                    risk_enterprise::RiskDecayConfigResponse,
                    risk_enterprise::UpdateRiskDecayConfigRequest,
                    nanosiem_core::risk::RiskNotableConfig,
                    nanosiem_core::risk::RiskNotableTypeThresholds,
                    nanosiem_core::internal_domains::store::InternalDomainsSettings,
                    nanosiem_core::internal_domains::store::InternalDomainsDistribution,
                    nanosiem_core::internal_domains::store::UpdateInternalDomainsRequest,
                    nanosiem_core::internal_domains::store::RefusedSuffix,
                    nanosiem_core::internal_domains::store::SuffixRefusal,
                    retention::StorageOverviewResponse,
                    retention::ClickHouseStorageStatsResponse,
                    retention::UpdateClickHouseRetentionRequest,
                    tiering::TieringConfigResponse,
                    tiering::TableTieringResponse,
                    UpdateTieringRequest,
                    tiering::SetTieringCredentialsRequest,
                    tiering::TieringConnectionTestResponse,
                    tiering::TierStatsResponse,
                    tiering::TierInfoResponse,
                    operational::OrganizationalContextResponse,
                    operational::UpdateOrganizationalContextApiRequest,
                    ai_providers::AiAvailabilityResponse,
                    ai_providers::ProviderCredentialsResponse,
                    ai_providers::UpdateProviderCredentialsRequest,
                    ai_providers::DiscoverModelsRequest,
                    ai_providers::DiscoverModelsResponse,
                    ai_providers::DiscoveredModelInfo,
                    ai_providers::AgentModelConfigResponse,
                    ai_providers::RecommendedAgentModelsResponse,
                    ai_providers::RecommendedAgentTierResponse,
                    ai_providers::ResetAgentModelsResponse,
                    ai_providers::UpdateAgentModelConfigRequest,
                    ai_providers::AvailableModelResponse,
                    ai_providers::CreateAvailableModelRequest,
                    ai_providers::UpdateAvailableModelRequest,
                    ai_providers::ModelApiType,
                    ai_providers::ModelCatalogSyncResponse,
                    ai_providers::ModelCatalogStatusResponse,
                    decision_ai::DecisionAiSettingsResponse,
                    decision_ai::UpdateDecisionAiSettingsRequest,
                    decision_ai::TestDecisionAiRequest,
                    decision_ai::TestDecisionAiResponse,
                    decision_ai::DecisionAiAuditPrecisionResponse,
                    decision_ai::BlindAuditSurfacePrecision,
                    decision_ai::BlindAuditBySurface,
                    decision_ai::BlindAuditOverturnSummary,
                    nanosiem_core::decision_ai::BlindAuditSurface,
                    nanosiem_core::decision_ai::BlindAuditReviewerKind,
                    nanosiem_core::decision_ai::DecisionAiProviderKind,
                    nanosiem_core::decision_ai::DecisionAiVerdict,
                    operational::HealthMonitoringSettingsResponse,
                    operational::UpdateHealthMonitoringSettingsRequest,
                    operational::DeveloperSettingsResponse,
                    operational::UpdateDeveloperSettingsRequest,
                    nanosiem_core::webhooks::WebhookResponse,
                    nanosiem_core::webhooks::CreateWebhookRequest,
                    nanosiem_core::webhooks::UpdateWebhookRequest,
                    nanosiem_core::webhooks::WebhookDeliveryLog,
                    webhooks::WebhookEventTypesResponse,
                    webhooks::WebhookEventTypeInfo,
                    nanosiem_core::webhooks::WebhookPayload,
                    nanosiem_core::webhooks::WebhookTestResult,
                    webhooks::NotificationConfigResponse,
                    webhooks::UpdateNotificationConfigRequest,
                    nanosiem_core::settings::SearchAdmissionConfig,
                    nanosiem_core::settings::SearchQueryLimitsConfig,
                    etch_auto_heal::EtchAutoHealSettingsResponse,
                    etch_auto_heal::UpdateEtchAutoHealSettingsRequest,
                    retention::DiskPressureStatusResponse,
                    ingestion::IngestionPauseStatusResponse,
                    ingestion::PauseIngestionRequest,
                    nanosiem_core::settings::IngestionPauseSource,
                    nanosiem_core::settings::IngestionGuardState,
                    tier::TierStatusResponse,
                    tier::TierUsageResponse,
                    tier::SetTierRequest,
                    nanosiem_core::TierLimits,
                    nanosiem_core::OrganizationTier,
                    nanosiem_core::Entitlement,
                    nanosiem_core::EntitlementEdition,
                    nanosiem_core::EntitlementOperator,
                    nanosiem_core::ApiAccessLevel,
                    nanosiem_core::AiModelTier,
                    nanosiem_core::AiUsage,
                    nanosiem_core::DailyUsage,
                    tier::AiUsageDetailResponse,
                    nanosiem_core::AgentUsage,
                    nanosiem_core::DailyAiUsage,
                    nanosiem_core::AiUsageEvent,
                    nanosiem_core::UpdateTierLimits,
                    nanosiem_core::TierLimitExceeded,
                    nanosiem_core::TierWarning,
                )
            ),
            tags(
                (name = "settings", description = "System settings and configuration management")
            )
        )]
        struct ApiDoc;

        ApiDoc::openapi()
    }
}

/// Open-core variant of `SettingsApiDoc`. Drops:
/// - the entire `ai_providers` surface (paths + schemas) since AI provider
///   configuration lives in the enterprise meloD stack
/// - the `risk-decay` TTL settings endpoints + schemas, which read/write
///   config consumed by `RiskAnalyticsService` (lifted to enterprise in
///   Phase 3.4 of NAN-744)
///
/// All other settings endpoints are identical to the enterprise variant.
#[cfg(not(feature = "enterprise"))]
impl utoipa::OpenApi for SettingsApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(
            paths(
                retention::get_retention_config,
                retention::update_retention_config,
                retention::get_storage_stats,
                retention::run_retention_now,
                risk::get_risk_config,
                risk::update_risk_config,
                retention::get_storage_overview,
                ingestion::get_ingestion_pause,
                ingestion::pause_ingestion,
                ingestion::resume_ingestion,
                ingestion::ingest_admission,
                retention::get_clickhouse_storage_stats,
                retention::update_clickhouse_retention,
                retention::run_clickhouse_retention_now,
                operational::get_organizational_context,
                operational::update_organizational_context,
                operational::get_health_monitoring_settings,
                operational::update_health_monitoring_settings,
                operational::get_developer_settings,
                operational::update_developer_settings,
                webhooks::list_webhooks,
                webhooks::list_webhook_event_types,
                webhooks::create_webhook,
                webhooks::get_webhook,
                webhooks::update_webhook,
                webhooks::delete_webhook,
                webhooks::test_webhook,
                webhooks::list_webhook_deliveries,
                webhooks::get_notification_config,
                webhooks::update_notification_config,
                operational::get_search_admission_settings,
                operational::update_search_admission_settings,
                operational::get_search_query_limits,
                operational::update_search_query_limits,
                etch_auto_heal::get_etch_auto_heal_settings,
                etch_auto_heal::update_etch_auto_heal_settings,
                tier::get_tier_status,
                tier::set_tier,
                tier::update_tier_limits,
                tier::get_usage_history,
                tier::get_ai_usage_detail,
            ),
            components(
                schemas(
                    retention::RetentionConfigResponse,
                    retention::UpdateRetentionRequest,
                    retention::StorageStatsResponse,
                    risk::RiskConfigResponse,
                    risk::UpdateRiskConfigRequest,
                    retention::StorageOverviewResponse,
                    retention::ClickHouseStorageStatsResponse,
                    retention::UpdateClickHouseRetentionRequest,
                    operational::OrganizationalContextResponse,
                    operational::UpdateOrganizationalContextApiRequest,
                    operational::HealthMonitoringSettingsResponse,
                    operational::UpdateHealthMonitoringSettingsRequest,
                    operational::DeveloperSettingsResponse,
                    operational::UpdateDeveloperSettingsRequest,
                    nanosiem_core::webhooks::WebhookResponse,
                    nanosiem_core::webhooks::CreateWebhookRequest,
                    nanosiem_core::webhooks::UpdateWebhookRequest,
                    nanosiem_core::webhooks::WebhookDeliveryLog,
                    webhooks::WebhookEventTypesResponse,
                    webhooks::WebhookEventTypeInfo,
                    nanosiem_core::webhooks::WebhookPayload,
                    nanosiem_core::webhooks::WebhookTestResult,
                    webhooks::NotificationConfigResponse,
                    webhooks::UpdateNotificationConfigRequest,
                    nanosiem_core::settings::SearchAdmissionConfig,
                    nanosiem_core::settings::SearchQueryLimitsConfig,
                    etch_auto_heal::EtchAutoHealSettingsResponse,
                    etch_auto_heal::UpdateEtchAutoHealSettingsRequest,
                    retention::DiskPressureStatusResponse,
                    ingestion::IngestionPauseStatusResponse,
                    ingestion::PauseIngestionRequest,
                    nanosiem_core::settings::IngestionPauseSource,
                    nanosiem_core::settings::IngestionGuardState,
                    tier::TierStatusResponse,
                    tier::TierUsageResponse,
                    tier::SetTierRequest,
                    nanosiem_core::TierLimits,
                    nanosiem_core::OrganizationTier,
                    nanosiem_core::Entitlement,
                    nanosiem_core::EntitlementEdition,
                    nanosiem_core::EntitlementOperator,
                    nanosiem_core::ApiAccessLevel,
                    nanosiem_core::AiModelTier,
                    nanosiem_core::AiUsage,
                    nanosiem_core::DailyUsage,
                    tier::AiUsageDetailResponse,
                    nanosiem_core::AgentUsage,
                    nanosiem_core::DailyAiUsage,
                    nanosiem_core::AiUsageEvent,
                    nanosiem_core::UpdateTierLimits,
                    nanosiem_core::TierLimitExceeded,
                    nanosiem_core::TierWarning,
                )
            ),
            tags(
                (name = "settings", description = "System settings and configuration management")
            )
        )]
        struct ApiDoc;

        ApiDoc::openapi()
    }
}

/// 403 for a caller limited to one tenant. Retention, storage tiering and
/// ingestion pauses act on every tenant's events at once (NAN-6308).
pub(crate) fn ensure_not_tenant_limited(
    auth: &crate::middleware::AuthContext,
) -> Result<(), crate::error::ApiError> {
    if auth.is_limited_to_one_tenant() {
        return Err(crate::error::ApiError::Forbidden(
            "This setting affects every tenant. Ask a platform administrator to change it."
                .to_string(),
        ));
    }
    Ok(())
}
