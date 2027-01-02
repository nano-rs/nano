// SPDX-License-Identifier: AGPL-3.0-or-later

use super::get_vector_config_dir;
use super::{AppState, TaskRegistry};

use nanosiem_core::audit::{AuditEmitter, AuditQueryService};
use nanosiem_core::auth::source_scope_resolver::SourceScopeResolver;
#[cfg(feature = "enterprise")]
use nanosiem_core::auth::{OidcRepository, OidcService};
use nanosiem_core::db::repository::SourceScopeRepository;
use nanosiem_core::db::{ClickHouseMigrator, DualPool, DualPoolConfig, DualPoolError};
use nanosiem_rules::detection::{MaterializedViewGenerator, SignalProcessor, SignalProcessorConfig};
use nanosiem_core::enrichment::{EnrichmentRepository, EnrichmentService};
use nanosiem_core::identity::{IdentityRepository, IdentitySyncService};
use nanosiem_core::inputlookup::{InputLookupConfig, InputLookupService};
use nanosiem_core::lookup::LookupService;
use nanosiem_core::onboarding::OnboardingRepository;
use nanosiem_core::prevalence::PrevalenceService;
#[cfg(feature = "enterprise")]
use nanosiem_rules::tuning::{NotificationService, TuningRepository};
use nanosiem_core::{
    generate_node_id, DiskPressureConfig, DiskPressureService, IpAllowlistService,
    LogTelemetryService, QueryLibraryRepository, SearchService,
};
use nanosiem_parsers::{LogSourceService, ParserService, SourceConfigService};
use nanosiem_rules::DetectionService;
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::cases::ShadowInvestigationService;
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::melod::{
    AgentConfigRegistry, MelodJobRepository, MelodService, MelodSessionRepository,
    WizardSessionRepository,
};
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::risk::RiskAnalyticsService;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::config::ApiConfig;

#[cfg(feature = "enterprise")]
const NANO_LICENSE_WITNESS_DIR_ENV: &str = "NANO_LICENSE_WITNESS_DIR";

/// Resolve the writable directory for the nanostore sovereign license `.license_witness` anchor.
/// Prefers `NANO_LICENSE_WITNESS_DIR` (dedicated writable volume/PVC on `nanosiem-api` &
/// `nanosiem-jobs`) and falls back to `NANO_OCSF_DATA_DIR` only when `NANO_LICENSE_WITNESS_DIR`
/// is unset or blank.
#[cfg(feature = "enterprise")]
fn resolve_nanostore_license_witness_dir(
    explicit_env: Option<&str>,
    fallback_data_dir: &std::path::Path,
) -> (std::path::PathBuf, bool) {
    if let Some(dir) = explicit_env.map(str::trim).filter(|v| !v.is_empty()) {
        return (std::path::PathBuf::from(dir), true);
    }
    (fallback_data_dir.to_path_buf(), false)
}

/// Build an optional read-only ClickHouse client for the one-time C05 license
/// witness handoff when cutting over in place from ClickHouse to NanoStore.
///
/// In-place cutover (`docker-compose.inplace-nanostore.yml` layered on top of
/// `docker-compose.opensource.yml`) inherits `CLICKHOUSE_URL` (plus
/// `CLICKHOUSE_DATABASE`, `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`), whereas pure
/// NanoStore deployments leave `CLICKHOUSE_URL` unset or blank. Because
/// `DualPool::new_without_clickhouse` binds its internal client to inert
/// `http://127.0.0.1:1`, this helper constructs the handoff client directly from
/// the inherited ClickHouse env vars via `clickhouse_transport::client()` (TLS
/// trust roots + LZ4 network compression pin).
#[cfg(feature = "enterprise")]
fn build_clickhouse_handoff_client_from_env<F>(lookup: F) -> Option<clickhouse::Client>
where
    F: Fn(&str) -> Option<String>,
{
    let url = lookup("CLICKHOUSE_URL")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;
    let database = lookup("CLICKHOUSE_DATABASE")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "nanosiem".to_string());
    let user = lookup("CLICKHOUSE_USER")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "nanosiem".to_string());
    let password = lookup("CLICKHOUSE_PASSWORD").unwrap_or_default();

    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    let mut client = nanosiem_core::db::clickhouse_transport::client()
        .with_url(&url)
        .with_database(&database)
        .with_user(&user)
        .with_setting("readonly", "1");
    if !password.is_empty() {
        client = client.with_password(&password);
    }
    Some(client)
}

/// Open the stateless `NanoOcsfBackend` when `NANO_OCSF_DATA_DIR` is configured.
///
/// Fail-closed: if `NANO_OCSF_DATA_DIR` is non-empty and the backend cannot be
/// opened (bad permissions, file instead of directory, corrupted manifest), boot
/// MUST return `Err` instead of silently falling back to a zombie state with
/// `nano_ocsf = None` and ClickHouse pointed at dead `http://127.0.0.1:1`.
fn open_nano_ocsf_from_env_value(
    ocsf_dir_env: Option<&str>,
) -> Result<
    (
        Option<Arc<nanosiem_search::NanoOcsfBackend>>,
        Option<std::path::PathBuf>,
    ),
    DualPoolError,
> {
    let Some(trimmed) = ocsf_dir_env.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok((None, None));
    };

    let data_dir_path = std::path::PathBuf::from(trimmed);
    match nanosiem_search::NanoOcsfBackend::open(&data_dir_path) {
        Ok(backend) => {
            let summary = backend.health_summary();
            tracing::info!(
                data_dir = %trimmed,
                segments = summary.segments,
                total_rows = summary.total_rows,
                "nanosiem-api mounted stateless nano-ocsf backend (zero ClickHouse prevalence & risk)"
            );
            Ok((Some(Arc::new(backend)), Some(data_dir_path)))
        }
        Err(e) => {
            tracing::error!(
                data_dir = %trimmed,
                error = %e,
                "Failed to open NANO_OCSF_DATA_DIR in nanosiem-api (fail-closed)"
            );
            Err(DualPoolError::ConfigError(format!(
                "Failed to open NANO_OCSF_DATA_DIR '{}' (fail-closed; refusing fallback to ClickHouse): {}",
                trimmed, e
            )))
        }
    }
}

/// Core [`DetectionService`] builder using a pre-configured [`SearchService`]
/// (with `NanoOcsfCoreSearchExecutor` already attached in `nanostore` mode) so
/// meloD `/api/melod/detection` validation and `/api/melod/detection/tune`
/// historical analysis never hit dead ClickHouse.
fn build_detection_service_core(
    dual_pool: &DualPool,
    lookup_service: LookupService,
    prevalence_service: PrevalenceService,
    profile: Arc<dyn nanosiem_core::schema::SchemaProfile>,
    search_service: SearchService,
) -> DetectionService {
    DetectionService::with_dual_pool_prevalence_and_profile(
        dual_pool,
        lookup_service,
        prevalence_service,
        profile,
    )
    .with_search_service(search_service)
}

/// Build the application [`DetectionService`] with webhooks attached on top of
/// [`build_detection_service_core`].
fn build_detection_service_with_search(
    dual_pool: &DualPool,
    lookup_service: LookupService,
    prevalence_service: PrevalenceService,
    profile: Arc<dyn nanosiem_core::schema::SchemaProfile>,
    search_service: SearchService,
) -> DetectionService {
    let pg_pool = dual_pool.postgres().clone();
    let health_pool = pg_pool.clone();
    build_detection_service_core(
        dual_pool,
        lookup_service,
        prevalence_service,
        profile,
        search_service,
    )
    .with_webhook_service(nanosiem_core::webhooks::WebhookService::new(
        nanosiem_core::webhooks::WebhookRepository::new(pg_pool),
    ))
    .with_system_health(nanosiem_core::system_health::SystemHealthRepository::new(
        health_pool,
    ))
}

/// Construct a fail-closed user-traffic [`NanoOcsfCoreSearchExecutor`]
/// (`QueryLane::Interactive`, `allow_priority0 = false`) sharing `shared_sql_executor`
/// when available so user/AI paths can never self-elevate to Priority 0 or multiply
/// DuckDB SQL pools.
fn build_user_nano_search_executor(
    nano_backend: &Arc<nanosiem_search::NanoOcsfBackend>,
    shared_sql_executor: Option<&Arc<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor>>,
) -> super::nano_search_executor::NanoOcsfCoreSearchExecutor {
    match shared_sql_executor {
        Some(shared) => {
            super::nano_search_executor::NanoOcsfCoreSearchExecutor::with_shared_sql_executor(
                Arc::clone(nano_backend),
                Arc::clone(shared),
                nanosiem_search::QueryLane::Interactive,
                false,
            )
        }
        None => super::nano_search_executor::NanoOcsfCoreSearchExecutor::for_user_traffic(
            Arc::clone(nano_backend),
        ),
    }
}

/// Ensure a user/AI-facing [`SearchService`] (used by `ShadowInvestigationService`,
/// notebook chat, and in-process hunts) has [`NanoOcsfCoreSearchExecutor`] installed
/// whenever `nanostore` mode is active (`A8.4`), guaranteeing zero ClickHouse queries
/// against the dead `127.0.0.1:1` placeholder client.
fn build_user_search_service_for_nanostore_with_sql_executor(
    base_search_service: &SearchService,
    nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
    shared_sql_executor: Option<&Arc<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor>>,
) -> SearchService {
    let mut service = base_search_service.clone();
    if let Some(nano_backend) = nano_ocsf {
        let exec = build_user_nano_search_executor(nano_backend, shared_sql_executor);
        service.set_external_executor(Arc::new(exec));
    }
    service
}

#[cfg_attr(not(test), allow(dead_code))]
fn build_user_search_service_for_nanostore(
    base_search_service: &SearchService,
    nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
) -> SearchService {
    build_user_search_service_for_nanostore_with_sql_executor(base_search_service, nano_ocsf, None)
}

/// Default LLM-bound Tier-2 shadow investigation concurrency ceiling on `nano/spool`
/// (`NAN-6440`). Decoupled from `nano/spool` search concurrency via
/// [`SemaphoreBoundedSearchExecutor`], because shadow investigations spend >95% of
/// wall time awaiting LLM HTTP responses.
#[cfg(feature = "enterprise")]
const DEFAULT_SHADOW_MAX_CONCURRENT_NANOSTORE: usize = 16;

/// Conservative default Tier-2 shadow investigation concurrency ceiling on ClickHouse
/// (`nano_ocsf.is_none()`), where `SemaphoreBoundedSearchExecutor` is not installed.
#[cfg(feature = "enterprise")]
const DEFAULT_SHADOW_MAX_CONCURRENT_CLICKHOUSE: usize = 3;

/// Default fast Tier-1 Decision AI pre-triage concurrency ceiling (`NAN-6440`).
#[cfg(feature = "enterprise")]
const DEFAULT_DECISION_AI_MAX_CONCURRENT: usize = 32;

#[cfg(feature = "enterprise")]
fn parse_clamped_concurrency_override(
    env_override: Option<&str>,
    default: usize,
    max: usize,
) -> usize {
    env_override
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&parsed| parsed >= 1)
        .map(|parsed| parsed.clamp(1, max))
        .unwrap_or(default)
}

/// Compute the bounded LLM-bound concurrency ceiling for `ShadowInvestigationService`
/// Tier-2 investigations (`NAN-6440`).
///
/// Defaults to [`DEFAULT_SHADOW_MAX_CONCURRENT_NANOSTORE`] (`16`) on `nano/spool`
/// (where [`SemaphoreBoundedSearchExecutor`] bounds search queries independently)
/// and preserves [`DEFAULT_SHADOW_MAX_CONCURRENT_CLICKHOUSE`] (`3`) on ClickHouse
/// so ClickHouse queries are never left unbounded by default. When
/// `NANO_SHADOW_MAX_CONCURRENT` is set to a positive integer, honors it clamped
/// to `1..=64` on either backend.
#[cfg(feature = "enterprise")]
fn resolve_shadow_investigation_max_concurrent(
    is_nanostore: bool,
    env_override: Option<&str>,
) -> usize {
    let default = if is_nanostore {
        DEFAULT_SHADOW_MAX_CONCURRENT_NANOSTORE
    } else {
        DEFAULT_SHADOW_MAX_CONCURRENT_CLICKHOUSE
    };
    parse_clamped_concurrency_override(env_override, default, 64)
}

/// Compute the bounded concurrency ceiling for fast Tier-1 Decision AI pre-triage
/// (`NAN-6440`). Defaults to [`DEFAULT_DECISION_AI_MAX_CONCURRENT`] (`32`),
/// overridable via `NANO_DECISION_AI_MAX_CONCURRENT`, clamped to `1..=64`.
#[cfg(feature = "enterprise")]
fn resolve_decision_ai_max_concurrent(env_override: Option<&str>) -> usize {
    parse_clamped_concurrency_override(env_override, DEFAULT_DECISION_AI_MAX_CONCURRENT, 64)
}

/// Compute the bounded `nano/spool` search concurrency ceiling shared across all
/// concurrent shadow investigations via [`SemaphoreBoundedSearchExecutor`]
/// (`NAN-6440`, `nano/spool` only — not installed on ClickHouse).
///
/// When `NANO_SHADOW_SEARCH_MAX_CONCURRENT` is set to a positive integer, honors
/// it clamped to `1..=32`. Otherwise pins search permits strictly below
/// `background_max_concurrent` (`bg_cap - 1`, clamped `1..=16`) so 16–64
/// concurrent LLM-bound Tier-2 investigations never saturate
/// `QueryLane::Background` on small-memory nodes or trip headroom alerts. Falls
/// back to `4` when no nanostore lane controller capacity is supplied.
#[cfg(feature = "enterprise")]
fn resolve_shadow_search_max_concurrent(
    background_lane_capacity: Option<usize>,
    env_override: Option<&str>,
) -> usize {
    let default = match background_lane_capacity {
        Some(bg_cap) => bg_cap.saturating_sub(1).clamp(1, 16),
        None => 4,
    };
    parse_clamped_concurrency_override(env_override, default, 32)
}

/// [`nanosiem_core::search::ExternalSearchExecutor`] decorator that bounds
/// concurrent async query execution against `nano/spool` to a dedicated
/// [`tokio::sync::Semaphore`] permit pool (`NAN-6440`).
///
/// Permits are acquired ONLY around async query execution calls and dropped
/// immediately on completion or future cancellation — never held while
/// investigations wait on LLM HTTP round-trips. Control and zero-I/O metadata
/// calls (`cancel_queries`, `explain`, `resolve_window_source_types_from_metadata`)
/// pass straight through so cancellation can never deadlock behind saturated queries.
#[cfg(feature = "enterprise")]
struct SemaphoreBoundedSearchExecutor {
    inner: Arc<dyn nanosiem_core::search::ExternalSearchExecutor>,
    permits: Arc<tokio::sync::Semaphore>,
    max_concurrent: usize,
}

#[cfg(feature = "enterprise")]
impl SemaphoreBoundedSearchExecutor {
    fn new(
        inner: Arc<dyn nanosiem_core::search::ExternalSearchExecutor>,
        max_concurrent: usize,
    ) -> Self {
        let max_concurrent = max_concurrent.max(1);
        Self {
            inner,
            permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
            max_concurrent,
        }
    }

    async fn acquire_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, nanosiem_core::search::SearchError> {
        self.permits.clone().acquire_owned().await.map_err(|_| {
            nanosiem_core::search::SearchError::Unavailable(
                "shadow investigation search concurrency semaphore closed".to_string(),
            )
        })
    }
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_core::search::ExternalSearchExecutor for SemaphoreBoundedSearchExecutor {
    async fn execute_search(
        &self,
        request: nanosiem_core::search::SearchRequest,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<nanosiem_core::search::SearchResponse, nanosiem_core::search::SearchError> {
        let _permit = self.acquire_permit().await?;
        self.inner.execute_search(request, scope).await
    }

    async fn get_field_stats(
        &self,
        query: &str,
        time_range: &nanosiem_core::search::TimeRangeInput,
        requested_columns: Option<&[String]>,
        dataset: Option<&str>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<
        nanosiem_core::search::service::FieldStatsOutcome,
        nanosiem_core::search::SearchError,
    > {
        let _permit = self.acquire_permit().await?;
        self.inner
            .get_field_stats(query, time_range, requested_columns, dataset, scope)
            .await
    }

    async fn get_field_values(
        &self,
        field: &str,
        query: &str,
        time_range: &nanosiem_core::search::TimeRangeInput,
        limit: usize,
        dataset: Option<&str>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::search::FieldValueInfo>, nanosiem_core::search::SearchError> {
        let _permit = self.acquire_permit().await?;
        self.inner
            .get_field_values(field, query, time_range, limit, dataset, scope)
            .await
    }

    async fn fetch_log_by_id(
        &self,
        id: &str,
        time_range: Option<&nanosiem_core::search::TimeRangeInput>,
        source_type: Option<&str>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Option<serde_json::Value>, nanosiem_core::search::SearchError> {
        let _permit = self.acquire_permit().await?;
        self.inner
            .fetch_log_by_id(id, time_range, source_type, scope)
            .await
    }

    async fn get_dynamic_field_inventory(
        &self,
        bucket: nanosiem_core::search::service::DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&nanosiem_core::search::TimeRangeInput>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<
        nanosiem_core::search::service::DynamicFieldInventory,
        nanosiem_core::search::SearchError,
    > {
        let _permit = self.acquire_permit().await?;
        self.inner
            .get_dynamic_field_inventory(bucket, query, time_range, scope)
            .await
    }

    async fn explain(
        &self,
        query: &str,
        time_range: &nanosiem_core::search::TimeRangeInput,
        table_view: bool,
        dataset: Option<&str>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<String, nanosiem_core::search::SearchError> {
        self.inner
            .explain(query, time_range, table_view, dataset, scope)
            .await
    }

    async fn execute_raw_sql(
        &self,
        request: nanosiem_core::search::RawSqlRequest,
        scope: &nanosiem_core::auth::ScopeSet,
        audit: nanosiem_core::search::service::RawSqlAuditAccess,
    ) -> Result<nanosiem_core::search::SearchResponse, nanosiem_core::search::SearchError> {
        let _permit = self.acquire_permit().await?;
        self.inner.execute_raw_sql(request, scope, audit).await
    }

    async fn cancel_queries(
        &self,
        query_ids: &[String],
    ) -> Result<bool, nanosiem_core::search::SearchError> {
        self.inner.cancel_queries(query_ids).await
    }

    async fn resolve_window_source_types_from_metadata(
        &self,
        query: &str,
        time_range: &nanosiem_core::search::TimeRangeInput,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<
        Option<nanosiem_core::search::external_executor::MetadataProvenanceResolution>,
        nanosiem_core::search::SearchError,
    > {
        self.inner
            .resolve_window_source_types_from_metadata(query, time_range, scope)
            .await
    }

    fn max_concurrent_queries(&self) -> Option<usize> {
        let cap = self.max_concurrent.max(1);
        Some(
            self.inner
                .max_concurrent_queries()
                .map_or(cap, |n| n.min(cap).max(1)),
        )
    }
}

/// Construct [`ShadowInvestigationService`] with explicit nanostore `external_executor`
/// verification and independent search-concurrency bounding so automated SOC triage
/// hunts execute against `NanoOcsfBackend` rather than a dead ClickHouse client (`A8.4`)
/// without saturating `QueryLane::Background` under high LLM concurrency (`NAN-6440`).
#[cfg(feature = "enterprise")]
#[allow(clippy::too_many_arguments)]
fn build_shadow_investigation_service_with_sql_executor(
    pg_pool: sqlx::PgPool,
    dual_pool: &DualPool,
    user_search_service: &SearchService,
    nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
    shared_sql_executor: Option<&Arc<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor>>,
    ai_client: Arc<dyn nanosiem_core::extensions::AiClient>,
    tool_bridge: Option<Arc<nanosiem_enterprise::melod::MelodAiClientBridge>>,
    max_concurrent: usize,
    decision_ai_max_concurrent: usize,
    search_max_concurrent: usize,
) -> Arc<ShadowInvestigationService> {
    let mut shadow_search = user_search_service.clone();
    if let Some(nano_backend) = nano_ocsf {
        let inner_exec: Arc<dyn nanosiem_core::search::ExternalSearchExecutor> =
            Arc::new(build_user_nano_search_executor(
                nano_backend,
                shared_sql_executor,
            ));
        let bounded_exec = Arc::new(SemaphoreBoundedSearchExecutor::new(
            inner_exec,
            search_max_concurrent,
        ));
        shadow_search.set_external_executor(bounded_exec);
        tracing::info!(
            external_executor = shadow_search.has_external_executor(),
            max_concurrent,
            decision_ai_max_concurrent,
            search_max_concurrent,
            "ShadowInvestigationService wired with SemaphoreBoundedSearchExecutor over NanoOcsfCoreSearchExecutor (zero ClickHouse)"
        );
    }
    let mut svc = ShadowInvestigationService::new(pg_pool, shadow_search, ai_client, max_concurrent)
        .with_decision_ai_concurrency(decision_ai_max_concurrent)
        .with_audit_emitter(AuditEmitter::new(dual_pool.clone()));
    if let Some(bridge) = tool_bridge {
        svc = svc.with_tool_bridge(bridge);
    }
    Arc::new(svc)
}

#[cfg(all(feature = "enterprise", test))]
fn build_shadow_investigation_service(
    pg_pool: sqlx::PgPool,
    dual_pool: &DualPool,
    user_search_service: &SearchService,
    nano_ocsf: Option<&Arc<nanosiem_search::NanoOcsfBackend>>,
    ai_client: Arc<dyn nanosiem_core::extensions::AiClient>,
    max_concurrent: usize,
) -> Arc<ShadowInvestigationService> {
    let search_max_concurrent = resolve_shadow_search_max_concurrent(
        nano_ocsf.map(|b| b.lane_controller().config().background_max_concurrent),
        None,
    );
    build_shadow_investigation_service_with_sql_executor(
        pg_pool,
        dual_pool,
        user_search_service,
        nano_ocsf,
        None,
        ai_client,
        None,
        max_concurrent,
        DEFAULT_DECISION_AI_MAX_CONCURRENT,
        search_max_concurrent,
    )
}

impl AppState {
    /// Create a new application state with DualPool (ClickHouse + PostgreSQL)
    ///
    /// Both pools are required:
    /// - ClickHouse is used for log storage and queries
    /// - PostgreSQL is used for metadata, configuration, and AI-related data
    ///
    /// Requirements: 1.1, 1.2
    pub async fn new_with_dual_pool(dual_pool: DualPool, config: ApiConfig) -> Self {
        Self::new_with_dual_pool_and_nano(dual_pool, config, None, None).await
    }

    /// Create application state with an optional pre-mounted `NanoOcsfBackend` (and its
    /// `data_dir`) so every service built inside construction (`search_service`,
    /// `user_search_service`, `shadow_investigation`, `sovereign_license`, `lookup_service`)
    /// routes cleanly to nanostore with zero ClickHouse dependencies from boot.
    async fn new_with_dual_pool_and_nano(
        dual_pool: DualPool,
        config: ApiConfig,
        nano_ocsf: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
        nano_data_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self::new_with_dual_pool_and_nano_inner(
            dual_pool,
            config,
            nano_ocsf,
            nano_data_dir,
            None,
            #[cfg(feature = "enterprise")]
            None,
            false,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn new_for_standalone_unit_test(
        dual_pool: DualPool,
        config: ApiConfig,
    ) -> Self {
        Self::new_with_dual_pool_and_nano_inner(
            dual_pool,
            config,
            None,
            None,
            Some((false, "unit-test-jwt-secret-0123456789abcdef!".to_string(), None)),
            #[cfg(feature = "enterprise")]
            None,
            true,
        )
        .await
    }

    #[cfg(all(test, feature = "enterprise"))]
    pub(crate) async fn new_for_mssp_enclave_router_test(
        dual_pool: DualPool,
        config: ApiConfig,
        nano_ocsf: Arc<nanosiem_search::NanoOcsfBackend>,
        nano_data_dir: std::path::PathBuf,
        jwt_secret: String,
        jwt_audience: Option<String>,
        mssp_enclave: Arc<nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime>,
    ) -> Self {
        let mut state = Self::new_with_dual_pool_and_nano_inner(
            dual_pool,
            config,
            Some(nano_ocsf),
            Some(nano_data_dir),
            Some((true, jwt_secret, jwt_audience)),
            Some(mssp_enclave),
            true,
        )
        .await;
        if let Some(search_state) = state.embedded_search_state.take() {
            state.embedded_search_state = Some(search_state.with_agentlane_gate(Arc::new(
                nanosiem_search::agentlane_gate::InMemoryAgentLaneGate::new(false),
            )));
        }
        state
    }

    async fn new_with_dual_pool_and_nano_inner(
        dual_pool: DualPool,
        config: ApiConfig,
        nano_ocsf: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
        nano_data_dir: Option<std::path::PathBuf>,
        explicit_auth: Option<(bool, String, Option<String>)>,
        #[cfg(feature = "enterprise")]
        explicit_mssp_enclave: Option<Arc<nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime>>,
        standalone_embedded_search: bool,
    ) -> Self {
        let pg_pool = dual_pool.postgres().clone();
        nanosiem_core::system_health::install_global_health_pool(pg_pool.clone());
        #[cfg(feature = "enterprise")]
        let sovereign_license = Arc::new(if let Some(ref data_dir) = nano_data_dir {
            let explicit_witness_env = std::env::var(NANO_LICENSE_WITNESS_DIR_ENV).ok();
            let (witness_dir, from_explicit_env) = resolve_nanostore_license_witness_dir(
                explicit_witness_env.as_deref(),
                data_dir.as_path(),
            );
            if !from_explicit_env {
                tracing::warn!(
                    data_dir = %data_dir.display(),
                    "NANO_LICENSE_WITNESS_DIR is unset; falling back to NANO_OCSF_DATA_DIR for .license_witness (mount a dedicated writable NANO_LICENSE_WITNESS_DIR volume if NANO_OCSF_DATA_DIR is read-only)"
                );
            }
            let clickhouse_handoff =
                build_clickhouse_handoff_client_from_env(|key| std::env::var(key).ok());
            tracing::info!(
                witness_dir = %witness_dir.display(),
                witness_dir_source = if from_explicit_env {
                    NANO_LICENSE_WITNESS_DIR_ENV
                } else {
                    "NANO_OCSF_DATA_DIR"
                },
                clickhouse_handoff_configured = clickhouse_handoff.is_some(),
                "StatefulLicenseAuthority using nanostore dual-anchor monotonic clock witness (zero ClickHouse)"
            );
            nanosiem_enterprise::sovereign_license::StatefulLicenseAuthority::production_nanostore_with_clickhouse_handoff(
                pg_pool.clone(),
                witness_dir,
                clickhouse_handoff,
            )
        } else {
            nanosiem_enterprise::sovereign_license::StatefulLicenseAuthority::production(
                pg_pool.clone(),
                dual_pool.clickhouse().clone(),
            )
        });
        #[cfg(not(feature = "enterprise"))]
        let _ = &nano_data_dir;
        #[cfg(feature = "enterprise")]
        let license_status =
            Arc::new(RwLock::new(nanosiem_core::license::LicenseStatus::default()));
        // NAN-4955: first-party repository reads (GitHubClient, marketplace
        // sync) are served from installed nano content channels in this
        // process, never from GitHub.
        nanosiem_core::content_bundle::source::install(pg_pool.clone());
        // Register the Multi-VM enrichment feed object store (when configured via
        // NANO_COLD_TIER_* / NANO_OBJECT_STORE_*) so enterprise custom-enrichment
        // publishers in both `api` and `jobs` publish blobs + `pointer.json`.
        if let Some(store) =
            crate::handlers::enrichment::build_enrichment_object_store_from_env()
        {
            nanosiem_core::enrichment::nano_feeds::register_feed_object_store(store);
        }

        let enrichment_repo = EnrichmentRepository::new(pg_pool.clone());
        // NAN-1117: IP lookups, the source tombstone and the record-count stat
        // are ClickHouse-backed, so the CH client is attached here.
        let enrichment_service = EnrichmentService::with_defaults(enrichment_repo)
            .with_clickhouse(dual_pool.clickhouse().clone());

        // Create identity sync service. NAN-1117: the user_registry directory
        // feed (the dict payload + browse/lookup/stats reads + soft-delete
        // writes) is ClickHouse-backed, so the repo needs the CH client. PG is
        // retained for identity_providers config/creds.
        let identity_repo = IdentityRepository::new_with_clickhouse(
            pg_pool.clone(),
            dual_pool.clickhouse().clone(),
        );
        // NAN-1151: the identity-sync scheduler runs in this service, so the
        // enrichment-lane client is built from this process's env
        // (VECTOR_ENRICH_URL / VECTOR_AUTH_TOKEN — provisioned in api.yaml +
        // docker-compose + the dev script).
        let identity_service = Arc::new(IdentitySyncService::new(
            identity_repo,
            nanosiem_core::enrichment::EnrichmentLaneClient::from_env(),
            Arc::new(nanosiem_parsers::VrlIdentityNormalizerCompiler),
        ));

        // Create lookup service for search enrichment. NAN-1581: lookup row data
        // lives in ClickHouse by default in dual-mode, and defaults to PostgreSQL
        // in nanostore mode when LOOKUP_STORAGE_BACKEND is unset (zero ClickHouse).
        let lookup_backend = crate::config::effective_lookup_storage_backend(
            nano_ocsf.is_some() || nano_data_dir.is_some(),
        );
        let lookup_service = LookupService::with_backend(
            lookup_backend,
            pg_pool.clone(),
            dual_pool.clickhouse().clone(),
        );
        // NAN-1581: the lookup MANAGEMENT handlers (create/upload/rows) must use
        // this same flag-aware instance so LOOKUP_STORAGE_BACKEND applies. Clone
        // it now (cheap — Arc inside) for AppState before `lookup_service` is
        // moved into `search_service` below.
        let lookup_service_for_state = lookup_service.clone();

        // Create prevalence service for search enrichment (uses ClickHouse).
        // P1 audit: build via `with_database_config` so this long-lived instance
        // (shared into SearchService + DetectionService below) honors the
        // persisted admin config at boot instead of the hardcoded defaults
        // (rarity_threshold=3, all tracking on). Otherwise detection `is_rare`
        // and search `prevalence_score` ignore the admin config until restart.
        let prevalence_service = if standalone_embedded_search {
            PrevalenceService::with_config(
                dual_pool.clickhouse().clone(),
                dual_pool.table_names(),
                nanosiem_core::prevalence::PrevalenceConfig::default(),
            )
        } else {
            PrevalenceService::with_database_config(
                dual_pool.clickhouse().clone(),
                dual_pool.table_names(),
                &pg_pool,
            )
            .await
        };
        // Keep a Clone-shared handle for AppState so the settings PUT handler can
        // hot-reload config in-process. Clone shares the Arc<RwLock<config>>, so
        // updating this handle updates the search + detection copies too.
        let prevalence_service_for_state = prevalence_service.clone();

        // Initialize auth services
        let (
            auth_service,
            token_service,
            api_key_service,
            session_service,
            permission_service,
            user_repo,
            group_repo,
            role_repo,
            auth_enabled,
        ) = Self::init_auth_services_with_override(
            pg_pool.clone(),
            &config,
            explicit_auth,
            standalone_embedded_search,
        );

        // NAN-2181: read handle for the local-password toggle. AuthService holds
        // its own copy for enforcement; this one serves the public
        // /api/auth/methods probe and the admin settings handlers.
        let local_auth_settings =
            nanosiem_core::settings::local_auth::LocalAuthSettings::new(pg_pool.clone());

        // Create OIDC repository and service.
        #[cfg(feature = "enterprise")]
        let oidc_repo = OidcRepository::new(pg_pool.clone());
        #[cfg(feature = "enterprise")]
        let oidc_service = Arc::new(OidcService::new(
            oidc_repo.clone(),
            user_repo.clone(),
            group_repo.clone(),
        ));

        // Create notification service for tuning alerts.
        #[cfg(feature = "enterprise")]
        let notification_service = Arc::new(NotificationService::new(pg_pool.clone()));

        // Create tuning repository for proposal management
        #[cfg(feature = "enterprise")]
        let tuning_repository = Arc::new(TuningRepository::new(pg_pool.clone()));

        // Create materialized view generator for real-time detection rules.
        // Uses admin client for DDL operations (CREATE/DROP MATERIALIZED VIEW).
        // The profile parameterizes DDL field-name validation + risk-entity
        // auto-detection; the generated MV body itself stays UDM-shaped (real-time
        // MV on OCSF is a Phase 5+ follow-up — see materialized_view.rs).
        let mv_generator = MaterializedViewGenerator::new(dual_pool.clickhouse_admin().clone())
            .with_profile(config.schema_profile());

        // Create audit emitter and query service for ClickHouse audit logging
        let audit_emitter = Arc::new(AuditEmitter::new(dual_pool.clone()));
        // NAN-4955: enterprise content channels and their applier join the
        // open consumer's registry (an open build registers none).
        #[cfg(feature = "enterprise")]
        nanosiem_enterprise::content_channels::install(pg_pool.clone(), audit_emitter.clone());
        // NAN-5097 review: `auto`'s runtime demotions land in the readiness
        // table in every process that runs enrichments (API and jobs).
        #[cfg(feature = "enterprise")]
        nanosiem_enterprise::custom_enrichment::wasm_status::install_runtime_attention_store(pg_pool.clone());
        // NAN-5220: those channels (and the sovereign feed route) present this
        // install's license: the online token, else the installed C05 file,
        // looked up on every check (a partial online tuple presents only an
        // installed file, which nano verifies itself).
        #[cfg(feature = "enterprise")]
        nanosiem_enterprise::content_licence::install(
            pg_pool.clone(),
            config.online_license_config().ok().flatten().map(|online| {
                nanosiem_enterprise::content_licence::OnlineEnrollment {
                    licence_url: online.url,
                    token: online.token,
                    deployment_id: online.deployment_id,
                }
            }),
        );
        let audit_query_service = AuditQueryService::new(dual_pool.clone());

        // Create inputlookup service for URL-based enrichment. The internal
        // lookup layer is wired so `| inputlookup <internal_table>` reads the
        // CH/PG-backed lookup table directly (NAN-1581 Phase 5).
        // NAN-5443: the host allowlist is INPUTLOOKUP_ALLOWED_DOMAINS merged
        // with the admin list from Settings > Lookup URLs, re-read every 30 s
        // (this process serves the api and jobs roles; see
        // `nanosiem_core::inputlookup::allowlist` for precedence). An empty
        // effective list keeps the default (public hosts allowed).
        if !standalone_embedded_search {
            nanosiem_core::inputlookup::allowlist::start_refresh(dual_pool.postgres().clone())
                .await;
        }
        let inputlookup_service = InputLookupService::new(InputLookupConfig::from_env())
            .with_managed_allowlist(nanosiem_core::inputlookup::allowlist::DeploymentAllowlist::from_env())
            .with_lookup_service(Arc::new(lookup_service.clone()));
        if let Some(ref nano_backend) = nano_ocsf {
            // Propagate persisted PG prevalence rarity_threshold + query safety limits to
            // `state.nano_ocsf` on boot so detections, retro-hunts, and API `| prevalence`
            // never stay stuck at default 3, and poll every 60s so multi-pod API replicas stay
            // in sync when another replica updates settings.
            let initial_prev_cfg = prevalence_service_for_state.get_config().await;
            nano_backend.set_prevalence_settings(
                initial_prev_cfg.rarity_threshold,
                initial_prev_cfg.enable_hash_tracking,
                initial_prev_cfg.enable_domain_tracking,
                initial_prev_cfg.enable_ip_tracking,
            );
            if !standalone_embedded_search {
                if let Ok(initial_limits) =
                    nanosiem_core::settings::SearchQueryLimitsSettings::new(pg_pool.clone())
                        .get_config()
                        .await
                {
                    nano_backend.set_query_limits(&initial_limits);
                }
                let sync_pool = pg_pool.clone();
                let sync_nano = Arc::clone(nano_backend);
                let sync_prev = prevalence_service_for_state.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        if let Ok(cfg) =
                            nanosiem_core::prevalence::PrevalenceSettings::new(sync_pool.clone())
                                .get_config()
                                .await
                        {
                            if cfg != sync_prev.get_config().await {
                                sync_nano.set_prevalence_settings(
                                    cfg.rarity_threshold,
                                    cfg.enable_hash_tracking,
                                    cfg.enable_domain_tracking,
                                    cfg.enable_ip_tracking,
                                );
                                sync_prev.update_config(cfg).await;
                            }
                        }
                        if let Ok(limits) = nanosiem_core::settings::SearchQueryLimitsSettings::new(
                            sync_pool.clone(),
                        )
                        .get_config()
                        .await
                        {
                            sync_nano.set_query_limits(&limits);
                        }
                    }
                });
            }
            nano_backend.set_lookup_provider(Arc::new(
                nanosiem_search::nano_ocsf::CoreLookupServiceProvider::new(
                    Some(Arc::new(lookup_service_for_state.clone())),
                    Some(Arc::new(inputlookup_service.clone())),
                ),
            ));
        }

        // Create search service and add inputlookup. The active schema profile
        // (UDM default | OCSF, from NANO_SCHEMA_PROFILE) selects the FROM logs
        // table and is injected into the SQL generator so default-view
        // projection / field resolution follow the active schema (NAN-1241).
        let mut search_service = SearchService::with_dual_pool_lookup_and_prevalence_and_profile(
            &dual_pool,
            lookup_service,
            prevalence_service,
            config.schema_profile(),
        );
        search_service.set_inputlookup_service(inputlookup_service);
        // NAN-5437: pivt / meloD paths run AI-written searches in this
        // process; apply the admin's AI-search command allowlist here too and
        // audit refusals.
        search_service.spawn_query_limits_refresh(dual_pool.postgres().clone());
        let search_audit_sink = nanosiem_core::search::ai_command_policy::EmitterAiCommandAuditSink::new(
            audit_emitter.clone(),
            nanosiem_core::auth::UserRepository::new(dual_pool.postgres().clone()),
        );
        nanosiem_core::search::ai_command_policy::install_audit_sink(search_audit_sink.clone());
        // NAN-5443: audit every external lookup fetch (host only) and refusal.
        nanosiem_core::inputlookup::allowlist::install_fetch_audit_sink(search_audit_sink);

        // Wire the enterprise `CloudRiskProvider` impl onto the search service
        // so cloud overview / dossier surfaces render risk badges. Open-core
        // builds keep the default `NoopCloudRiskProvider` (empty risk data).
        // NAN-873: the bridge impl shipped with NAN-744 Phase 2.5 but neither
        // the `impl CloudRiskProvider for RiskAnalyticsService` nor this setter
        // call ever landed, so production silently returned noop risk data.
        #[cfg(feature = "enterprise")]
        let risk_service = RiskAnalyticsService::with_dual_pool(&dual_pool);
        #[cfg(feature = "enterprise")]
        {
            let cloud_risk_inner: Arc<dyn nanosiem_core::extensions::CloudRiskProvider> =
                if let Some(ref nano_backend) = nano_ocsf {
                    Arc::new(super::NanoCloudRiskProvider::new(
                        Arc::clone(nano_backend),
                        pg_pool.clone(),
                        risk_service.clone(),
                    ))
                } else {
                    Arc::new(risk_service.clone())
                };
            search_service.set_cloud_risk(Arc::new(
                crate::license_admission::LicensedCloudRiskProvider::new(
                    cloud_risk_inner,
                    license_status.clone(),
                ),
            ));
        }
        // NAN-4926: `dataset=risk` binds the watchlist weights (enterprise).
        #[cfg(feature = "enterprise")]
        search_service.set_risk_score_weights_source(
            dual_pool.postgres().clone(),
            Arc::new(
                nanosiem_enterprise::risk::score_weights_source::WatchlistScoreWeights::new(
                    dual_pool.postgres().clone(),
                ),
            ),
        );

        // Share ONE cgroup-sized `Arc<AgentLaneExecutor>` across all 4 nanostore SearchService
        // spines (`search_service`, `tuning_search_service`, `user_search_service`, and
        // `shadow_investigation`) so SQL sandboxes never multiply concurrency or memory budgets
        // (Carbon #480 #1).
        let shared_nano_sql_executor: Option<
            Arc<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor>,
        > = nano_ocsf
            .as_ref()
            .map(|_| super::nano_search_executor::NanoOcsfCoreSearchExecutor::new_sized_sql_executor());

        // Attach the stateless nanostore executor BEFORE deriving `user_search_service`
        // and BEFORE cloning either service into ReportService, ShadowInvestigationService,
        // MelodService, SoarExecutor, TuningOrchestrator, EvidencePackService, or NotebookChat.
        if let Some(ref nano_backend) = nano_ocsf {
            let shared_sql = shared_nano_sql_executor
                .as_ref()
                .expect("shared_nano_sql_executor initialized when nano_ocsf is Some");
            nanosiem_core::search::external_executor::install_gdpr_redaction_pool(
                dual_pool.postgres().clone(),
            );
            search_service.set_external_executor(Arc::new(
                super::nano_search_executor::NanoOcsfCoreSearchExecutor::with_shared_sql_executor(
                    Arc::clone(nano_backend),
                    Arc::clone(shared_sql),
                    nanosiem_search::QueryLane::Interactive,
                    true,
                ),
            ));
            nanosiem_core::gdpr::AnonymizationService::install_default_search_service(
                search_service.clone(),
            );
            #[cfg(feature = "enterprise")]
            {
                nanosiem_enterprise::evidence_pack::EvidencePackService::install_default_search_service(
                    search_service.clone(),
                );
                let nano_for_evidence = Arc::clone(nano_backend);
                nanosiem_enterprise::evidence_pack::EvidencePackService::install_default_nanostore_storage_stats_provider(
                    move || {
                        let stats = nano_for_evidence.storage_stats();
                        let cold = nano_for_evidence.cold_tier_stats();
                        let total_bytes = stats.total_size_bytes.saturating_add(cold.cold_bytes);
                        let effective_retention_days = cold
                            .effective_retention_days
                            .or(stats.configured_retention_days)
                            .filter(|d| *d > 0)
                            .map(i64::from);
                        nanosiem_enterprise::evidence_pack::NanostoreStorageSnapshot {
                            effective_retention_days,
                            total_bytes: i64::try_from(total_bytes).ok(),
                            hot_bytes: i64::try_from(stats.total_size_bytes).ok(),
                            cold_bytes: i64::try_from(cold.cold_bytes).ok(),
                            hot_segments: stats.segment_count,
                            cold_segments: cold.cold_segments,
                            cold_provider: (!cold.provider.trim().is_empty())
                                .then_some(cold.provider),
                        }
                    },
                );
                let nano_for_source_bytes = Arc::clone(nano_backend);
                nanosiem_enterprise::evidence_pack::EvidencePackService::install_default_nanostore_source_bytes_provider(
                    move |tenant_id, start, end, scope| {
                        nano_for_source_bytes.per_source_wire_bytes_for_window(
                            tenant_id,
                            start.timestamp_millis(),
                            end.timestamp_millis(),
                            scope,
                        )
                    },
                );
            }
            #[cfg(feature = "enterprise")]
            {
                let mut tuning_search_service = search_service.clone();
                tuning_search_service.set_external_executor(Arc::new(
                    super::nano_search_executor::NanoOcsfCoreSearchExecutor::with_shared_sql_executor(
                        Arc::clone(nano_backend),
                        Arc::clone(shared_sql),
                        nanosiem_search::QueryLane::Priority0,
                        true,
                    ),
                ));
                nanosiem_enterprise::tuning::install_default_search_service(tuning_search_service);
            }
            #[cfg(feature = "enterprise")]
            nanosiem_enterprise::cases::audit::install_default_search_service(
                search_service.clone(),
            );
            tracing::info!(
                "Attached NanoOcsfCoreSearchExecutor to SearchService internal spine + GDPR/EvidencePack/Tuning/CaseAudit defaults (zero ClickHouse)"
            );
        }

        // NAN-6081: Construct `detection_service` AFTER `NanoOcsfCoreSearchExecutor`
        // is attached onto `search_service` so meloD `/api/melod/detection` and
        // `/api/melod/detection/tune` (plus historical analysis / stepped backtests)
        // execute directly against `nanostore` instead of dead ClickHouse (`127.0.0.1:1`).
        // The active schema profile (OCSF in nanostore mode) is threaded through both
        // query execution and entity extraction, and webhooks remain wired (NAN-1546).
        let detection_service = build_detection_service_with_search(
            &dual_pool,
            lookup_service_for_state.clone(),
            prevalence_service_for_state.clone(),
            config.schema_profile(),
            search_service.clone(),
        );

        // NAN-5470: AI-written searches the API runs in process (pivt notebook
        // chat, the shadow investigation's hunts) run as the interactive search
        // identity (`nanosiem_search`: own profile limits and hourly quota), not
        // as the app's uncapped internal identity. Without a search credential
        // (older .env, dev stacks) or in nanostore mode this is the same service.
        let user_search_service = if nano_ocsf.is_some() {
            build_user_search_service_for_nanostore_with_sql_executor(
                &search_service,
                nano_ocsf.as_ref(),
                shared_nano_sql_executor.as_ref(),
            )
        } else if dual_pool.has_clickhouse_search() {
            // Boot check: a search identity that cannot log in (password not
            // rendered on ClickHouse yet, a restore that changed it) fails
            // every user-facing search. Say so at boot, loudly; SIEM Health
            // reports the refused logins (clickhouse_refusals).
            let probe = dual_pool.clickhouse_search().clone();
            tokio::spawn(async move {
                match probe.query("SELECT 1").fetch_one::<u8>().await {
                    Ok(_) => tracing::info!("ClickHouse search identity (nanosiem_search) logs in"),
                    Err(error) => tracing::error!(
                        %error,
                        "ClickHouse search identity (nanosiem_search) cannot run queries: user-facing \
                         searches will fail until ClickHouse has its rendered user (re-run install.sh \
                         or nano upgrade; Helm: check the clickhouse_search_password hash)"
                    ),
                }
            });
            search_service.with_clickhouse_identity(dual_pool.clickhouse_search().clone())
        } else {
            search_service.clone()
        };

        // Create melod_service Arc (initialized as None, reloaded later in reload_melod_service).
        // Open-core build skips the meloD handles entirely; shadow_investigation
        // wires NoopAiClient and the engine falls back to its non-AI path.
        #[cfg(feature = "enterprise")]
        let melod_service: Arc<RwLock<Option<Arc<MelodService>>>> = Arc::new(RwLock::new(None));

        // Agent config registry (initialized as None, populated in reload_melod_service)
        #[cfg(feature = "enterprise")]
        let agent_config_registry: Arc<RwLock<Option<Arc<AgentConfigRegistry>>>> =
            Arc::new(RwLock::new(None));

        // Stable per-pod identity for cross-pod claim coordination (detection
        // scheduler, and NAN-1492 re-triage debounce). Computed here (ahead of
        // the shadow-investigation wiring that now consumes it) and stored on
        // AppState below.
        let node_id = generate_node_id();

        // Create shadow investigation service for auto-triage on new case creation.
        // Phase 3.2 (NAN-744): cases lifted to enterprise — the whole shadow
        // investigation hook only wires up in enterprise builds. Open-core
        // builds default to `NoopShadowInvestigationHook` on signal_processor /
        // detection_service.
        #[cfg(feature = "enterprise")]
        let shadow_investigation = {
            let shadow_bridge = Arc::new(nanosiem_enterprise::melod::MelodAiClientBridge::live(
                melod_service.clone(),
                agent_config_registry.clone(),
            ));
            let shadow_ai_client: Arc<dyn nanosiem_core::extensions::AiClient> =
                shadow_bridge.clone();
            let shadow_bg_cap = nano_ocsf
                .as_ref()
                .map(|b| b.lane_controller().config().background_max_concurrent);
            let shadow_max_concurrent = resolve_shadow_investigation_max_concurrent(
                nano_ocsf.is_some(),
                std::env::var("NANO_SHADOW_MAX_CONCURRENT").ok().as_deref(),
            );
            let decision_ai_max_concurrent = resolve_decision_ai_max_concurrent(
                std::env::var("NANO_DECISION_AI_MAX_CONCURRENT").ok().as_deref(),
            );
            let shadow_search_max_concurrent = resolve_shadow_search_max_concurrent(
                shadow_bg_cap,
                std::env::var("NANO_SHADOW_SEARCH_MAX_CONCURRENT")
                    .ok()
                    .as_deref(),
            );
            build_shadow_investigation_service_with_sql_executor(
                pg_pool.clone(),
                &dual_pool,
                &user_search_service,
                nano_ocsf.as_ref(),
                shared_nano_sql_executor.as_ref(),
                shadow_ai_client,
                Some(shadow_bridge),
                shadow_max_concurrent,
                decision_ai_max_concurrent,
                shadow_search_max_concurrent,
            )
        };

        // Build the case-grouping hook for enterprise builds. NAN-744 Phase 2.3
        // added the `CaseGroupingHook` trait surface on detection_service /
        // signal_processor, but the AppState wire-up was
        // never written — so saturn fired alerts but never created cases
        // (case_id stayed NULL). NAN-872 restores the wiring. Open-core
        // builds keep `NoopCaseGroupingHook` on all three services.
        #[cfg(feature = "enterprise")]
        let case_grouping_hook = super::schedulers::licensed_case_grouping_hook(
            nanosiem_enterprise::cases::case_grouping_hook(
                pg_pool.clone(),
                dual_pool.clone(),
                shadow_investigation.clone(),
            ),
            license_status.clone(),
            detection_service.case_storm_breaker().clone(),
            pg_pool.clone(),
            "case_grouping_hook",
        );

        #[cfg(feature = "enterprise")]
        let licensed_shadow_investigation: Arc<
            dyn nanosiem_core::extensions::ShadowInvestigationHook,
        > = Arc::new(
            crate::license_admission::LicensedShadowInvestigationHook::new(
                shadow_investigation.clone(),
                license_status.clone(),
            ),
        );

        // Create signal processor; in enterprise also wire shadow investigation
        // and case grouping.
        let signal_processor = {
            // NAN-1741 A2: wire the webhook service so real-time (materialized-
            // view) detection alerts actually fire webhooks — previously the
            // SignalProcessor had no webhook wiring, so MV-produced alerts
            // created a row but never notified. Webhooks are a core feature (not
            // enterprise-gated), so this is wired unconditionally, mirroring the
            // scheduled `detection_service` wiring above.
            let sp = SignalProcessor::new(dual_pool.clone(), SignalProcessorConfig::default())
                .with_webhook_service(nanosiem_core::webhooks::WebhookService::new(
                    nanosiem_core::webhooks::WebhookRepository::new(pg_pool.clone()),
                ));
            #[cfg(feature = "enterprise")]
            let sp = sp
                .with_shadow_investigation(licensed_shadow_investigation.clone())
                .with_case_grouping(case_grouping_hook.clone());
            Arc::new(sp)
        };

        // Wire shadow investigation and case grouping into detection service
        // (enterprise only).
        #[cfg(feature = "enterprise")]
        let detection_service = detection_service
            .with_shadow_investigation(licensed_shadow_investigation.clone())
            .with_case_grouping(case_grouping_hook.clone());

        // Trait-object form of the shadow hook stored on AppState so handler-
        // built CaseService instances can wire it up (NAN-1059 re-triage on
        // alert add). Enterprise hands over the live service; open-core uses
        // the no-op so the cases handlers can call into it unconditionally.
        let shadow_investigation_hook: Arc<dyn nanosiem_core::extensions::ShadowInvestigationHook> = {
            #[cfg(feature = "enterprise")]
            {
                licensed_shadow_investigation
            }
            #[cfg(not(feature = "enterprise"))]
            {
                Arc::new(nanosiem_core::extensions::NoopShadowInvestigationHook)
            }
        };

        // Create disk pressure service for automatic partition eviction
        let ingestion_pause = Arc::new(nanosiem_core::settings::IngestionPauseService::new(
            pg_pool.clone(),
            dual_pool.clickhouse_admin().clone(),
        ));
        let disk_pressure_service = {
            let dp_config = DiskPressureConfig::default();
            let dp_audit = AuditEmitter::new(dual_pool.clone());
            Arc::new(DiskPressureService::new(
                dual_pool.clickhouse_admin().clone(),
                pg_pool.clone(),
                dp_audit,
                dp_config,
                ingestion_pause.clone(),
            ))
        };

        #[cfg(feature = "enterprise")]
        let (case_events_tx, _) = tokio::sync::broadcast::channel(256);

        // NAN-948: wire `SourceConfigService::update_dynamic_router` to
        // the same deploy lock that `ParserService`'s inner
        // `VectorConfigManager` uses. Without this, the two services'
        // read-mutate-write of `_router.toml` can interleave and the
        // later writer clobbers the earlier one's changes.
        let vector_config_dir = get_vector_config_dir();
        // NAN-5678: staging and backups outside the watched tree where
        // Compose says so (VECTOR_CONFIG_WORK_DIR).
        let parser_service = ParserService::with_vector_config_dirs(
            pg_pool.clone(),
            &vector_config_dir,
            std::env::var(nanosiem_parsers::parsers::VECTOR_CONFIG_WORK_DIR_ENV).ok().as_deref(),
        );
        let source_config_service =
            SourceConfigService::with_vector_config_dir(pg_pool.clone(), &vector_config_dir)
                .with_deploy_lock(parser_service.deploy_lock());

        // NAN-2297: taken before the struct literal below moves `parser_service`.
        let shared_vector_config = parser_service.vector_config();
        // NAN-5611: generations outside the watched tree where Compose says so.
        let vector_config_publisher = Arc::new(nanosiem_parsers::VectorConfigPublisher::new(
            pg_pool.clone(),
            nanosiem_parsers::parsers::vector_config_publication_root(
                std::path::Path::new(&vector_config_dir),
                std::env::var(nanosiem_parsers::parsers::VECTOR_CONFIG_PUBLICATION_DIR_ENV)
                    .ok()
                    .as_deref(),
            ),
            node_id.clone(),
        ));

        // Per-source RBAC scoping (NAN-1799). The repo backs the source-scopes
        // admin handlers (restricted registry + group grants); the resolver
        // computes a user's deny-set ScopeSet from that registry + their
        // grants, FAIL-CLOSED on PG unavailability, and is called by the auth
        // middleware. Both share the same PG pool as the other RBAC repos.
        // Mutations through the repo must call `resolver.invalidate()`.
        let source_scope_repo = SourceScopeRepository::new(pg_pool.clone());
        let source_scope_resolver = SourceScopeResolver::new(pg_pool.clone());
        let nanostore_obs_eval_permits = super::schedulers::resolve_nanostore_obs_concurrency(
            pg_pool.options().get_max_connections(),
        );
        #[cfg(not(feature = "enterprise"))]
        let _ = standalone_embedded_search;
        #[cfg(feature = "enterprise")]
        let mssp_enclave = match explicit_mssp_enclave {
            Some(rt) => Some(rt),
            None => match nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime::from_env(Some(
                pg_pool.clone(),
            )) {
                Ok(Some(rt)) => {
                    tracing::info!(
                        enclave_id = %rt.config.enclave_id,
                        enclave_slug = %rt.config.enclave_slug,
                        "Opt-in MSSP Enclave Adapter enabled"
                    );
                    Some(Arc::new(rt))
                }
                Ok(None) => None,
                Err(err) => {
                    // Fail closed: an enclave configured with MSSP env vars MUST NOT silently
                    // boot with `mssp_enclave = None`, which would disable kill-switch, quota,
                    // and revocation controls while leaving the container running.
                    panic!(
                        "CRITICAL: Invalid MSSP Enclave Adapter configuration ({err}); refusing to start enclave with disabled MSSP controls"
                    );
                }
            },
        };

        #[cfg(feature = "enterprise")]
        let embedded_search_state = if mssp_enclave.is_some() {
            if let Some(ref nano_backend) = nano_ocsf {
                let search_auth_state = nanosiem_search::AuthState {
                    token_service: token_service.clone(),
                    api_key_service: Some(api_key_service.clone()),
                    auth_enabled,
                    permission_resolver: Some(Arc::new(
                        nanosiem_core::auth::PermissionResolver::new(pg_pool.clone()),
                    )),
                    source_scope_resolver: Some(Arc::new(source_scope_resolver.clone())),
                    user_status_resolver: Some(Arc::new(
                        nanosiem_core::auth::UserStatusResolver::new(pg_pool.clone()),
                    )),
                    agentlane_gate: Some(Arc::new(
                        nanosiem_search::agentlane_gate::PgAgentLaneGate::new(pg_pool.clone()),
                    )),
                    owner_tenant_claims: Some(Arc::new(
                        nanosiem_search::middleware::PgOwnerTenantClaims::new(pg_pool.clone()),
                    )),
                    mssp_session_verifier: None,
                };
                let mut search_state = nanosiem_search::SearchState::new_nano_ocsf(
                    dual_pool.clone(),
                    search_auth_state,
                    Arc::clone(nano_backend),
                    standalone_embedded_search,
                )
                .await;
                if let Some(ref shared_sql) = shared_nano_sql_executor {
                    search_state = search_state.with_agentlane_executor(Arc::clone(shared_sql));
                }
                tracing::info!(
                    "Embedded interactive /api/search* routes initialized for MSSP customer enclave (shared NanoOcsfBackend)"
                );
                Some(search_state)
            } else {
                None
            }
        } else {
            None
        };

        let git_airgap = config.airgap;
        Self {
            // Services using DualPool for ClickHouse log queries
            search_service,
            user_search_service,
            detection_service,
            // NAN-1581: flag-aware lookup service shared with the management
            // handlers so create/upload/row ops follow LOOKUP_STORAGE_BACKEND.
            lookup_service: lookup_service_for_state,

            // Services using PostgreSQL only (or with optional ClickHouse for stats)
            distributed_scheduler: Arc::new(RwLock::new(None)),
            node_id,
            leader_fence: nanosiem_core::leader::LeaderFence::disabled(),
            enrichment: Arc::new(RwLock::new(enrichment_service)),
            parser_service,
            // NAN-2297: share ParserService's config manager, so all three
            // writers to the Vector config tree (parsers, log sources, source
            // configs) serialize on ONE deploy mutex. Building a second manager
            // here gave log-source publishes a private lock while they staged
            // into the same directory.
            log_source_service: LogSourceService::with_dual_pool_and_vector_config(
                &dual_pool,
                shared_vector_config,
            ),
            log_source_deploy_jobs: Arc::new(
                nanosiem_parsers::log_sources::deploy_jobs::DeployJobRunner::with_pool(
                    dual_pool.postgres().clone(),
                ),
            ),
            // ClickHouse-backed rollup of per-source_type events/bytes/last_event_at.
            // Reads through `table_names.read("logs_per_source_5m")` so it picks
            // the `_distributed` wrapper automatically in cluster mode (see
            // `DISTRIBUTED_TABLE_SET` in `nanosiem-core/src/db/dual_pool.rs`).
            log_telemetry_service: LogTelemetryService::new(
                dual_pool.clickhouse().clone(),
                dual_pool.table_names(),
            ),
            source_config_service,
            vector_config_publisher,
            #[cfg(feature = "enterprise")]
            melod_service,
            // Risk service needs DualPool for time-windowed queries (findings are in ClickHouse)
            // Same instance is also wired into search_service as a CloudRiskProvider above (NAN-873).
            #[cfg(feature = "enterprise")]
            risk_service,
            query_library: QueryLibraryRepository::new(pg_pool.clone()),

            // Store both pools
            #[cfg(feature = "enterprise")]
            melod_job_repo: MelodJobRepository::new(pg_pool.clone()),
            #[cfg(feature = "enterprise")]
            wizard_session_repo: WizardSessionRepository::new(pg_pool.clone()),
            #[cfg(feature = "enterprise")]
            melod_session_repo: MelodSessionRepository::new(pg_pool.clone()),
            ip_allowlist_service: Arc::new(
                IpAllowlistService::new(pg_pool.clone()).with_component("nanosiem-api"),
            ),
            ingest_token_service: Arc::new(nanosiem_core::ingest_tokens::IngestTokenService::new(
                pg_pool.clone(),
            )),
            onboarding_repo: OnboardingRepository::new(pg_pool.clone()),
            pool: pg_pool,
            dual_pool,
            materialized_view_generator: Arc::new(mv_generator),
            config: Arc::new(config),

            // Auth services
            auth_service,
            local_auth_settings,
            token_service,
            api_key_service,
            session_service,
            permission_service,
            user_repo,
            group_repo,
            role_repo,
            source_scope_repo,
            source_scope_resolver,
            #[cfg(feature = "enterprise")]
            oidc_repo,
            #[cfg(feature = "enterprise")]
            oidc_service,
            auth_enabled,
            #[cfg(feature = "enterprise")]
            notification_service,
            #[cfg(feature = "enterprise")]
            tuning_repository,
            task_registry: TaskRegistry::default(),
            // Audit emitter and query service for ClickHouse audit logging
            audit_emitter,
            audit_query_service,
            // Agent config registry initialized in reload_melod_service
            #[cfg(feature = "enterprise")]
            agent_config_registry,
            #[cfg(feature = "enterprise")]
            melod_built_fingerprint: Arc::new(RwLock::new(None)),
            // Signal processor for bridging ClickHouse signals to PostgreSQL alerts
            signal_processor,
            // Disk pressure service for automatic partition eviction
            disk_pressure_service,
            ingestion_pause,
            identity_service,
            demo_service: None,
            #[cfg(feature = "enterprise")]
            license_status,
            #[cfg(feature = "enterprise")]
            offline_license_snapshot: Arc::new(RwLock::new(
                crate::license_admission::OfflineLicenseSnapshot::default(),
            )),
            #[cfg(feature = "enterprise")]
            sovereign_license,
            encryption_service: Arc::new(nanosiem_core::crypto::EncryptionService::from_env()),
            git_credentials: Arc::new(
                nanosiem_core::git_integration::GitCredentialProvider::new(git_airgap),
            ),
            #[cfg(feature = "enterprise")]
            case_events_tx,
            #[cfg(feature = "enterprise")]
            presence_tracker: Arc::new(nanosiem_enterprise::PresenceTracker::new()),
            #[cfg(feature = "enterprise")]
            shadow_investigation_service: shadow_investigation,
            marketplace_coverage_cache: Arc::new(
                nanosiem_core::marketplace::MarketplaceCoverageCache::new(),
            ),
            search_result_cache: None,
            rule_test_admission: Arc::new(nanosiem_rules::RuleTestAdmission::local()),
            shadow_investigation_hook,
            // P1 audit: shared prevalence handle for in-process config hot-reload
            // (settings PUT handler → live search/detection consumers).
            prevalence_service: prevalence_service_for_state,
            nano_ocsf,
            backparse_jobs: Arc::new(crate::handlers::backparse_jobs::BackparseJobRegistry::new()),
            async_jobs: Arc::new(nanosiem_core::async_jobs::AsyncJobStore::new()),
            nano_signal_processor: Arc::new(std::sync::OnceLock::new()),
            tier0_rules_sync: Arc::new(super::schedulers::Tier0RulesSyncCoordinator::default()),
            baseline_definitions_sync: Arc::new(
                super::schedulers::BaselineDefinitionsSyncCoordinator::default(),
            ),
            nanostore_obs_eval_sem: Arc::new(tokio::sync::Semaphore::new(
                nanostore_obs_eval_permits,
            )),
            #[cfg(feature = "enterprise")]
            tuning_cache: nanosiem_rules::tuning::TuningCache::new(),
            #[cfg(feature = "enterprise")]
            mssp_enclave,
            #[cfg(feature = "enterprise")]
            embedded_search_state,
            system_initialized_cached: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connect_status_cache: Arc::new(
                crate::handlers::log_source_health_series::ScopedTtlSingleflightCache::new(
                    crate::handlers::log_source_health_series::SOURCE_HEALTH_CACHE_TTL,
                    crate::handlers::log_source_health_series::SOURCE_HEALTH_CACHE_CAPACITY,
                ),
            ),
            health_series_cache: Arc::new(
                crate::handlers::log_source_health_series::ScopedTtlSingleflightCache::new(
                    crate::handlers::log_source_health_series::SOURCE_HEALTH_CACHE_TTL,
                    crate::handlers::log_source_health_series::SOURCE_HEALTH_CACHE_CAPACITY,
                ),
            ),
        }
    }

    /// Try to create application state with DualPool from environment
    ///
    /// Both ClickHouse and PostgreSQL are required — boot fails fast if either is
    /// unavailable. The PG-only fallback was removed in NAN-800.
    ///
    /// Requirements: 1.1, 1.2, 1.3, 1.5
    pub async fn try_with_dual_pool(config: ApiConfig) -> Result<Self, DualPoolError> {
        // NAN-6081: Open `NanoOcsfBackend` fail-closed at the top of boot when
        // `NANO_OCSF_DATA_DIR` is configured so misconfiguration aborts startup
        // cleanly instead of booting into a zombie `(nano_ocsf = None, clickhouse = 127.0.0.1:1)` state.
        let ocsf_dir_env = std::env::var("NANO_OCSF_DATA_DIR").ok();
        let (nano_ocsf, nano_data_dir) =
            open_nano_ocsf_from_env_value(ocsf_dir_env.as_deref())?;
        let nano_ocsf_mode = nano_ocsf.is_some();

        // Try to load DualPool configuration from environment
        let dual_config = if nano_ocsf_mode {
            DualPoolConfig::from_env_with_clickhouse_url("http://127.0.0.1:1".to_string())?
        } else {
            DualPoolConfig::from_env()?
        };

        // Initialize DualPool (PostgreSQL-only when NANO_OCSF_DATA_DIR replaces ClickHouse)
        let mut dual_pool = if nano_ocsf_mode {
            tracing::info!(
                "NANO_OCSF_DATA_DIR set — booting nanosiem-api with PostgreSQL only (ZERO ClickHouse)"
            );
            DualPool::new_without_clickhouse(&dual_config).await?
        } else {
            DualPool::new(&dual_config).await?
        };

        // Serving processes never apply PostgreSQL DDL. The one-shot
        // clickhouse_migrator owns both PG and CH migrations; API/jobs refuse
        // startup if that deploy gate was skipped or used a stale binary.
        let pg_pool: &sqlx::PgPool = dual_pool.postgres();
        nanosiem_core::db::ensure_postgres_schema_is_current(pg_pool)
            .await
            .map_err(|error| DualPoolError::PostgresSchemaBehind(error.to_string()))?;
        #[cfg(feature = "enterprise")]
        {
            let overlay_migrator = sqlx::migrate!("../migrations/postgres-enterprise");
            nanosiem_core::db::ensure_migrator_is_current(
                pg_pool,
                &overlay_migrator,
                "enterprise overlay",
            )
            .await
            .map_err(|error| DualPoolError::PostgresSchemaBehind(error.to_string()))?;
        }
        tracing::info!("PostgreSQL schema version OK");

        // Reconcile the persisted row to the v2 product identity on every boot.
        // NANO_TIER remains a compatibility input during the support window;
        // its retired name contributes only historical capacity metadata.
        let tier_settings = nanosiem_core::TierSettings::new(pg_pool.clone());
        let stored = tier_settings
            .get_tier_limits()
            .await
            .map_err(|error| DualPoolError::PostgresHealthCheckError(error.to_string()))?;
        let legacy_capacity = match std::env::var("NANO_TIER") {
            Ok(value) => match value.parse::<nanosiem_core::OrganizationTier>() {
                Ok(tier) => {
                    nanosiem_core::Entitlement::from_legacy_tier(
                        tier,
                        nanosiem_core::EntitlementOperator::SelfRun,
                    )
                    .capacity_gb_per_day
                }
                Err(_) => {
                    tracing::warn!(
                        tier = %value,
                        "Ignoring invalid compatibility NANO_TIER value"
                    );
                    None
                }
            },
            Err(_) => None,
        };
        let provisioned_capacity = match std::env::var(nanosiem_core::CAPACITY_GB_PER_DAY_ENV) {
            Ok(value) if value.trim().is_empty() => None,
            Ok(value) => match nanosiem_core::parse_capacity_gb_per_day(&value) {
                Some(capacity) => Some(capacity),
                None => {
                    tracing::warn!(
                        value = %value,
                        "Ignoring invalid NANO_CAPACITY_GB_PER_DAY; expected a positive finite number"
                    );
                    None
                }
            },
            Err(_) => None,
        };
        let entitlement = nanosiem_core::Entitlement {
            edition: if cfg!(feature = "enterprise") {
                nanosiem_core::EntitlementEdition::Licensed
            } else {
                nanosiem_core::EntitlementEdition::Open
            },
            // A signed air-gap license is authoritative for its operator. All
            // other installs derive the value from platform provisioning; an
            // API caller cannot rewrite it later to evade hosted AI metering.
            operator: if !cfg!(feature = "enterprise") {
                nanosiem_core::EntitlementOperator::SelfRun
            } else if config.airgap {
                stored.entitlement.operator
            } else {
                config.deployment_mode.entitlement_operator()
            },
            capacity_gb_per_day: provisioned_capacity
                .or(legacy_capacity)
                .or(stored.entitlement.capacity_gb_per_day),
        };
        let limits = tier_settings
            .set_entitlement(entitlement)
            .await
            .map_err(|error| DualPoolError::PostgresHealthCheckError(error.to_string()))?;
        // NAN-5055: only the online license check-in may grant an AI
        // allowance. When it is not the admission authority (open build,
        // C05/air-gap, no or partial tuple), clear any grant a previous
        // online configuration left behind so it cannot outlive its source.
        if !cfg!(feature = "enterprise") || !matches!(config.online_license_config(), Ok(Some(_))) {
            tier_settings
                .set_granted_ai_credits(None)
                .await
                .map_err(|error| DualPoolError::PostgresHealthCheckError(error.to_string()))?;
        }
        tracing::info!(
            offering = limits.entitlement.offering_name(),
            edition = %limits.entitlement.edition,
            operator = %limits.entitlement.operator,
            capacity_gb_per_day = ?limits.entitlement.capacity_gb_per_day,
            "Reconciled v2 entitlement"
        );

        if nano_ocsf_mode {
            tracing::info!(
                "Skipping ClickHouse schema & table validation (NANO_OCSF_DATA_DIR stateless OCSF mode)"
            );
        } else {
            // ClickHouse schema is managed out-of-process by the clickhouse_migrator
            // binary (NAN-607): K8s pre-deploy Job, or the docker-compose
            // `clickhouse-migrate` service. We only verify the schema is up-to-date
            // here — DDL never executes from the api hot path. A stale schema is a
            // hard startup failure; serving traffic against a behind schema masks
            // upstream deploy bugs and risks corruption.
            tracing::info!("Verifying ClickHouse schema version...");
            let (admin_client, _is_admin) = dual_config.create_admin_clickhouse_client();
            let ch_migrator =
                ClickHouseMigrator::new(admin_client, dual_config.clickhouse_database.clone());
            let ch_migrations_path = std::path::Path::new("./clickhouse");
            // NAN-5271: an unset profile now means OCSF; refuse it on a UDM install
            // with the fix, rather than an opaque "ocsf/ migrations behind" error.
            ch_migrator
                .refuse_unset_profile_on_udm_install(
                    &std::env::var(nanosiem_core::schema::SCHEMA_PROFILE_ENV).unwrap_or_default(),
                )
                .await
                .map_err(DualPoolError::SchemaBehind)?;
            ch_migrator
                .check_schema_up_to_date(ch_migrations_path)
                .await
                .map_err(|e| DualPoolError::SchemaBehind(e.to_string()))?;
            if config.schema_profile().id() == nanosiem_core::schema::SchemaId::Ocsf {
                ch_migrator
                    .check_schema_up_to_date_with_prefix(
                        std::path::Path::new("./clickhouse/ocsf/migrations"),
                        "ocsf/",
                    )
                    .await
                    .map_err(|e| DualPoolError::SchemaBehind(e.to_string()))?;
            }
            // Enterprise startup must prove the packaged overlay is present and
            // current. Skipping an absent directory would serve without the C05
            // witness schema.
            #[cfg(feature = "enterprise")]
            {
                let ch_enterprise_path = std::path::Path::new("./clickhouse-enterprise");
                if !ch_enterprise_path.is_dir() {
                    return Err(DualPoolError::SchemaBehind(format!(
                        "enterprise ClickHouse overlay directory is missing: {}",
                        ch_enterprise_path.display()
                    )));
                }
                ch_migrator
                    .check_schema_up_to_date(ch_enterprise_path)
                    .await
                    .map_err(|e| DualPoolError::SchemaBehind(e.to_string()))?;
            }
            tracing::info!("ClickHouse schema version OK");

            {
                let profile = config.schema_profile();
                let key = match profile.id() {
                    nanosiem_core::schema::SchemaId::Ocsf | nanosiem_core::schema::SchemaId::Deviations => "ocsf_logs",
                    nanosiem_core::schema::SchemaId::Udm
                    | nanosiem_core::schema::SchemaId::Spans
                    | nanosiem_core::schema::SchemaId::Metrics
                    | nanosiem_core::schema::SchemaId::Risk
                    | nanosiem_core::schema::SchemaId::Signals => "logs",
                };
                let local_table = dual_pool.table_names().local(key);
                match nanosiem_core::schema::validate_active_schema_table(
                    dual_pool.clickhouse(),
                    profile.as_ref(),
                    &local_table,
                )
                .await
                {
                    Ok(()) => {
                        tracing::info!(
                            schema = ?profile.id(),
                            table = %local_table,
                            "Active schema profile table validated"
                        );
                    }
                    Err(nanosiem_core::schema::SchemaValidationError::ProbeFailed {
                        table,
                        message,
                    }) => {
                        tracing::warn!(
                            table = %table,
                            error = %message,
                            "Schema profile table validation probe could not run; skipping (CH read error mid-boot)"
                        );
                    }
                    Err(e) => {
                        return Err(DualPoolError::SchemaBehind(e.to_string()));
                    }
                }
                if profile.id() == nanosiem_core::schema::SchemaId::Ocsf {
                    match nanosiem_core::schema::refresh_live_event_json_hints(
                        dual_pool.clickhouse(),
                        &local_table,
                    )
                    .await
                    {
                        Ok(n) => {
                            tracing::info!(table = %local_table, live_hints = n, "OCSF event JSON type hints detected")
                        }
                        Err(e) => {
                            tracing::warn!(table = %local_table, error = %e, "OCSF event JSON hint probe failed; using the parity form")
                        }
                    }
                }
            }

            // Re-detect cluster state. DualPool::new() runs before this check, so
            // is_clustered may reflect the pre-distributed-tables view; the
            // pre-deploy migrator creates distributed tables and we need a
            // post-create read for the runtime pool.
            dual_pool
                .refresh_cluster_state(&dual_config.clickhouse_database)
                .await;

            tracing::info!("DualPool initialized - using ClickHouse for log storage");
        }

        let mut state =
            Self::new_with_dual_pool_and_nano(dual_pool, config, nano_ocsf, nano_data_dir).await;

        // Swap the in-process presence tracker + marketplace coverage cache
        // for Redis-backed versions so cross-replica state is consistent.
        // Valkey is deployed alongside the API in prod; both fall back
        // to their disabled/in-memory variants if Redis is unreachable.
        //
        // - PresenceTracker — see NAN-420.
        // - MarketplaceCoverageCache (NAN-609) — without it, every fresh
        //   browser tab on every replica re-runs the ~10s coverage SQL.
        if let Ok(redis_url) = std::env::var("REDIS_URL") {
            if !redis_url.is_empty() {
                #[cfg(feature = "enterprise")]
                {
                    state.presence_tracker = std::sync::Arc::new(
                        nanosiem_enterprise::PresenceTracker::try_with_redis_url(&redis_url).await,
                    );
                }
                state.marketplace_coverage_cache = std::sync::Arc::new(
                    nanosiem_core::marketplace::MarketplaceCoverageCache::try_with_redis_url(
                        &redis_url,
                    )
                    .await,
                );
                // NAN-702: same Valkey powers the panel-query result cache
                // so dashboard refreshes hit the same compressed responses the
                // search HTTP handler caches.
                state.search_result_cache =
                    nanosiem_search::cache::SearchResultCache::connect(&redis_url).await;
                state.rule_test_admission = std::sync::Arc::new(
                    nanosiem_rules::RuleTestAdmission::try_with_redis_url(&redis_url).await,
                );
                state.async_jobs = std::sync::Arc::new(
                    nanosiem_core::async_jobs::AsyncJobStore::try_with_redis_url(&redis_url).await,
                );
                tracing::info!(
                    "Cross-replica caches and rule-test admission initialized with Redis"
                );

                // NAN-682: wire the same Valkey into the JWT JTI denylist
                // so logout-driven revocations propagate across API replicas.
                // Both `token_service` and the AuthService's internal copy
                // share the local DashMap denylist already; here we additionally
                // share the Redis handle so cross-pod revocation works.
                match nanosiem_core::auth::token::redis_denylist_from_url(&redis_url).await {
                    Ok(denylist) => {
                        state.token_service.set_redis(denylist.clone());
                        state.auth_service.token_service().set_redis(denylist);
                        tracing::info!("JWT JTI denylist initialized with Redis (cross-pod revocation enabled)");
                    }
                    Err(e) if state.token_service.revocation_fail_closed() => {
                        // NAN-5214: HA mode never runs fail-open for life
                        // because Valkey was down at boot; requests get 503
                        // until the background connect succeeds.
                        tracing::warn!(error = %e, "JWT JTI denylist unreachable at boot; retrying in the background (fail closed)");
                        nanosiem_core::auth::token::spawn_denylist_connect_retry(
                            redis_url.clone(),
                            vec![
                                state.token_service.denylist_slot(),
                                state.auth_service.token_service().denylist_slot(),
                            ],
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to initialize Redis JTI denylist; falling back to per-pod denylist");
                    }
                }
            }
        } else {
            tracing::info!(
                "REDIS_URL not set — distributed caches are disabled and rule-test admission is local (single-node mode)"
            );
        }

        // NAN-5243: PostgreSQL is the durable record of logout revocations;
        // re-read it periodically so one the shared Valkey lost (resync after
        // a Sentinel failover, restart) is enforced again within seconds.
        // Both token services share this DashMap.
        nanosiem_core::auth::token::spawn_revocation_sync(
            state.pool.clone(),
            state.token_service.revoked_jtis_handle(),
        );

        // 2.7.3 GA: best-effort initial push of dynamic baseline definitions and built-in
        // toggles to `nanostore_control_state` and live `nano-spool` ingest replicas on boot.
        if state.nano_ocsf.is_some() {
            state.spawn_nano_baseline_definitions_sync();
        }

        Ok(state)
    }
}

#[cfg(test)]
mod constructors_nano_ocsf_tests {
    use super::{build_detection_service_core, open_nano_ocsf_from_env_value};
    use crate::state::nano_search_executor::NanoOcsfCoreSearchExecutor;
    use chrono::{Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_core::db::{DualPool, DualPoolError};
    use nanosiem_core::lookup::{LookupService, LookupStorageBackend};
    use nanosiem_core::prevalence::PrevalenceService;
    use nanosiem_core::schema::{OcsfProfile, SchemaProfile};
    use nanosiem_core::search::{SearchService, TimeRangeInput};
    use nanosiem_search::NanoOcsfBackend;
    use std::sync::Arc;

    #[test]
    fn nano_ocsf_boot_fails_closed_on_invalid_data_dir_and_allows_unset() {
        // Unset or blank -> ClickHouse dual-pool mode, no error.
        for unset in [None, Some(""), Some("   \t\n ")] {
            let (backend, dir) =
                open_nano_ocsf_from_env_value(unset).expect("unset/blank should not fail");
            assert!(backend.is_none());
            assert!(dir.is_none());
        }

        // Valid empty directory -> mounts NanoOcsfBackend cleanly.
        let valid_dir = tempfile::tempdir().expect("tempdir");
        let (backend, dir) = open_nano_ocsf_from_env_value(valid_dir.path().to_str())
            .expect("valid tempdir should mount nanostore");
        assert!(backend.is_some());
        assert_eq!(dir.as_deref(), Some(valid_dir.path()));

        // Regular file passed where a data directory is required -> MUST fail closed
        // instead of returning `(None, Some(path))` and falling through to 127.0.0.1:1.
        let file_path = valid_dir.path().join("not_a_directory");
        std::fs::write(&file_path, b"corrupt").expect("write file");
        let err = match open_nano_ocsf_from_env_value(file_path.to_str()) {
            Err(e) => e,
            Ok(_) => panic!("file path must fail closed instead of zombie fallback"),
        };
        assert!(
            matches!(err, DualPoolError::ConfigError(_)),
            "expected ConfigError, got {err:?}"
        );
    }

    #[tokio::test]
    async fn detection_service_inherits_nano_ocsf_executor_for_melod_tuning_and_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let ev = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 2,
            "status_id": 2,
            "time": now_ms - 5_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@corp.local" },
            "src_endpoint": { "ip": "203.0.113.42" },
            "message": "Failed MFA challenge"
        });
        let stid = deterministic_source_type_id("okta");
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000, 3002, stid, 1),
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
            payload: ev,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("melod_tune_3002.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "melod_tune_3002".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "melod_tune_3002.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
        // DualPool with dead ClickHouse 127.0.0.1:1 — any ClickHouse hit fails immediately.
        let dual_pool =
            DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/unused").expect("lazy pool");
        let lookup = LookupService::with_backend(
            LookupStorageBackend::Postgres,
            dual_pool.postgres().clone(),
            dual_pool.clickhouse().clone(),
        );
        let prevalence = PrevalenceService::new(
            dual_pool.clickhouse().clone(),
            dual_pool.table_names(),
        );
        let profile: Arc<dyn SchemaProfile> = Arc::new(OcsfProfile::new());

        let mut search_service = SearchService::with_dual_pool_lookup_and_prevalence_and_profile(
            &dual_pool,
            lookup.clone(),
            prevalence.clone(),
            profile.clone(),
        );
        search_service.set_external_executor(Arc::new(NanoOcsfCoreSearchExecutor::new(
            Arc::clone(&backend),
        )));

        let detection_service = build_detection_service_core(
            &dual_pool,
            lookup,
            prevalence,
            profile,
            search_service,
        );
        assert!(
            detection_service.has_external_search_executor(),
            "DetectionService must inherit NanoOcsfCoreSearchExecutor so meloD tune/create never hit 127.0.0.1:1"
        );

        let range = TimeRangeInput::new(
            Utc::now() - Duration::minutes(10),
            Utc::now() + Duration::minutes(1),
        );
        let analysis = detection_service
            .analyze_query_with_time_range(
                "class_uid=3002 status_id=2",
                range,
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("meloD detection historical analysis must run on nanostore without ClickHouse");
        assert_eq!(analysis.total_matches, 1);
        assert_eq!(analysis.sample_events.len(), 1);
    }

    #[tokio::test]
    async fn shadow_investigation_search_service_wires_nanostore_executor_without_clickhouse() {
        use super::build_user_search_service_for_nanostore;
        use nanosiem_core::search::SearchRequest;

        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let ev = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "type_uid": 100701,
            "severity_id": 3,
            "time": now_ms - 5_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Sysmon" } },
            "device": { "hostname": "ws-shadow-01" },
            "process": { "name": "powershell.exe", "cmd_line": "powershell -enc AAA" },
            "message": "Suspicious PowerShell launch on ws-shadow-01"
        });
        let stid = deterministic_source_type_id("windows_sysmon");
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000, 1007, stid, 7),
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_995,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_sysmon".to_string(),
            wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
            payload: ev,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("shadow_inv_1007.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "shadow_inv_1007".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "shadow_inv_1007.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
        let dual_pool =
            DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/unused").expect("lazy pool");
        let lookup = LookupService::with_backend(
            LookupStorageBackend::Postgres,
            dual_pool.postgres().clone(),
            dual_pool.clickhouse().clone(),
        );
        let prevalence = PrevalenceService::new(
            dual_pool.clickhouse().clone(),
            dual_pool.table_names(),
        );
        let profile: Arc<dyn SchemaProfile> = Arc::new(OcsfProfile::new());

        // Start from a bare SearchService without external_executor installed.
        let bare_search = SearchService::with_dual_pool_lookup_and_prevalence_and_profile(
            &dual_pool,
            lookup,
            prevalence,
            profile,
        );
        assert!(!bare_search.has_external_executor());

        // ClickHouse mode (None) keeps external_executor unset.
        let ch_search = build_user_search_service_for_nanostore(&bare_search, None);
        assert!(!ch_search.has_external_executor());

        // Nanostore mode installs NanoOcsfCoreSearchExecutor cleanly.
        let shadow_search = build_user_search_service_for_nanostore(&bare_search, Some(&backend));
        assert!(
            shadow_search.has_external_executor(),
            "ShadowInvestigationService search handle must carry NanoOcsfCoreSearchExecutor in nanostore mode"
        );

        let request = SearchRequest {
            query: "class_uid=1007 process.name=\"powershell.exe\"".to_string(),
            time_range: TimeRangeInput::new(
                Utc::now() - Duration::minutes(10),
                Utc::now() + Duration::minutes(1),
            ),
            limit: Some(100),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let response = nanosiem_core::search::ai_command_policy::with_ai_origin(
            None,
            shadow_search.search(request, &ScopeSet::unrestricted()),
        )
        .await
        .expect("Shadow Investigation search must execute on nanostore without touching dead ClickHouse");
        assert_eq!(response.results.len(), 1);
        assert_eq!(
            backend.lane_headroom_snapshot().elevation_denied_total,
            0,
            "normal shadow investigation queries must not falsely trip elevation_denied_total"
        );

        #[cfg(feature = "enterprise")]
        {
            let _svc = super::build_shadow_investigation_service(
                dual_pool.postgres().clone(),
                &dual_pool,
                &bare_search,
                Some(&backend),
                Arc::new(nanosiem_core::extensions::NoopAiClient),
                3,
            );
        }
    }
}

#[cfg(all(test, feature = "enterprise"))]
mod license_witness_dir_tests {
    use super::{build_clickhouse_handoff_client_from_env, resolve_nanostore_license_witness_dir};
    use std::path::{Path, PathBuf};

    #[test]
    fn prefers_explicit_license_witness_dir_over_data_dir() {
        let fallback = Path::new("/var/lib/nanostore-data");
        let (resolved, explicit) =
            resolve_nanostore_license_witness_dir(Some("  /var/lib/nano-license-witness  "), fallback);
        assert!(explicit);
        assert_eq!(resolved, PathBuf::from("/var/lib/nano-license-witness"));
    }

    #[test]
    fn falls_back_to_data_dir_when_license_witness_dir_unset_or_blank() {
        let fallback = Path::new("/var/lib/nanostore-data");
        for unset in [None, Some(""), Some("   \t\n ")] {
            let (resolved, explicit) = resolve_nanostore_license_witness_dir(unset, fallback);
            assert!(!explicit);
            assert_eq!(resolved, fallback);
        }
    }

    #[test]
    fn clickhouse_handoff_client_is_none_in_pure_nanostore_and_some_on_cutover() {
        // Pure NanoStore: CLICKHOUSE_URL unset or blank -> None.
        assert!(build_clickhouse_handoff_client_from_env(|_| None).is_none());
        assert!(build_clickhouse_handoff_client_from_env(|k| match k {
            "CLICKHOUSE_URL" => Some("   \t\n ".to_string()),
            _ => None,
        })
        .is_none());

        // In-place cutover: CLICKHOUSE_URL set -> Some(client).
        assert!(build_clickhouse_handoff_client_from_env(|k| match k {
            "CLICKHOUSE_URL" => Some("http://clickhouse:8123".to_string()),
            "CLICKHOUSE_DATABASE" => Some("nanosiem".to_string()),
            "CLICKHOUSE_USER" => Some("nanosiem".to_string()),
            "CLICKHOUSE_PASSWORD" => Some("secret-pass".to_string()),
            _ => None,
        })
        .is_some());
    }

    #[tokio::test]
    async fn clickhouse_handoff_client_targets_configured_url_database_and_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_bytes = Vec::new();
            let mut chunk = [0u8; 1024];
            while req_bytes.len() < 8192 {
                let n = sock.read(&mut chunk).await.expect("read");
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&chunk[..n]);
                if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&req_bytes).to_string();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            req
        });

        let url = format!("http://{addr}");
        let client = build_clickhouse_handoff_client_from_env(|k| match k {
            "CLICKHOUSE_URL" => Some(url.clone()),
            "CLICKHOUSE_DATABASE" => Some("custom_db".to_string()),
            "CLICKHOUSE_USER" => Some("handoff_user".to_string()),
            "CLICKHOUSE_PASSWORD" => Some("handoff_secret".to_string()),
            _ => None,
        })
        .expect("handoff client");

        // Trigger a query against our probe socket; we only inspect the HTTP request wire.
        let _ = client
            .with_compression(clickhouse::Compression::None)
            .query("SELECT 1")
            .execute()
            .await;

        let captured = server.await.expect("server join");
        assert!(
            captured.contains("database=custom_db"),
            "expected database=custom_db in request: {captured}"
        );
        assert!(
            captured.contains("network_compression_method=LZ4"),
            "expected LZ4 compression pin in request: {captured}"
        );
        assert!(
            captured.contains("readonly=1"),
            "expected readonly=1 in request: {captured}"
        );
        let lower = captured.to_ascii_lowercase();
        assert!(
            lower.contains("x-clickhouse-user: handoff_user"),
            "expected x-clickhouse-user header in request: {captured}"
        );
        assert!(
            lower.contains("x-clickhouse-key: handoff_secret"),
            "expected x-clickhouse-key header in request: {captured}"
        );
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn shadow_investigation_and_decision_ai_concurrency_defaults_and_clamps() {
        // LLM-bound Tier-2 investigations default to 16 on nano/spool (decoupled from search lane),
        // while keeping conservative 3 on ClickHouse where SemaphoreBoundedSearchExecutor is not installed.
        assert_eq!(super::DEFAULT_SHADOW_MAX_CONCURRENT_NANOSTORE, 16);
        assert_eq!(super::DEFAULT_SHADOW_MAX_CONCURRENT_CLICKHOUSE, 3);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, None), 16);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("")), 16);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("0")), 16);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("invalid")), 16);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("1")), 1);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some(" 24 ")), 24);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("64")), 64);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(true, Some("99")), 64);

        // ClickHouse default remains 3 unless explicitly overridden via NANO_SHADOW_MAX_CONCURRENT (1..=64).
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(false, None), 3);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(false, Some("0")), 3);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(false, Some("invalid")), 3);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(false, Some("12")), 12);
        assert_eq!(super::resolve_shadow_investigation_max_concurrent(false, Some("99")), 64);

        // Fast Tier-1 Decision AI defaults to 32, clamped 1..=64.
        assert_eq!(super::DEFAULT_DECISION_AI_MAX_CONCURRENT, 32);
        assert_eq!(super::resolve_decision_ai_max_concurrent(None), 32);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("   ")), 32);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("0")), 32);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("invalid")), 32);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("1")), 1);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some(" 48 ")), 48);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("64")), 64);
        assert_eq!(super::resolve_decision_ai_max_concurrent(Some("128")), 64);
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn shadow_search_concurrency_scales_below_background_lane_capacity_and_honors_override() {
        // Small-memory node (e.g. background_max_concurrent=2) caps concurrent nano/spool shadow
        // search queries at 1 so 16-64 LLM-bound investigations never saturate 2/2 slots.
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(0), None), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(1), None), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), None), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(3), None), 2);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(4), None), 3);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(12), None), 11);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(17), None), 16);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(64), None), 16);
        // Fallback when no lane controller capacity is supplied defaults to 4.
        assert_eq!(super::resolve_shadow_search_max_concurrent(None, None), 4);

        // Explicit NANO_SHADOW_SEARCH_MAX_CONCURRENT override honored, clamped 1..=32.
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("")), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("0")), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("invalid")), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("1")), 1);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some(" 8 ")), 8);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("32")), 32);
        assert_eq!(super::resolve_shadow_search_max_concurrent(Some(2), Some("99")), 32);
    }

    #[cfg(feature = "enterprise")]
    #[tokio::test]
    async fn semaphore_bounded_search_executor_caps_concurrency_releases_on_cancel_and_never_blocks_cancel() {
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::service::{
            DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome, RawSqlAuditAccess,
        };
        use nanosiem_core::search::{
            ExternalSearchExecutor, FieldValueInfo, RawSqlRequest, SearchError, SearchRequest,
            SearchResponse, TimeRangeInput,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::sync::{Notify, Semaphore};

        struct StubExecutor {
            active: AtomicUsize,
            peak: AtomicUsize,
            completed: AtomicUsize,
            cancelled_calls: AtomicUsize,
            entered_ids: std::sync::Mutex<Vec<usize>>,
            entered: Notify,
            release: Semaphore,
        }

        impl StubExecutor {
            fn new() -> Self {
                Self {
                    active: AtomicUsize::new(0),
                    peak: AtomicUsize::new(0),
                    completed: AtomicUsize::new(0),
                    cancelled_calls: AtomicUsize::new(0),
                    entered_ids: std::sync::Mutex::new(Vec::new()),
                    entered: Notify::new(),
                    release: Semaphore::new(0),
                }
            }

            async fn wait_for_entered_count(&self, target: usize) {
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    loop {
                        let notified = self.entered.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if self.entered_ids.lock().unwrap().len() >= target {
                            return;
                        }
                        notified.await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {target} entered queries"));
            }

            async fn run_guarded(&self, task_id: Option<usize>) -> Result<SearchResponse, SearchError> {
                struct ActiveGuard<'a>(&'a AtomicUsize);
                impl Drop for ActiveGuard<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                let _guard = ActiveGuard(&self.active);
                self.peak.fetch_max(cur, Ordering::SeqCst);
                if let Some(id) = task_id {
                    self.entered_ids.lock().unwrap().push(id);
                }
                self.entered.notify_waiters();
                let permit = self.release.acquire().await.expect("release semaphore open");
                permit.forget();
                self.completed.fetch_add(1, Ordering::SeqCst);
                Ok(SearchResponse {
                    results: Vec::new(),
                    total_count: 0,
                    execution_time_ms: 1,
                    server_wall_ms: Some(1),
                    queue_wait_ms: None,
                    fields: Vec::new(),
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: None,
                    truncated: false,
                    deep_scan: None,
                })
            }
        }

        #[async_trait::async_trait]
        impl ExternalSearchExecutor for StubExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                let id = request
                    .request_id
                    .as_deref()
                    .and_then(|s| s.parse::<usize>().ok());
                self.run_guarded(id).await
            }

            async fn get_field_stats(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _requested_columns: Option<&[String]>,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<FieldStatsOutcome, SearchError> {
                let _ = self.run_guarded(None).await?;
                Ok(FieldStatsOutcome {
                    fields: Vec::new(),
                    rows_examined: Some(0),
                    row_cap: Some(0),
                    columns_dropped: false,
                })
            }

            async fn get_field_values(
                &self,
                _field: &str,
                _query: &str,
                _time_range: &TimeRangeInput,
                _limit: usize,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Vec<FieldValueInfo>, SearchError> {
                let _ = self.run_guarded(None).await?;
                Ok(Vec::new())
            }

            async fn fetch_log_by_id(
                &self,
                _id: &str,
                _time_range: Option<&TimeRangeInput>,
                _source_type: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Option<serde_json::Value>, SearchError> {
                let _ = self.run_guarded(None).await?;
                Ok(None)
            }

            async fn get_dynamic_field_inventory(
                &self,
                _bucket: DynamicFieldBucket,
                _query: Option<&str>,
                _time_range: Option<&TimeRangeInput>,
                _scope: &ScopeSet,
            ) -> Result<DynamicFieldInventory, SearchError> {
                let _ = self.run_guarded(None).await?;
                Ok(DynamicFieldInventory {
                    names: Vec::new(),
                    partial: false,
                    reason: None,
                    rows_examined: Some(0),
                    row_limit: Some(0),
                })
            }

            async fn explain(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _table_view: bool,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<String, SearchError> {
                Ok("SELECT 1".to_string())
            }

            async fn execute_raw_sql(
                &self,
                _request: RawSqlRequest,
                _scope: &ScopeSet,
                _audit: RawSqlAuditAccess,
            ) -> Result<SearchResponse, SearchError> {
                self.run_guarded(Some(999)).await
            }

            async fn cancel_queries(&self, _query_ids: &[String]) -> Result<bool, SearchError> {
                self.cancelled_calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        }

        let stub = Arc::new(StubExecutor::new());
        let bounded = Arc::new(super::SemaphoreBoundedSearchExecutor::new(
            Arc::clone(&stub) as Arc<dyn ExternalSearchExecutor>,
            2,
        ));
        assert_eq!(bounded.permits.available_permits(), 2);

        let mk_req = |idx: usize| SearchRequest {
            query: "*".to_string(),
            time_range: TimeRangeInput::new(
                chrono::Utc::now() - chrono::Duration::minutes(5),
                chrono::Utc::now(),
            ),
            limit: Some(10),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: Some(idx.to_string()),
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        // Launch 6 concurrent queries against a cap of 2.
        let mut handles: Vec<(usize, tokio::task::JoinHandle<Result<SearchResponse, SearchError>>)> =
            Vec::new();
        for idx in 0..6 {
            let exec = Arc::clone(&bounded);
            let req = mk_req(idx);
            handles.push((
                idx,
                tokio::spawn(async move {
                    exec.execute_search(req, &ScopeSet::unrestricted()).await
                }),
            ));
        }

        // Wait until 2 queries are actively executing inside the inner executor.
        stub.wait_for_entered_count(2).await;
        tokio::task::yield_now().await;

        assert_eq!(stub.active.load(Ordering::SeqCst), 2);
        assert_eq!(stub.peak.load(Ordering::SeqCst), 2);
        assert_eq!(bounded.permits.available_permits(), 0);

        // `cancel_queries` and `explain` must NEVER block when query permits are saturated.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            bounded.cancel_queries(&["q-1".to_string()]),
        )
        .await
        .expect("cancel_queries must not deadlock behind saturated search permits")
        .expect("cancel ok");
        assert!(cancelled);
        assert_eq!(stub.cancelled_calls.load(Ordering::SeqCst), 1);

        let explained = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            bounded.explain(
                "*",
                &TimeRangeInput::new(
                    chrono::Utc::now() - chrono::Duration::minutes(5),
                    chrono::Utc::now(),
                ),
                false,
                None,
                &ScopeSet::unrestricted(),
            ),
        )
        .await
        .expect("explain must not block behind saturated search permits")
        .expect("explain ok");
        assert_eq!(explained, "SELECT 1");

        // Deterministically abort one IN-FLIGHT task and one QUEUED task — the permit
        // from the aborted in-flight task must immediately wake a 3rd queued query.
        let (inflight_id, queued_id) = {
            let entered = stub.entered_ids.lock().unwrap();
            let inflight = entered[0];
            let queued = (0..6).find(|id| !entered.contains(id)).expect("queued id");
            (inflight, queued)
        };
        if let Some(pos) = handles.iter().position(|(id, _)| *id == inflight_id) {
            handles.remove(pos).1.abort();
        }
        if let Some(pos) = handles.iter().position(|(id, _)| *id == queued_id) {
            handles.remove(pos).1.abort();
        }
        stub.wait_for_entered_count(3).await;
        assert_eq!(stub.peak.load(Ordering::SeqCst), 2);

        // Release remaining 4 tasks deterministically and verify peak never exceeds 2.
        stub.release.add_permits(4);
        for (_, handle) in handles {
            handle.await.expect("join").expect("search ok");
        }
        assert_eq!(stub.peak.load(Ordering::SeqCst), 2);
        assert_eq!(stub.completed.load(Ordering::SeqCst), 4);
        assert_eq!(bounded.permits.available_permits(), 2);

        // Verify `execute_raw_sql` shares the same bounded permit pool and releases on completion.
        let before_raw = stub.entered_ids.lock().unwrap().len();
        let raw_handle = {
            let exec = Arc::clone(&bounded);
            tokio::spawn(async move {
                exec.execute_raw_sql(
                    RawSqlRequest {
                        sql: "SELECT 1".to_string(),
                        time_range: TimeRangeInput::new(
                            chrono::Utc::now() - chrono::Duration::minutes(5),
                            chrono::Utc::now(),
                        ),
                        limit: Some(10),
                        offset: None,
                    },
                    &ScopeSet::unrestricted(),
                    RawSqlAuditAccess::Hidden,
                )
                .await
            })
        };
        stub.wait_for_entered_count(before_raw + 1).await;
        assert_eq!(bounded.permits.available_permits(), 1);
        stub.release.add_permits(1);
        raw_handle.await.expect("raw join").expect("raw sql ok");
        assert_eq!(bounded.permits.available_permits(), 2);

        // Verify zero-clamping constructor floor of 1 and `max_concurrent_queries()` propagation.
        assert_eq!(bounded.max_concurrent_queries(), Some(2));
        let floor_one = super::SemaphoreBoundedSearchExecutor::new(
            Arc::clone(&stub) as Arc<dyn ExternalSearchExecutor>,
            0,
        );
        assert_eq!(floor_one.permits.available_permits(), 1);
        assert_eq!(floor_one.max_concurrent_queries(), Some(1));

        // Verify `max_concurrent_queries()` takes `min(inner, semaphore_cap)` when inner reports a narrower gate.
        let inner_one = Arc::new(super::SemaphoreBoundedSearchExecutor::new(
            Arc::clone(&stub) as Arc<dyn ExternalSearchExecutor>,
            1,
        ));
        let outer_four = super::SemaphoreBoundedSearchExecutor::new(
            inner_one as Arc<dyn ExternalSearchExecutor>,
            4,
        );
        assert_eq!(outer_four.max_concurrent_queries(), Some(1));
    }
}
