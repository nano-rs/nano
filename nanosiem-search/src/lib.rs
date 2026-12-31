// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoSIEM Search Service library
//!
//! Standalone microservice for log search and query execution. Parses piped
//! queries, generates SQL, and executes searches against ClickHouse.
//!
//! Requirements: 1.3, 3.1, 3.2, 3.3

#[cfg(feature = "enterprise")]
pub mod agentlane_gate;

/// Fail-closed open-edition stub for `agentlane_gate` (C6).
///
/// Keeps `middleware.rs` and `main.rs` compiling under default open features
/// and after `tools/sync-to-nano-mirror.sh` strips `src/agentlane_gate.rs`.
/// Every control-plane check fails closed (`Ok(None)` / `false` / `None`).
#[cfg(not(feature = "enterprise"))]
pub mod agentlane_gate {
    use std::future::Future;
    use std::pin::Pin;

    use chrono::{DateTime, Utc};
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::nano_ocsf::agentlane::{AgentLaneQuota, AgentLaneQuotaTier};

    pub const NAL_TOKEN_PREFIX: &str = "nal_";
    pub type BoxGateFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    #[inline]
    pub fn is_agentlane_path(path: &str) -> bool {
        path == "/api/agentlane" || path.starts_with("/api/agentlane/")
    }

    pub fn parse_nal_token(_raw: &str) -> Option<(Uuid, &str)> {
        None
    }

    pub fn verify_nal_secret(_secret: &str, _salt_hex: &str, _expected_hash_hex: &str) -> bool {
        false
    }

    pub fn quota_for_tier_name(_tier_name: &str) -> AgentLaneQuota {
        AgentLaneQuotaTier::Standard.quota()
    }

    pub fn ip_in_cidrs(_client_ip: &str, _allow_cidrs: &[String]) -> bool {
        false
    }

    #[derive(Debug, Clone)]
    pub struct AgentLaneTokenContext {
        pub token_id: Uuid,
        pub token_name: String,
        pub quota_tier: String,
        pub quota: AgentLaneQuota,
        pub client_ip: Option<String>,
        pub purpose: String,
    }

    #[derive(Debug, Clone)]
    pub struct AgentLaneSettingsState {
        pub enabled: bool,
        pub license_suspended_at: Option<DateTime<Utc>>,
    }

    #[derive(Debug, Clone)]
    pub struct AgentLaneTokenRecord {
        pub id: Uuid,
        pub name: String,
        pub owner_id: Option<Uuid>,
        pub expires_at: Option<DateTime<Utc>>,
        pub ip_allowlist: Vec<String>,
        pub quota_tier: String,
        pub secret_hash: String,
        pub secret_salt: String,
        pub revoked_at: Option<DateTime<Utc>>,
        pub purpose: String,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct AgentLaneUsageDelta {
        pub queries: i64,
        pub failed: i64,
        pub refused: i64,
        pub read_rows: i64,
        pub read_bytes: i64,
        pub result_rows: i64,
        pub duration_ms: i64,
        pub login_failures: i64,
    }

    #[derive(Debug, Clone)]
    pub enum AgentLaneGateError {
        TableMissing,
        Database(String),
    }

    impl std::fmt::Display for AgentLaneGateError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::TableMissing => {
                    write!(f, "agentlane control-plane is unavailable in open edition")
                }
                Self::Database(msg) => write!(f, "agentlane control-plane error: {msg}"),
            }
        }
    }

    pub trait AgentLaneGateStore: Send + Sync {
        fn load_settings(
            &self,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneSettingsState>, AgentLaneGateError>>;

        fn load_network_allow_cidrs(
            &self,
        ) -> BoxGateFuture<'_, Result<Vec<String>, AgentLaneGateError>>;

        fn load_token(
            &self,
            token_id: Uuid,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneTokenRecord>, AgentLaneGateError>>;

        fn record_token_usage(
            &self,
            token_id: Uuid,
            client_ip: Option<String>,
            at: DateTime<Utc>,
            delta: AgentLaneUsageDelta,
        ) -> BoxGateFuture<'_, ()>;
    }

    #[derive(Clone)]
    pub struct PgAgentLaneGate;

    impl PgAgentLaneGate {
        pub fn new(_pool: PgPool) -> Self {
            Self
        }
    }

    impl AgentLaneGateStore for PgAgentLaneGate {
        fn load_settings(
            &self,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneSettingsState>, AgentLaneGateError>> {
            Box::pin(async { Ok(None) })
        }

        fn load_network_allow_cidrs(
            &self,
        ) -> BoxGateFuture<'_, Result<Vec<String>, AgentLaneGateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn load_token(
            &self,
            _token_id: Uuid,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneTokenRecord>, AgentLaneGateError>> {
            Box::pin(async { Ok(None) })
        }

        fn record_token_usage(
            &self,
            _token_id: Uuid,
            _client_ip: Option<String>,
            _at: DateTime<Utc>,
            _delta: AgentLaneUsageDelta,
        ) -> BoxGateFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[derive(Debug, Default)]
    pub struct InMemoryAgentLaneGate;

    impl AgentLaneGateStore for InMemoryAgentLaneGate {
        fn load_settings(
            &self,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneSettingsState>, AgentLaneGateError>> {
            Box::pin(async { Ok(None) })
        }

        fn load_network_allow_cidrs(
            &self,
        ) -> BoxGateFuture<'_, Result<Vec<String>, AgentLaneGateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn load_token(
            &self,
            _token_id: Uuid,
        ) -> BoxGateFuture<'_, Result<Option<AgentLaneTokenRecord>, AgentLaneGateError>> {
            Box::pin(async { Ok(None) })
        }

        fn record_token_usage(
            &self,
            _token_id: Uuid,
            _client_ip: Option<String>,
            _at: DateTime<Utc>,
            _delta: AgentLaneUsageDelta,
        ) -> BoxGateFuture<'_, ()> {
            Box::pin(async {})
        }
    }
}

pub mod cache;
pub mod config;
pub mod denied_source_audit;
pub mod error;
pub mod handlers;
pub mod inflight;
pub mod internal_cache;
pub mod internal_dashboards;
pub mod internal_observability;
pub mod metric_catalog;
pub mod metrics;
pub mod middleware;
pub mod nano_ocsf;
pub mod openapi;
pub mod tenant_routes;

use axum::http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    Method,
};
use axum::http::{HeaderName, HeaderValue};
use axum::{
    middleware as axum_middleware,
    routing::{delete, get, post, put},
    Router,
};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;
use tower_http::classify::{
    ClassifiedResponse, ClassifyResponse, NeverClassifyEos, ServerErrorsAsFailures,
    ServerErrorsFailureClass, SharedClassifier,
};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

/// Server errors are failures (logged at `ERROR` as `"response failed"`), except responses marked
/// with [`nanosiem_api_lib::ExpectedServerError`] (NANO-SERVER-K: retryable capacity backpressure
/// such as `SearchError::ResourceExhausted` / `SearchError::ViewMemoryBusy`). Genuine 500/502/504
/// server errors remain classified as failures.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExpectedAwareServerErrors;

impl ClassifyResponse for ExpectedAwareServerErrors {
    type FailureClass = ServerErrorsFailureClass;
    type ClassifyEos = NeverClassifyEos<ServerErrorsFailureClass>;

    fn classify_response<B>(
        self,
        res: &axum::http::Response<B>,
    ) -> ClassifiedResponse<Self::FailureClass, Self::ClassifyEos> {
        if res
            .extensions()
            .get::<nanosiem_api_lib::ExpectedServerError>()
            .is_some()
        {
            return ClassifiedResponse::Ready(Ok(()));
        }
        ServerErrorsAsFailures::new().classify_response(res)
    }

    fn classify_error<E>(self, error: &E) -> Self::FailureClass
    where
        E: std::fmt::Display + 'static,
    {
        ServerErrorsAsFailures::new().classify_error(error)
    }
}

use nanosiem_core::audit::{AuditEmitter, AuditEvent};
use nanosiem_core::{
    ip_allowlist::IpAllowlistScope,
    search::{
        background::{
            BackgroundJobConfig, BackgroundSearchJobs, SearchJobRepository, SearchJobResultStore,
        },
        AdmissionConfig, AdmissionController, RedisJobStore,
    },
    settings::{SearchAdmissionSettings, SearchQueryLimitsSettings},
    DualPool, InputLookupConfig, InputLookupService, IpAllowlistService, LookupService,
    PrevalenceService, SearchService,
};
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::melod::{AgentConfigRegistry, AgentConfigRegistryConfig, AiPipeAgent};

pub use config::{SearchConfig, SearchRuntimeConfig, SearchServiceRole};
pub use error::SearchError;
pub use metrics::{record_search_query, SearchMetrics};
pub use middleware::{
    auth_middleware, ip_allowlist_middleware, request_id_middleware, sanitize_error_responses,
    AgentLaneGateStore, AgentLaneTokenContext, AuthContext, AuthState, InMemoryAgentLaneGate,
    IpAllowlistState, PgAgentLaneGate, RequestId, REQUEST_ID_HEADER,
};
pub use nano_ocsf::{
    AgentLaneExecutor, AgentLaneQuota, AgentLaneQuotaTier, LaneHeadroomSnapshot,
    LaneStatusSnapshot, NanoMetadataSnapshot, NanoOcsfBackend, NanoSegmentMetaSummary, QueryLane,
    QueryLaneConfig, QueryLaneController, SearchServiceDeviationsExt, DEVIATION_CLASS_UID,
};

/// Shared application state for the Search Service
#[derive(Clone)]
pub struct SearchState {
    /// DualPool for database connections
    pub dual_pool: DualPool,
    /// Search service for query execution
    pub search: Arc<SearchService>,
    /// Lookup service for enrichment
    pub lookup: Arc<LookupService>,
    /// Prevalence service for prevalence data
    pub prevalence: Arc<PrevalenceService>,
    /// Authentication state
    pub auth_state: AuthState,
    /// Fail-closed source-scope resolver (NAN-1797). Shares the Arc-backed
    /// cache with `auth_state.source_scope_resolver`; retained on the shared
    /// state so handlers can resolve the per-user deny set without reaching
    /// through `auth_state`. `None` when source-scoping is not wired
    /// (auth-disabled / minimal setups).
    pub source_scope_resolver: Option<Arc<nanosiem_core::auth::SourceScopeResolver>>,
    /// Audit emitter for logging sharing events
    pub audit_emitter: Arc<AuditEmitter>,
    /// Service start time for uptime tracking
    pub start_time: Instant,
    /// Leader election status (None = election disabled, always serve)
    leader_rx: Option<watch::Receiver<bool>>,
    /// Search result cache (Valkey/Redis — None if unavailable)
    pub result_cache: Option<cache::SearchResultCache>,
    /// Shared request ownership used to authorize cancellation on any search replica.
    query_owner_redis: Option<redis::aio::ConnectionManager>,
    /// IP allowlist service for access control
    pub ip_allowlist_service: Arc<IpAllowlistService>,
    /// Durable background search jobs (NAN-4915): PG control plane, CH result
    /// rows, leased worker pool. Workers are started by `main` via
    /// `background_jobs.start()`.
    pub background_jobs: BackgroundSearchJobs,
    /// Optional stateless `nano-ocsf` backend (NAN-5991). When `Some`, search
    /// handlers and health/ready delegate directly to `nano-ocsf` with zero
    /// ClickHouse dependency.
    pub nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    /// Isolated native `nanostore` Agent Lane executor (NAN-6024). Owns its own
    /// bounded concurrency semaphore, per-token sliding-window QPM limiter,
    /// timeout, row cap, and DuckDB memory cap — completely decoupled from
    /// interactive human search admission.
    pub agentlane: Arc<AgentLaneExecutor>,
    /// P0-5: Shared Agent Lane control-plane gate for async `last_used_at` and
    /// `agentlane_usage_hourly` accounting (`None` in standalone/test mode).
    pub agentlane_gate: Option<Arc<dyn AgentLaneGateStore>>,
    /// True when booted via `SearchState::new_standalone` / `new_nano_ocsf(..., standalone = true)`
    /// without a reachable PostgreSQL control plane.
    is_standalone: bool,
}

impl SearchState {
    /// Create a new SearchState with the given DualPool
    pub async fn new(dual_pool: DualPool, auth_state: AuthState) -> Self {
        // Create lookup service. NAN-1581: row-data backend selected by
        // LOOKUP_STORAGE_BACKEND (default ClickHouse); registry stays in Postgres.
        // Must match the API's selection so reads/writes agree on a backend.
        let lookup = Arc::new(LookupService::with_backend(
            nanosiem_core::lookup::LookupStorageBackend::from_env(),
            dual_pool.postgres().clone(),
            dual_pool.clickhouse().clone(),
        ));

        // Create prevalence service (uses ClickHouse client directly).
        // P1 audit: build via `with_database_config` so this process honors the
        // persisted admin config (rarity_threshold, tracking toggles) at boot
        // instead of the hardcoded defaults. A background poll below keeps it
        // fresh when the config is changed on nanosiem-api at runtime.
        let prevalence = Arc::new(
            PrevalenceService::with_database_config(
                dual_pool.clickhouse().clone(),
                dual_pool.table_names(),
                dual_pool.postgres(),
            )
            .await,
        );

        // Try loading admission config from PostgreSQL first, fall back to env vars
        let admission_config = Self::load_admission_config(&dual_pool).await;
        tracing::info!(
            "Admission controller configured: global_adhoc_limit={}, per_user_limit={}, max_queue_depth={}, queue_timeout_ms={}",
            admission_config.global_adhoc_limit,
            admission_config.per_user_limit,
            admission_config.max_queue_depth,
            admission_config.queue_timeout_ms,
        );
        let admission_controller = Arc::new(AdmissionController::new(admission_config));
        admission_controller.start_drain_loop();

        // Create search service with lookup and prevalence support.
        // OCSF Phase 3a (NAN-1241): the search microservice (which actually
        // executes queries) resolves the active schema profile from
        // NANO_SCHEMA_PROFILE so queries run against the selected schema's table
        // (`ocsf_logs` for OCSF) and resolve fields under it — mirroring
        // nanosiem-api. Default `udm`; an unrecognized value fails fast (NAN-800).
        let schema_profile = nanosiem_core::schema::active_profile_from_env()
            .unwrap_or_else(|e| panic!("invalid NANO_SCHEMA_PROFILE: {e}"));
        tracing::info!(schema = ?schema_profile.id(), "Search service schema profile");
        // CH-2610 (NAN-4923): read a hinted `event` path's typed subcolumn only
        // when this deployment's table really carries the hint (see
        // `schema::is_event_json_hint`); otherwise keep the parity form.
        if schema_profile.id() == nanosiem_core::schema::SchemaId::Ocsf {
            let local_table = dual_pool.table_names().local("ocsf_logs");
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
        let mut search_svc = SearchService::with_dual_pool_lookup_and_prevalence_and_profile(
            &dual_pool,
            (*lookup).clone(),
            (*prevalence).clone(),
            schema_profile,
        );

        // Wire admission controller into search service
        search_svc.set_admission_controller(admission_controller.clone());

        // NAN-4926: `dataset=risk` binds the watchlist weights (enterprise).
        #[cfg(feature = "enterprise")]
        search_svc.set_risk_score_weights_source(
            dual_pool.postgres().clone(),
            std::sync::Arc::new(
                nanosiem_enterprise::risk::score_weights_source::WatchlistScoreWeights::new(
                    dual_pool.postgres().clone(),
                ),
            ),
        );

        // Load query safety limits from database on boot
        Self::load_query_limits_on_boot(&dual_pool, &search_svc, None).await;

        // Start background config polling (checks PostgreSQL every 60s for admin
        // changes). P1 audit: also refresh prevalence config so this process
        // honors runtime rarity_threshold / tracking-toggle changes made on
        // nanosiem-api (cross-process hot-reload, bounded by the poll interval).
        Self::start_config_polling(
            dual_pool.clone(),
            admission_controller.clone(),
            prevalence.clone(),
            None,
        );

        // Add inputlookup service for URL-based enrichment. Wire the internal
        // lookup layer so `| inputlookup <internal_table>` reads the CH/PG-backed
        // lookup table directly (NAN-1581 Phase 5).
        // NAN-5443: the host allowlist is INPUTLOOKUP_ALLOWED_DOMAINS merged
        // with the admin list from Settings > Lookup URLs, re-read every 30 s
        // (see `nanosiem_core::inputlookup::allowlist` for precedence). An
        // empty effective list keeps the default (public hosts allowed).
        nanosiem_core::inputlookup::allowlist::start_refresh(dual_pool.postgres().clone()).await;
        let inputlookup_service = InputLookupService::new(InputLookupConfig::from_env())
            .with_managed_allowlist(nanosiem_core::inputlookup::allowlist::DeploymentAllowlist::from_env())
            .with_lookup_service(lookup.clone());
        search_svc.set_inputlookup_service(inputlookup_service);
        tracing::info!("InputLookup service configured for Search Service");

        // Wire AI Pipe agent for inline LLM classification (optional — graceful degradation).
        // AiPipeAgent satisfies extensions::AiClient via the adapter impl in
        // nanosiem-melod/src/melod/ai_pipe_agent.rs. Open-core builds skip
        // wiring; the search service's `Arc<dyn AiClient>` field stays None and
        // `| ai` pipes return rows tagged `ai_verdict = "SKIPPED"`.
        #[cfg(feature = "enterprise")]
        match Self::create_ai_pipe_agent(&dual_pool).await {
            Ok(agent) => {
                search_svc.set_ai_client(std::sync::Arc::new(agent));
                tracing::info!("AI Pipe agent configured for Search Service");
            }
            Err(e) => {
                tracing::warn!(
                    "AI Pipe agent not available (queries with | ai will return without AI enrichment): {}",
                    e
                );
                // NAN-3185: say WHY on every `| ai` row (instead of the open-core
                // "AI unavailable in this build") and retry lazily, so a config
                // fix in Postgres doesn't need a restart.
                let pool = dual_pool.clone();
                let factory: nanosiem_core::extensions::AiClientFactory = Arc::new(move || {
                    let pool = pool.clone();
                    Box::pin(async move {
                        Self::create_ai_pipe_agent(&pool).await.map(|agent| {
                            Arc::new(agent) as Arc<dyn nanosiem_core::extensions::AiClient>
                        })
                    })
                });
                search_svc.set_ai_client(Arc::new(
                    nanosiem_core::extensions::DeferredAiClient::new(
                        "AI not configured for search service",
                        e,
                        std::time::Duration::from_secs(60),
                        factory,
                    ),
                ));
            }
        }

        // Connect to Valkey/Redis for job store, cancellation ownership, and
        // result caching (optional).
        let redis_url = std::env::var("REDIS_URL").ok();
        let query_owner_redis = match redis_url.as_deref() {
            Some(url) => Self::connect_redis(url).await,
            None => None,
        };

        // Wire Redis for job store and cluster-wide admission limits (falls back to in-memory/local)
        if let Some(ref url) = redis_url {
            if let Some(redis_store) = RedisJobStore::connect(url).await {
                search_svc.set_job_store(Arc::new(redis_store));
                tracing::info!("Search job store: Redis (active/active enabled)");
            } else {
                tracing::warn!(
                    "Redis job store connection failed — falling back to in-memory (single-instance mode)"
                );
            }

            // NAN-4703: agent-class searches fail closed without Redis here.
            admission_controller.expect_redis();
            // Wire Redis into admission controller for cluster-wide limits
            match Self::connect_redis(url).await {
                Some(conn) => {
                    admission_controller.set_redis(conn).await;
                    tracing::info!("Admission controller: Redis cluster-wide limits enabled");
                }
                None => {
                    tracing::warn!(
                        "Redis admission connection failed — using local per-instance limits"
                    );
                }
            }
        } else {
            tracing::info!(
                "REDIS_URL not set — using in-memory job store and local admission limits"
            );
        }

        let search = Arc::new(search_svc);

        // NAN-4915: durable background jobs share the search service (same
        // SQL generation, scope enforcement and executor) but never its
        // interactive admission controller.
        let background_config = BackgroundJobConfig::from_env();
        tracing::info!(?background_config, "Background search jobs configured");
        let background_jobs = BackgroundSearchJobs::new(
            SearchJobRepository::new(dual_pool.postgres().clone()),
            SearchJobResultStore::new(dual_pool.clickhouse().clone(), dual_pool.table_names()),
            search.clone(),
            background_config,
        );

        // Start periodic polling for query safety limits (checks PostgreSQL every 60s)
        Self::start_query_limits_polling(dual_pool.clone(), search.clone(), None);

        // Start periodic cleanup tasks for query tracker and job store
        Self::start_cleanup_tasks(search.clone());

        // Create audit emitter for logging sharing events
        let audit_emitter = Arc::new(AuditEmitter::new(dual_pool.clone()));
        // NAN-5437: audit AI searches refused by the AI-search command policy.
        let search_audit_sink = nanosiem_core::search::ai_command_policy::EmitterAiCommandAuditSink::new(
            audit_emitter.clone(),
            nanosiem_core::auth::UserRepository::new(dual_pool.postgres().clone()),
        );
        nanosiem_core::search::ai_command_policy::install_audit_sink(search_audit_sink.clone());
        // NAN-5443: audit every external lookup fetch (host only) and refusal.
        nanosiem_core::inputlookup::allowlist::install_fetch_audit_sink(search_audit_sink);

        // Connect to Valkey/Redis for search result caching (optional)
        let result_cache = match redis_url {
            Some(ref url) => cache::SearchResultCache::connect(url).await,
            None => {
                tracing::info!("REDIS_URL not set — search result caching disabled");
                None
            }
        };

        // Create IP allowlist service for access control
        let ip_allowlist_service = Arc::new(
            IpAllowlistService::new(dual_pool.postgres().clone()).with_component("nanosiem-search"),
        );
        nanosiem_core::search::external_executor::install_gdpr_redaction_pool(
            dual_pool.postgres().clone(),
        );

        // Share the middleware's fail-closed source-scope resolver (NAN-1797)
        // so handler-side resolution hits the same Arc-backed registry cache.
        let source_scope_resolver = auth_state.source_scope_resolver.clone();
        let agentlane_gate = auth_state.agentlane_gate.clone();

        Self {
            dual_pool,
            search,
            lookup,
            prevalence,
            auth_state,
            source_scope_resolver,
            audit_emitter,
            start_time: Instant::now(),
            leader_rx: None,
            result_cache,
            query_owner_redis,
            ip_allowlist_service,
            background_jobs,
            nano_ocsf: None,
            agentlane: Arc::new(AgentLaneExecutor::from_env()),
            agentlane_gate,
            is_standalone: false,
        }
    }

    /// Attach a stateless `NanoOcsfBackend` onto an existing `SearchState` (NAN-5991).
    pub fn with_nano_ocsf(mut self, backend: Arc<NanoOcsfBackend>) -> Self {
        self.nano_ocsf = Some(backend);
        self
    }

    /// Returns `true` when this search instance is backed by `nano/spool` and supports
    /// `dataset="deviations"` (`false` on legacy ClickHouse-only installs).
    #[inline]
    pub fn supports_deviations_dataset(&self) -> bool {
        self.nano_ocsf.is_some()
    }

    /// Override the isolated [`AgentLaneExecutor`] (e.g., custom tier/quotas or unit tests).
    pub fn with_agentlane_executor(mut self, executor: Arc<AgentLaneExecutor>) -> Self {
        self.agentlane = executor;
        self
    }

    /// Override the [`AgentLaneGateStore`] used by Agent Lane handlers for async usage tracking.
    pub fn with_agentlane_gate(mut self, gate: Arc<dyn AgentLaneGateStore>) -> Self {
        self.agentlane_gate = Some(gate);
        self
    }

    /// Create a `SearchState` wired to `NanoOcsfBackend` without touching ClickHouse (NAN-5991).
    ///
    /// When `standalone` is `true`, also skips all PostgreSQL boot queries and background
    /// polling tasks so zero-DB local/E2E runs boot instantaneously.
    pub async fn new_nano_ocsf(
        dual_pool: DualPool,
        auth_state: AuthState,
        nano_ocsf: Arc<NanoOcsfBackend>,
        standalone: bool,
    ) -> Self {
        // NAN-6426: nano/spool mode runs without ClickHouse, so unrecognized or
        // spool-aliased values (e.g. `nanostore`, `spool`) must fall back to
        // Postgres just like `nanosiem-api`'s `effective_lookup_storage_backend`.
        let lookup_backend =
            nanosiem_core::lookup::LookupStorageBackend::from_env_for_mode(true);
        let lookup = Arc::new(LookupService::with_backend(
            lookup_backend,
            dual_pool.postgres().clone(),
            dual_pool.clickhouse().clone(),
        ));

        let prevalence = if standalone {
            Arc::new(PrevalenceService::with_config(
                dual_pool.clickhouse().clone(),
                dual_pool.table_names(),
                nanosiem_core::prevalence::PrevalenceConfig::default(),
            ))
        } else {
            Arc::new(
                PrevalenceService::with_database_config(
                    dual_pool.clickhouse().clone(),
                    dual_pool.table_names(),
                    dual_pool.postgres(),
                )
                .await,
            )
        };

        let admission_config = if standalone {
            Self::admission_config_from_env()
        } else {
            Self::load_admission_config(&dual_pool).await
        };
        let admission_controller = Arc::new(AdmissionController::new(admission_config));
        admission_controller.start_drain_loop();

        let schema_profile = nanosiem_core::schema::active_profile_from_env()
            .unwrap_or_else(|e| panic!("invalid NANO_SCHEMA_PROFILE: {e}"));
        tracing::info!(
            schema = ?schema_profile.id(),
            standalone,
            data_dir = %nano_ocsf.store().data_dir().display(),
            "Search service configured with nano-ocsf backend (zero ClickHouse)"
        );

        let mut search_svc = SearchService::with_dual_pool_lookup_and_prevalence_and_profile(
            &dual_pool,
            (*lookup).clone(),
            (*prevalence).clone(),
            schema_profile,
        );
        search_svc.set_admission_controller(admission_controller.clone());

        // Capture runtime handle + initial rarity threshold onto NanoOcsfBackend and attach
        // NanoOcsfCoreSearchExecutor so every core SearchService helper routes through nanostore
        // instead of dead ClickHouse 127.0.0.1:1 (NAN-6084 Deliverable 1).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            nano_ocsf.set_runtime_handle(handle);
        }
        let initial_prev_cfg = prevalence.get_config().await;
        nano_ocsf.set_prevalence_settings(
            initial_prev_cfg.rarity_threshold,
            initial_prev_cfg.enable_hash_tracking,
            initial_prev_cfg.enable_domain_tracking,
            initial_prev_cfg.enable_ip_tracking,
        );
        search_svc.set_external_executor(Arc::new(
            crate::nano_ocsf::backend::NanoOcsfCoreSearchExecutor::new(Arc::clone(&nano_ocsf)),
        ));

        if !standalone {
            nano_ocsf.set_pg_pool(dual_pool.postgres().clone());
            #[cfg(feature = "enterprise")]
            search_svc.set_risk_score_weights_source(
                dual_pool.postgres().clone(),
                std::sync::Arc::new(
                    nanosiem_enterprise::risk::score_weights_source::WatchlistScoreWeights::new(
                        dual_pool.postgres().clone(),
                    ),
                ),
            );
            Self::load_query_limits_on_boot(&dual_pool, &search_svc, Some(&nano_ocsf)).await;
            Self::start_config_polling(
                dual_pool.clone(),
                admission_controller.clone(),
                prevalence.clone(),
                Some(Arc::clone(&nano_ocsf)),
            );
            nanosiem_core::inputlookup::allowlist::start_refresh(dual_pool.postgres().clone())
                .await;

            // Wire AI Pipe agent onto BOTH SearchService and NanoOcsfBackend (NAN-6084 Deliverable 3).
            #[cfg(feature = "enterprise")]
            match Self::create_ai_pipe_agent(&dual_pool).await {
                Ok(agent) => {
                    let client: Arc<dyn nanosiem_core::extensions::AiClient> = Arc::new(agent);
                    search_svc.set_ai_client(Arc::clone(&client));
                    nano_ocsf.set_ai_client(client);
                    tracing::info!("AI Pipe agent configured for Search Service (nano-ocsf)");
                }
                Err(e) => {
                    tracing::warn!(
                        "AI Pipe agent not available in nano-ocsf mode (| ai will return ai_verdict=SKIPPED until configured): {}",
                        e
                    );
                    let pool = dual_pool.clone();
                    let factory: nanosiem_core::extensions::AiClientFactory = Arc::new(move || {
                        let pool = pool.clone();
                        Box::pin(async move {
                            Self::create_ai_pipe_agent(&pool).await.map(|agent| {
                                Arc::new(agent) as Arc<dyn nanosiem_core::extensions::AiClient>
                            })
                        })
                    });
                    let deferred: Arc<dyn nanosiem_core::extensions::AiClient> = Arc::new(
                        nanosiem_core::extensions::DeferredAiClient::new(
                            "AI not configured for search service",
                            e,
                            std::time::Duration::from_secs(60),
                            factory,
                        ),
                    );
                    search_svc.set_ai_client(Arc::clone(&deferred));
                    nano_ocsf.set_ai_client(deferred);
                }
            }
        }

        let inputlookup_service = InputLookupService::new(InputLookupConfig::from_env())
            .with_managed_allowlist(
                nanosiem_core::inputlookup::allowlist::DeploymentAllowlist::from_env(),
            )
            .with_lookup_service(lookup.clone());
        if !standalone {
            nanosiem_core::search::external_executor::install_gdpr_redaction_pool(
                dual_pool.postgres().clone(),
            );
            nano_ocsf.set_lookup_provider(Arc::new(
                crate::nano_ocsf::CoreLookupServiceProvider::new(
                    Some(lookup.clone()),
                    Some(Arc::new(inputlookup_service.clone())),
                ),
            ));
        }
        search_svc.set_inputlookup_service(inputlookup_service);

        let redis_url = if standalone {
            None
        } else {
            std::env::var("REDIS_URL").ok()
        };
        let query_owner_redis = match redis_url.as_deref() {
            Some(url) => Self::connect_redis(url).await,
            None => None,
        };
        if let Some(ref url) = redis_url {
            if let Some(redis_store) = RedisJobStore::connect(url).await {
                search_svc.set_job_store(Arc::new(redis_store));
            }
            admission_controller.expect_redis();
            if let Some(conn) = Self::connect_redis(url).await {
                admission_controller.set_redis(conn).await;
            }
        }

        let search = Arc::new(search_svc);
        let background_config = BackgroundJobConfig::from_env();
        let background_jobs = BackgroundSearchJobs::new(
            SearchJobRepository::new(dual_pool.postgres().clone()),
            SearchJobResultStore::new(dual_pool.clickhouse().clone(), dual_pool.table_names()),
            search.clone(),
            background_config,
        );

        let audit_emitter = Arc::new(AuditEmitter::new(dual_pool.clone()));
        if !standalone {
            Self::start_query_limits_polling(
                dual_pool.clone(),
                search.clone(),
                Some(Arc::clone(&nano_ocsf)),
            );
            let search_audit_sink =
                nanosiem_core::search::ai_command_policy::EmitterAiCommandAuditSink::new(
                    audit_emitter.clone(),
                    nanosiem_core::auth::UserRepository::new(dual_pool.postgres().clone()),
                );
            nanosiem_core::search::ai_command_policy::install_audit_sink(search_audit_sink.clone());
            nanosiem_core::inputlookup::allowlist::install_fetch_audit_sink(search_audit_sink);
        }
        Self::start_cleanup_tasks(search.clone());
        let result_cache = match redis_url {
            Some(ref url) => cache::SearchResultCache::connect(url).await,
            None => None,
        };
        let ip_allowlist_service = Arc::new(
            IpAllowlistService::new(dual_pool.postgres().clone()).with_component("nanosiem-search"),
        );
        let source_scope_resolver = auth_state.source_scope_resolver.clone();
        let agentlane_gate = auth_state.agentlane_gate.clone();

        Self {
            dual_pool,
            search,
            lookup,
            prevalence,
            auth_state,
            source_scope_resolver,
            audit_emitter,
            start_time: Instant::now(),
            leader_rx: None,
            result_cache,
            query_owner_redis,
            ip_allowlist_service,
            background_jobs,
            nano_ocsf: Some(nano_ocsf),
            agentlane: Arc::new(AgentLaneExecutor::from_env()),
            agentlane_gate,
            is_standalone: standalone,
        }
    }

    /// Ergonomic constructor for zero-DB standalone `nano-ocsf` mode (skips all PG + CH boot I/O).
    pub async fn new_standalone(
        dual_pool: DualPool,
        auth_state: AuthState,
        nano_ocsf: Arc<NanoOcsfBackend>,
    ) -> Self {
        Self::new_nano_ocsf(dual_pool, auth_state, nano_ocsf, true).await
    }

    fn admission_config_from_env() -> AdmissionConfig {
        AdmissionConfig {
            global_adhoc_limit: std::env::var("SEARCH_GLOBAL_ADHOC_LIMIT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30),
            per_user_limit: std::env::var("SEARCH_PER_USER_LIMIT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(nanosiem_core::search::admission::DEFAULT_PER_USER_LIMIT),
            max_queue_depth: std::env::var("SEARCH_MAX_QUEUE_DEPTH")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(100),
            queue_timeout_ms: std::env::var("SEARCH_QUEUE_TIMEOUT_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(300_000),
        }
    }

    fn query_owner_key(request_id: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(request_id.as_bytes());
        format!("nanosiem:search:query-owner:{}", hex::encode(digest))
    }

    /// Reserve a client request id for an authenticated user across all search replicas.
    pub async fn reserve_query_owner(
        &self,
        request_id: &str,
        user_id: uuid::Uuid,
    ) -> redis::RedisResult<bool> {
        let Some(mut conn) = self.query_owner_redis.clone() else {
            return Ok(true);
        };
        const OWNER_TTL_SECS: u64 = 60 * 60;
        let key = Self::query_owner_key(request_id);
        let owner = user_id.to_string();
        let inserted: Option<String> = redis::cmd("SET")
            .arg(&key)
            .arg(&owner)
            .arg("NX")
            .arg("EX")
            .arg(OWNER_TTL_SECS)
            .query_async(&mut conn)
            .await?;
        if inserted.is_some() {
            return Ok(true);
        }
        let existing: Option<String> = redis::cmd("GET").arg(&key).query_async(&mut conn).await?;
        if existing.as_deref() != Some(owner.as_str()) {
            return Ok(false);
        }
        // Companion queries reuse the main request id. Keep the proof alive.
        let _: bool = redis::cmd("EXPIRE")
            .arg(&key)
            .arg(OWNER_TTL_SECS)
            .query_async(&mut conn)
            .await?;
        Ok(true)
    }

    /// Resolve request ownership from the shared active/active registry.
    pub async fn shared_query_owner(
        &self,
        request_id: &str,
    ) -> redis::RedisResult<Option<uuid::Uuid>> {
        let Some(mut conn) = self.query_owner_redis.clone() else {
            return Ok(None);
        };
        let owner: Option<String> = redis::cmd("GET")
            .arg(Self::query_owner_key(request_id))
            .query_async(&mut conn)
            .await?;
        Ok(owner.and_then(|value| uuid::Uuid::parse_str(&value).ok()))
    }

    /// Start periodic cleanup for query tracker stale entries and expired search jobs.
    fn start_cleanup_tasks(search: Arc<SearchService>) {
        let search_qt = search.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(15 * 60));
            interval.tick().await; // Skip initial tick
            loop {
                interval.tick().await;
                let removed = search_qt
                    .query_tracker()
                    .cleanup_stale(std::time::Duration::from_secs(3600));
                if removed > 0 {
                    tracing::info!("Query tracker cleanup removed {} stale entries", removed);
                }
                search_qt.job_store().cleanup().await;
            }
        });
    }

    /// Emit an audit event (fire-and-forget, non-blocking)
    /// Start background polling for admission config changes from PostgreSQL.
    /// Checks every 60 seconds and hot-reloads the admission controller if settings changed.
    fn start_config_polling(
        dual_pool: DualPool,
        controller: Arc<AdmissionController>,
        prevalence: Arc<PrevalenceService>,
        nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    ) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.tick().await; // Skip immediate first tick (already loaded at startup)

            loop {
                interval.tick().await;

                let settings_repo = SearchAdmissionSettings::new(dual_pool.postgres().clone());
                match settings_repo.get_config().await {
                    Ok(db_config) => {
                        let new_config = AdmissionConfig {
                            global_adhoc_limit: db_config.global_adhoc_limit,
                            per_user_limit: db_config.per_user_limit,
                            max_queue_depth: db_config.max_queue_depth,
                            queue_timeout_ms: (db_config.queue_timeout_seconds as u64) * 1000,
                        };
                        controller.update_config(new_config).await;
                    }
                    Err(e) => {
                        tracing::debug!(
                            "Config poll: could not read search admission settings: {}",
                            e
                        );
                    }
                }

                // P1 audit: refresh prevalence config so runtime admin changes
                // (rarity_threshold, tracking toggles) take effect here without a
                // restart. update_config also invalidates the prevalence cache.
                let prevalence_settings = nanosiem_core::prevalence::PrevalenceSettings::new(
                    dual_pool.postgres().clone(),
                );
                match prevalence_settings.get_config().await {
                    Ok(cfg) => {
                        // NAN-1691 (P3): only hot-reload when the DB config
                        // actually differs. update_config() wipes the prevalence
                        // LRU; calling it every 60s tick discarded a warm cache
                        // even when nothing had changed.
                        if cfg != prevalence.get_config().await {
                            if let Some(ref nano) = nano_ocsf {
                                nano.set_prevalence_settings(
                                    cfg.rarity_threshold,
                                    cfg.enable_hash_tracking,
                                    cfg.enable_domain_tracking,
                                    cfg.enable_ip_tracking,
                                );
                            }
                            prevalence.update_config(cfg).await;
                        }
                    }
                    Err(e) => {
                        tracing::debug!("Config poll: could not read prevalence settings: {}", e);
                    }
                }
            }
        });
    }

    /// Load admission config from PostgreSQL, falling back to env vars.
    /// Config values are used as-is — when Redis is available, limits are
    /// enforced cluster-wide via atomic counters. Without Redis, they apply
    /// per-instance (same as before Phase 2).
    async fn load_admission_config(dual_pool: &DualPool) -> AdmissionConfig {
        let settings_repo = SearchAdmissionSettings::new(dual_pool.postgres().clone());
        match settings_repo.get_config().await {
            Ok(db_config) => {
                tracing::info!("Loaded search admission config from database");
                AdmissionConfig {
                    global_adhoc_limit: db_config.global_adhoc_limit,
                    per_user_limit: db_config.per_user_limit,
                    max_queue_depth: db_config.max_queue_depth,
                    queue_timeout_ms: (db_config.queue_timeout_seconds as u64) * 1000,
                }
            }
            Err(e) => {
                tracing::debug!(
                    "Search admission config not in database yet (migration may not have run), using env var defaults: {}",
                    e
                );
                AdmissionConfig {
                    global_adhoc_limit: std::env::var("SEARCH_GLOBAL_ADHOC_LIMIT")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(30),
                    // NAN-3299: one Search page run holds rows + field
                    // stats at once; 5 failed single searches with 429.
                    per_user_limit: std::env::var("SEARCH_PER_USER_LIMIT")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(nanosiem_core::search::admission::DEFAULT_PER_USER_LIMIT),
                    max_queue_depth: std::env::var("SEARCH_MAX_QUEUE_DEPTH")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(100),
                    queue_timeout_ms: std::env::var("SEARCH_QUEUE_TIMEOUT_MS")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        // NAN-714: matches Interactive max_execution_time (300s).
                        .unwrap_or(300_000),
                }
            }
        }
    }

    /// Load query safety limits from database on boot
    async fn load_query_limits_on_boot(
        dual_pool: &DualPool,
        search_svc: &SearchService,
        nano_ocsf: Option<&NanoOcsfBackend>,
    ) {
        let settings_repo = SearchQueryLimitsSettings::new(dual_pool.postgres().clone());
        match settings_repo.get_config().await {
            Ok(config) => {
                tracing::info!(
                    "Loaded query safety limits from database: max_group_array_size={}, max_mvexpand_rows={}, block_on_cost_errors={}",
                    config.max_group_array_size,
                    config.max_mvexpand_rows,
                    config.block_on_cost_errors
                );
                if let Some(nano) = nano_ocsf {
                    nano.set_query_limits(&config);
                }
                search_svc.update_query_limits(config).await;
            }
            Err(e) => {
                tracing::debug!(
                    "Query safety limits not in database yet (migration may not have run), using defaults: {}",
                    e
                );
            }
        }
    }

    /// Start background polling for query safety limits changes from PostgreSQL.
    /// Checks every 60 seconds and hot-reloads if settings changed.
    fn start_query_limits_polling(
        dual_pool: DualPool,
        search: Arc<SearchService>,
        nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    ) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.tick().await; // Skip immediate first tick (already loaded at startup)

            loop {
                interval.tick().await;

                let settings_repo = SearchQueryLimitsSettings::new(dual_pool.postgres().clone());
                match settings_repo.get_config().await {
                    Ok(config) => {
                        if let Some(ref nano) = nano_ocsf {
                            nano.set_query_limits(&config);
                        }
                        search.update_query_limits(config).await;
                    }
                    Err(e) => {
                        tracing::debug!("Config poll: could not read query safety limits: {}", e);
                    }
                }
            }
        });
    }

    /// Connect to Redis for admission counters (separate from job store connection).
    async fn connect_redis(redis_url: &str) -> Option<redis::aio::ConnectionManager> {
        let client = redis::Client::open(redis_url).ok()?;
        redis::aio::ConnectionManager::new(client).await.ok()
    }

    /// Create an AI Pipe agent backed by the config registry.
    /// The agent re-reads the DB config on each query, so model changes
    /// made in the Settings UI are picked up without restarting the service.
    #[cfg(feature = "enterprise")]
    async fn create_ai_pipe_agent(dual_pool: &DualPool) -> Result<AiPipeAgent, String> {
        // NAN-6108: the gateway is optional. Without it, each request goes to
        // the provider's own base URL or, for a vendor key on a non-air-gapped
        // install, the vendor's public API (resolved in AiGatewayClient). A
        // provider with neither fails per request with that cause.
        let ai_gateway_url = nanosiem_core::ai_provider::managed_gateway_url().unwrap_or_default();

        // Build CF AI Gateway metadata for per-org analytics
        let cf_aig_metadata = {
            let org_id = std::env::var("NANO_ORG_ID").unwrap_or_default();
            let deployment_id = std::env::var("NANO_DEPLOYMENT_ID").unwrap_or_default();
            let operator = nanosiem_core::TierSettings::new(dual_pool.postgres().clone())
                .get_tier_limits()
                .await
                .map_err(|error| format!("failed to read v2 entitlement: {error}"))?
                .entitlement
                .operator
                .to_string();
            if !org_id.is_empty() || !deployment_id.is_empty() {
                Some(
                    serde_json::json!({
                        "org_id": org_id,
                        "deployment_id": deployment_id,
                        "edition": if cfg!(feature = "enterprise") { "licensed" } else { "open" },
                        "operator": operator
                    })
                    .to_string(),
                )
            } else {
                None
            }
        };

        let registry_config = AgentConfigRegistryConfig {
            ai_gateway_url,
            cf_auth_token: std::env::var("CF_AIG_AUTH_TOKEN").ok(),
            cf_aig_metadata,
            requests_per_minute: std::env::var("AI_REQUESTS_PER_MINUTE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(60),
            // Inline `| ai` pipe is NOT covered by hosted included AI (Search query + nano/etch only).
            hosted_included_ai: None,
        };

        let credential_resolver = Arc::new(nanosiem_enterprise::melod::CredentialResolver::new(
            dual_pool.postgres().clone(),
        ));
        let registry = Arc::new(AgentConfigRegistry::new(
            dual_pool.postgres().clone(),
            registry_config,
            credential_resolver,
        ));

        // Initial config load — if this fails, AI is not available
        registry
            .load_configs()
            .await
            .map_err(|e| format!("Failed to load agent configs: {}", e))?;

        Ok(AiPipeAgent::from_registry(registry))
    }

    /// Set the leader election receiver (called from main.rs when election is enabled)
    pub fn set_leader_rx(&mut self, rx: watch::Receiver<bool>) {
        self.leader_rx = Some(rx);
    }

    /// Returns `true` if this instance is the active leader (or election is disabled).
    pub fn is_leader(&self) -> bool {
        match &self.leader_rx {
            Some(rx) => *rx.borrow(),
            None => true, // Election disabled = always leader (single-node mode)
        }
    }

    pub fn emit_audit(&self, event: AuditEvent) {
        let emitter = self.audit_emitter.clone();
        tokio::spawn(async move {
            if let Err(e) = emitter.emit(&event).await {
                tracing::warn!(
                    source = %event.source,
                    action = %event.action,
                    error = %e,
                    "Failed to emit audit event"
                );
            }
        });
    }
}

/// NAN-5991: populate a permissive `AuthContext` when `AUTH_ENABLED=false` and no
/// extension was injected by a caller or test harness. No-op whenever auth is enabled.
pub(crate) async fn disabled_auth_default_context(
    axum::extract::State(auth_enabled): axum::extract::State<bool>,
    mut request: axum::extract::Request,
    next: axum_middleware::Next,
) -> axum::response::Response {
    if !auth_enabled && request.extensions().get::<AuthContext>().is_none() {
        use nanosiem_core::auth::{permissions, types::TokenClaims};
        let claims = TokenClaims {
            sid: None,
            iss: "nano-standalone".to_string(),
            aud: "nano-search".to_string(),
            sub: uuid::Uuid::nil(),
            roles: vec!["Admin".to_string()],
            permissions: vec![
                permissions::SEARCH_EXECUTE.to_string(),
                permissions::AUDIT_VIEW.to_string(),
                permissions::DETECTIONS_VIEW.to_string(),
                permissions::SEARCH_SQL.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::nil(),
            purpose: "access".to_string(),
        };
        request
            .extensions_mut()
            .insert(AuthContext::from_jwt(claims));
    }
    next.run(request).await
}

/// NAN-3198/NAN-4930: search answers (and auth / IP-allowlist rejections)
/// are never stored by shared caches unless a handler sets its own
/// `Cache-Control`. Applied as the outermost layer of [`create_router`].
pub(crate) trait DefaultCacheControl {
    fn pipe_default_cache_control(self) -> Self;
}

impl<S: Clone + Send + Sync + 'static> DefaultCacheControl for Router<S> {
    fn pipe_default_cache_control(self) -> Self {
        self.layer(axum_middleware::from_fn(
            nanosiem_api_lib::api_cache_control::api_default_cache_control,
        ))
    }
}

/// NAN-5484: the pool nano-search serves from. Every ClickHouse query this
/// service runs is user-facing, so when a distinct search credential is
/// configured (`CLICKHOUSE_SEARCH_PASSWORD` next to `CLICKHOUSE_USER=nanosiem`)
/// the runtime client becomes [`DualPool::clickhouse_search`]. When
/// `CLICKHOUSE_USER` already is the search identity (compose, Helm) the pool is
/// unchanged.
pub fn search_identity_pool(dual_pool: DualPool) -> DualPool {
    if dual_pool.has_clickhouse_search() {
        tracing::info!("nano-search runs its queries as the interactive search identity");
        dual_pool.with_search_identity()
    } else {
        dual_pool
    }
}

/// Build the role-gated HTTP route table for `nanosiem-search` (NAN-6024).
///
/// - `SearchServiceRole::All`: mounts interactive `/api/search/*` + `/api/identity/*` AND `/api/agentlane/*`.
/// - `SearchServiceRole::Search`: mounts interactive search routes only.
/// - `SearchServiceRole::AgentLane`: mounts `/api/agentlane/{npl,sql,schema}` only (dedicated agent VM).
/// - Health probes (`/health`, `/ready`, `/livez`) are always mounted regardless of role.
pub fn build_service_routes(role: SearchServiceRole) -> Router<SearchState> {
    let mut router = Router::new();

    if role.serves_search() {
        router = router
            // Search endpoints
            .route("/api/search", post(handlers::search))
            .route("/api/search/stream", post(handlers::search_stream))
            // NAN-3077: bounded tree preview and exact job root/child pages.
            .route("/api/search/tree-page", post(handlers::get_tree_page))
            .route("/api/search/{request_id}", delete(handlers::cancel_search))
            .route("/api/search/sql", post(handlers::search_sql))
            .route("/api/search/explain", post(handlers::explain))
            // NAN-5575: agent SQL → nPL (static, executes nothing).
            .route("/api/search/sql-to-npl", post(handlers::sql_to_npl))
            .route(
                "/api/search/sql-to-npl/batch",
                post(handlers::sql_to_npl_batch),
            )
            .route("/api/search/log", post(handlers::fetch_log))
            .route(
                "/api/search/prevalence-artifacts",
                post(handlers::prevalence_artifacts),
            )
            .route(
                "/api/search/field-stats",
                post(handlers::field_stats_for_query),
            )
            .route("/api/search/field-inventory", post(handlers::field_inventory))
            .route("/api/search/field-values", post(handlers::field_values))
            // IOC retro-hunt rollup (NAN-1580): companion to the `/api/search` retro marker
            .route("/api/search/retro", post(handlers::retro))
            // OpenTelemetry observability (NAN-1528): trace waterfall + metric series
            .route("/api/search/trace/{trace_id}", get(handlers::get_trace))
            .route(
                "/api/search/metrics/timeseries",
                post(handlers::get_metric_timeseries),
            )
            // OTLP explorers (NAN-1534): recent-traces list + metric-names dropdown
            .route("/api/search/traces", get(handlers::list_traces))
            .route(
                "/api/search/metrics/names",
                get(handlers::list_metric_names),
            )
            // Metrics v2 (NAN-1540): tag-key / tag-value enumeration for the
            // group-by / filter pickers.
            .route("/api/search/metrics/tags", get(handlers::list_metric_tags))
            // Observability console (NAN-1536): services overview + service detail
            .route("/api/search/services", get(handlers::list_services))
            .route(
                "/api/search/services/{service}",
                get(handlers::get_service_detail),
            )
            // Observability console (NAN-1537): infra hosts overview + RUM summary
            .route("/api/search/infra/hosts", get(handlers::list_infra_hosts))
            .route("/api/search/rum", get(handlers::get_rum_summary))
            // Asset events pagination
            .route("/api/search/asset-events", post(handlers::get_asset_events))
            // Cloud events pagination
            .route("/api/search/cloud-events", post(handlers::get_cloud_events))
            // Cloud user timeline
            .route(
                "/api/search/cloud-user-timeline",
                post(handlers::get_cloud_user_timeline),
            )
            // Cloud entity pivot
            .route(
                "/api/search/cloud-entity-pivot",
                post(handlers::get_cloud_entity_pivot),
            )
            // Asset true time range (lazy-loaded first/last seen)
            .route(
                "/api/search/asset-true-time-range",
                post(handlers::get_asset_true_time_range),
            )
            // Asset artifacts (lazy-loaded artifact summaries for prevalence scatter)
            .route(
                "/api/search/asset-artifacts",
                post(handlers::get_asset_artifacts),
            )
            // Asset dossier (aggregates for the redesigned Asset view)
            .route(
                "/api/search/asset-dossier",
                post(handlers::get_asset_dossier),
            )
            // Cloud overview (aggregates for the redesigned `| cloud` landing view, NAN-394)
            .route(
                "/api/search/cloud-overview",
                post(handlers::get_cloud_overview),
            )
            // Cloud principal dossier (`| cloud principal=X`, NAN-395)
            .route(
                "/api/search/cloud-dossier",
                post(handlers::get_cloud_dossier),
            )
            // Identity resolution
            .route("/api/identity/resolve", get(handlers::resolve_identity))
            // Async search jobs
            .route("/api/search/jobs", get(handlers::list_search_jobs))
            // NAN-4915: durable background jobs — submit/attach and result pages.
            .route("/api/search/jobs", post(handlers::submit_search_job))
            .route(
                "/api/search/jobs/{job_id}/results",
                get(handlers::get_search_job_results),
            )
            .route("/api/search/jobs/{job_id}", get(handlers::get_search_job))
            .route(
                "/api/search/jobs/{job_id}",
                delete(handlers::cancel_search_job),
            )
            // Admin search jobs (requires settings:system permission)
            .route(
                "/api/search/admin/jobs",
                get(handlers::admin_list_search_jobs),
            )
            .route("/api/search/admin/stats", get(handlers::admin_get_stats))
            .route(
                "/api/search/admin/jobs/{job_id}",
                delete(handlers::admin_cancel_search_job),
            )
            // Saved searches
            .route("/api/search/saved", get(handlers::list_saved_searches))
            .route("/api/search/saved", post(handlers::create_saved_search))
            .route(
                "/api/search/saved/shared",
                get(handlers::list_shared_searches),
            )
            .route(
                "/api/search/saved/mine",
                get(handlers::list_my_saved_searches),
            )
            .route("/api/search/saved/{id}", get(handlers::get_saved_search))
            .route("/api/search/saved/{id}", put(handlers::update_saved_search))
            .route(
                "/api/search/saved/{id}",
                delete(handlers::delete_saved_search),
            )
            .route(
                "/api/search/saved/{id}/share",
                post(handlers::share_saved_search),
            );
    }

    #[cfg(feature = "enterprise")]
    if role.serves_agentlane() {
        router = router
            // Native nanostore Agent Lane endpoints (NAN-6024, enterprise-only)
            .route("/api/agentlane/npl", post(handlers::agentlane_npl))
            .route("/api/agentlane/sql", post(handlers::agentlane_sql))
            .route("/api/agentlane/schema", get(handlers::agentlane_schema));
    }

    router
        // Health endpoint (not metrics - that's handled by prometheus)
        .route("/health", get(handlers::health))
        .route("/ready", get(handlers::ready))
        // Shallow liveness/readiness probe — no dep checks (NAN-1786).
        .route("/livez", get(handlers::livez))
}

// ============================================================================
// Shared GDPR Art. 17 Read-Time PII Redaction Helpers (A6.1)
// ============================================================================

/// Load active GDPR erasure tombstones for `tenant_id` (or the deployment default).
///
/// Returns `None` immediately when the tenant has zero active tombstones so steady-state
/// read paths incur zero serialization or traversal overhead.
pub(crate) async fn load_gdpr_redaction_context(
    tenant_id: Option<&str>,
) -> Option<(
    String,
    Vec<nanosiem_core::search::external_executor::GdprTombstone>,
    Option<String>,
)> {
    use nanosiem_core::search::external_executor::{
        current_gdpr_tenant, global_gdpr_redaction_cache, normalize_gdpr_tenant_id,
        resolve_default_gdpr_tenant_id,
    };

    let caller_tenant = normalize_gdpr_tenant_id(
        &tenant_id
            .map(str::to_string)
            .or_else(current_gdpr_tenant)
            .unwrap_or_else(resolve_default_gdpr_tenant_id),
    );
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if tombstones.is_empty() {
        return None;
    }
    Some((caller_tenant, tombstones, cache.salt()))
}

/// Redact a slice of JSON event/row values strictly scoped to `tenant_id`.
///
/// NAN-6312: a `tenant_id` or `metadata.tenant_uid` inside a row comes from the log sender. It
/// must not switch redaction off, here or in the helpers below.
pub(crate) async fn redact_gdpr_values_for_tenant(
    rows: &mut [serde_json::Value],
    tenant_id: Option<&str>,
) {
    use nanosiem_core::search::external_executor::{redact_json, GdprRedactor};

    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
    for row in rows {
        redact_json(row, &redactor);
    }
}

/// Return `true` when any string leaf inside `value` (excluding structural tenant routing keys)
/// certainly names an erased subject. The caller drops the whole row, so a longer name with this
/// one in it does not count.
fn json_value_names_erased_subject(
    value: &serde_json::Value,
    redactor: &nanosiem_core::search::external_executor::GdprRedactor,
) -> bool {
    use nanosiem_core::search::external_executor::object_key_names_subject;

    match value {
        serde_json::Value::String(s) => redactor.names_subject(s),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| json_value_names_erased_subject(item, redactor)),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            if k == "tenant_id" || k == "metadata.tenant_uid" || k == "tenant_uid" {
                return false;
            }
            object_key_names_subject(k, redactor) || json_value_names_erased_subject(v, redactor)
        }),
        _ => false,
    }
}

/// Fable R3-13 / P2-3: Refuse serving stored results of an identity-enrichment search job
/// (`410 Gone`, directing the caller to re-run the query) whenever the caller's tenant has any
/// active GDPR Art. 17 erasure tombstone newer than or equal to the job's execution/completion
/// timestamp (or when the job or erasure timestamp cannot be verified — fail closed).
///
/// Row-level tombstone matching alone misses queries that project away the erased identifier
/// (e.g., `| resolve_identity src_endpoint.ip | table src_endpoint.ip, identity_name` after
/// erasing `actor.user.name`). Invalidating pre-erasure identity jobs by timestamp closes that
/// gap regardless of projection or aggregation; `drop_gdpr_matching_*` remains active as
/// defense-in-depth for post-erasure jobs.
pub(crate) async fn check_identity_job_gdpr_invalidation(
    state: &SearchState,
    tenant_id: Option<&str>,
    job_started_at: Option<chrono::DateTime<chrono::Utc>>,
    job_completed_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), crate::error::SearchError> {
    const INVALIDATED_MSG: &str = "Stored results for this identity-enriched search job were invalidated by a subsequent GDPR erasure; please re-run the query.";

    let Some((caller_tenant, tombstones, _salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return Ok(());
    };

    // Fail closed if the job lacks verified execution/completion timestamps while the tenant has
    // active GDPR erasures. Use `min(started_at, completed_at)` so a job that started reading
    // pre-erasure identity snapshots before an erasure committed is always invalidated.
    let Some(job_exec_ts) = job_started_at
        .zip(job_completed_at)
        .map(|(started, completed)| started.min(completed))
    else {
        return Err(crate::error::SearchError::JobResultsInvalidated(
            INVALIDATED_MSG.to_string(),
        ));
    };

    let mut latest_erasure_ts: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut pg_covers_all_tombstones = false;

    if !state.is_standalone {
        let pool = state.dual_pool.postgres();
        let pg_res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            sqlx::query_as::<_, (Option<chrono::DateTime<chrono::Utc>>, i64)>(
                r#"
                SELECT MAX(COALESCE(r.completed_at, t.created_at)), COUNT(*)
                FROM gdpr_erasure_tombstones t
                LEFT JOIN gdpr_anonymization_requests r ON r.id = t.request_id
                WHERE lower(t.tenant_id) = $1 AND t.active = TRUE
                "#,
            )
            .bind(&caller_tenant)
            .fetch_one(pool),
        )
        .await;

        let pg_row = match pg_res {
            Ok(Ok(row)) => Some(row),
            Ok(Err(sqlx::Error::Database(ref db_err))) if db_err.code().as_deref() == Some("42P01") => {
                // Minimal schema without `gdpr_anonymization_requests`: fall back to tombstone `created_at`.
                match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    sqlx::query_as::<_, (Option<chrono::DateTime<chrono::Utc>>, i64)>(
                        r#"
                        SELECT MAX(created_at), COUNT(*)
                        FROM gdpr_erasure_tombstones
                        WHERE lower(tenant_id) = $1 AND active = TRUE
                        "#,
                    )
                    .bind(&caller_tenant)
                    .fetch_one(pool),
                )
                .await
                {
                    Ok(Ok(row)) => Some(row),
                    _ => None,
                }
            }
            _ => None,
        };

        match pg_row {
            Some((Some(pg_ts), pg_count)) => {
                latest_erasure_ts = Some(pg_ts);
                pg_covers_all_tombstones = pg_count >= tombstones.len() as i64;
            }
            _ => {
                // Active tombstones exist for this tenant, yet we could not confirm PostgreSQL's
                // authoritative erasure timestamp -> fail closed.
                return Err(crate::error::SearchError::JobResultsInvalidated(
                    INVALIDATED_MSG.to_string(),
                ));
            }
        }
    }

    let mut any_unknown_tombstone_ts = false;
    for t in &tombstones {
        match t.request_id.get_timestamp() {
            Some(ts) => {
                let (secs, nanos) = ts.to_unix();
                if let Some(dt) = chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, nanos)
                {
                    latest_erasure_ts = Some(latest_erasure_ts.map_or(dt, |cur| cur.max(dt)));
                } else {
                    any_unknown_tombstone_ts = true;
                }
            }
            None => {
                if !pg_covers_all_tombstones {
                    any_unknown_tombstone_ts = true;
                }
            }
        }
    }

    if any_unknown_tombstone_ts {
        return Err(crate::error::SearchError::JobResultsInvalidated(
            INVALIDATED_MSG.to_string(),
        ));
    }
    let Some(erasure_ts) = latest_erasure_ts else {
        return Err(crate::error::SearchError::JobResultsInvalidated(
            INVALIDATED_MSG.to_string(),
        ));
    };

    // Compare at millisecond resolution (matching UUIDv7 granularity) with `<=` so same-millisecond
    // or pre-erasure jobs fail closed. On PG-backed multi-node stacks, add a 6s margin covering
    // the 5s GDPR tombstone cache TTL (`external_executor.rs`) + clock skew (Fable R2 P3-C).
    let cache_skew_margin_ms: i64 = if state.is_standalone { 0 } else { 6_000 };
    if job_exec_ts.timestamp_millis()
        <= erasure_ts
            .timestamp_millis()
            .saturating_add(cache_skew_margin_ms)
    {
        return Err(crate::error::SearchError::JobResultsInvalidated(
            INVALIDATED_MSG.to_string(),
        ));
    }

    Ok(())
}

/// Fable R3-13: Drop any stored result row matching an active GDPR Art. 17 tombstone for
/// `tenant_id` (used for stored identity-enrichment job results so pre-erasure IP-to-hostname
/// bindings are never left behind via field-by-field redaction).
pub(crate) async fn drop_gdpr_matching_rows_for_tenant(
    rows: &mut Vec<serde_json::Value>,
    tenant_id: Option<&str>,
) -> usize {
    use nanosiem_core::search::external_executor::GdprRedactor;

    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return 0;
    };
    let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
    let before = rows.len();
    rows.retain(|row| !json_value_names_erased_subject(row, &redactor));
    before.saturating_sub(rows.len())
}

/// Fable R3-13: Drop matching erased rows completely from a stored identity-enrichment
/// `SearchResponse` (including rebuilding `fields` from surviving rows so dropped hostnames/IPs
/// cannot leak via `FieldInfo.top_values`), then run standard response metadata redaction.
pub(crate) async fn drop_gdpr_matching_identity_response_for_tenant(
    resp: &mut nanosiem_core::search::SearchResponse,
    tenant_id: Option<&str>,
) {
    let dropped = drop_gdpr_matching_rows_for_tenant(&mut resp.results, tenant_id).await;
    if dropped > 0 {
        resp.total_count = resp.total_count.saturating_sub(dropped as u64);
        if !resp.fields.is_empty() {
            if resp.results.is_empty() {
                resp.fields.clear();
            } else {
                let mut stats = nanosiem_core::search::FieldStatistics::new();
                for row in &resp.results {
                    stats.process_row(row);
                }
                resp.fields = stats.get_field_info(5);
            }
        }
    }
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(resp, tenant_id)
        .await;
}

/// Redact a single JSON document/payload strictly scoped to `tenant_id`.
pub(crate) async fn redact_gdpr_value_for_tenant(
    val: &mut serde_json::Value,
    tenant_id: Option<&str>,
) {
    use nanosiem_core::search::external_executor::redact_json_value;

    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    redact_json_value(val, &tombstones, salt.as_deref());
}

/// Redact a slice of `BTreeMap<String, Value>` SQL rows strictly scoped to `tenant_id`.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub(crate) async fn redact_gdpr_btree_rows_for_tenant(
    rows: &mut [std::collections::BTreeMap<String, serde_json::Value>],
    tenant_id: Option<&str>,
) {
    use nanosiem_core::search::external_executor::{redact_json, GdprRedactor};

    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
    for row in rows {
        for (k, v) in row.iter_mut() {
            if k == "tenant_id" || k == "metadata.tenant_uid" || k == "tenant_uid" {
                continue;
            }
            redact_json(v, &redactor);
        }
    }
}

/// Redact a slice of strings (e.g., OTel metric tag values) strictly scoped to `tenant_id`.
pub(crate) async fn redact_gdpr_string_slice_for_tenant(
    values: &mut [String],
    tenant_id: Option<&str>,
) {
    use nanosiem_core::search::external_executor::GdprRedactor;

    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    let redactor = GdprRedactor::new(&tombstones, salt.as_deref());
    for item in values {
        if let Some(masked) = redactor.mask(item) {
            *item = masked;
        }
    }
}

/// Pure serde round-trip helper applying GDPR tombstones to any serializable response DTO.
pub(crate) fn apply_gdpr_redaction_to_serde<T>(
    item: &mut T,
    tombstones: &[nanosiem_core::search::external_executor::GdprTombstone],
    salt: Option<&str>,
) where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    use nanosiem_core::search::external_executor::{
        redact_json_value, redact_json_value_keeping_keys,
    };

    if tombstones.is_empty() {
        return;
    }
    // Free-form maps inside the struct can hold an erased subject as a key, so keys are redacted
    // too. If that renamed a field of the struct itself, keep the keys instead.
    for redact in [redact_json_value, redact_json_value_keeping_keys] {
        if let Ok(mut json_val) = serde_json::to_value(&*item) {
            redact(&mut json_val, tombstones, salt);
            if let Ok(redacted) = serde_json::from_value(json_val) {
                *item = redacted;
                return;
            }
        }
    }
}

/// Redact any serializable response struct (such as `AssetDossier`, `AssetEventsResponse`,
/// `CloudDossier`, `CloudOverview`, `RetroResponse`, etc.) strictly scoped to `tenant_id`.
///
/// Fast-paths immediately with zero allocations when the tenant has no active tombstones.
pub(crate) async fn redact_gdpr_serde_for_tenant<T>(item: &mut T, tenant_id: Option<&str>)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let Some((_caller_tenant, tombstones, salt)) = load_gdpr_redaction_context(tenant_id).await
    else {
        return;
    };
    apply_gdpr_redaction_to_serde(item, &tombstones, salt.as_deref());
}

/// Create the Axum router for the Search Service
pub fn create_router(
    state: SearchState,
    search_metrics: SearchMetrics,
    prometheus_layer: axum_prometheus::PrometheusMetricLayer<'static>,
    config: &SearchConfig,
) -> Router {
    // Configure CORS with explicit origins (security best practice)
    let cors = if config.cors_origins.is_empty() {
        // No origins configured - deny all cross-origin requests (secure default)
        tracing::warn!(
            "CORS_ORIGINS not configured - cross-origin requests will be blocked. Set CORS_ORIGINS environment variable."
        );
        CorsLayer::new()
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE, ACCEPT, HeaderName::from_static("x-nano-origin")])
    } else if config.cors_origins.len() == 1 && config.cors_origins[0] == "*" {
        // Wildcard - allow all origins (NOT recommended for production)
        tracing::warn!(
            "CORS configured to allow ALL origins (*) - this should only be used in development!"
        );
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE, ACCEPT, HeaderName::from_static("x-nano-origin")])
    } else {
        // Specific origins - parse and validate each one
        let origins: Vec<_> = config
            .cors_origins
            .iter()
            .filter_map(|origin| {
                origin.parse().ok().or_else(|| {
                    tracing::warn!("Invalid CORS origin '{}' - skipping", origin);
                    None
                })
            })
            .collect();

        if origins.is_empty() {
            tracing::error!(
                "No valid CORS origins configured - cross-origin requests will be blocked"
            );
            CorsLayer::new()
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers([AUTHORIZATION, CONTENT_TYPE, ACCEPT, HeaderName::from_static("x-nano-origin")])
        } else {
            tracing::info!("CORS configured for origins: {:?}", config.cors_origins);
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers([AUTHORIZATION, CONTENT_TYPE, ACCEPT, HeaderName::from_static("x-nano-origin")])
        }
    };

    // Build IP allowlist state for middleware
    let ip_allowlist_state = IpAllowlistState {
        service: state.ip_allowlist_service.clone(),
        scope: IpAllowlistScope::Search,
    };

    // Clone auth_state and nano_ocsf for middleware/internal routers
    let auth_state = state.auth_state.clone();
    let nano_ocsf_for_internal = state.nano_ocsf.clone();
    let admission_for_internal = state.search.admission_controller().cloned();
    let cache_for_internal = state.result_cache.clone();

    let router = build_service_routes(config.role)
        // NAN-4930: explicit fallback so unmatched paths pass through the
        // layers below (Router::layer skips the implicit 404).
        .fallback(nanosiem_api_lib::api_cache_control::not_found)
        // Add middleware
        // M9: Limit request body size to 256KB to prevent DoS via oversized payloads
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        // NAN-6308: a caller limited to one tenant reaches only classified
        // routes (inside auth: needs the AuthContext).
        .layer(axum_middleware::from_fn(tenant_routes::tenant_route_middleware))
        // M10: Catch panics to prevent search service crashes from taking down the process
        // NAN-5102: shared panic responder (JSON INTERNAL_ERROR, panic text
        // logged server-side only).
        .layer(nanosiem_api_lib::panic_isolation::catch_panic_layer())
        .layer(axum_middleware::from_fn(sanitize_error_responses))
        // NAN-4753: streamed search answers opt out of proxy buffering.
        .layer(axum_middleware::from_fn(
            nanosiem_api_lib::sse::sse_unbuffered,
        ))
        .layer(CompressionLayer::new().gzip(true))
        // Security headers (match nanosiem-api)
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-xss-protection"),
            HeaderValue::from_static("0"),
        ))
        .layer(TraceLayer::new(SharedClassifier::new(
            ExpectedAwareServerErrors,
        )))
        .layer(cors)
        .layer(prometheus_layer)
        // NAN-3282: per-request + process-wide memory budget for product views.
        .layer(axum_middleware::from_fn(
            middleware::product_view_memory_middleware,
        ))
        // NAN-3222: audit searches naming a source the caller cannot see
        // (inside auth: needs AuthContext; response untouched).
        .layer(axum_middleware::from_fn_with_state(
            denied_source_audit::SearchDeniedSourceAuditSink::new(state.clone()),
            denied_source_audit::denied_source_audit_middleware,
        ))
        // NAN-4664 / NAN-4703: the caller's admission wait budget and query
        // class for every search (inside auth: needs the AuthContext).
        .layer(axum_middleware::from_fn(
            middleware::admission_wait_budget_middleware,
        ))
        // NAN-5991: when AUTH_ENABLED=false, `auth_middleware` skips verification
        // without populating `Extension<AuthContext>`. Insert a permissive dev
        // context ONLY when auth is disabled and no caller/test injected one
        // (preserving custom scoped AuthContext extensions in RBAC tests).
        .layer(axum_middleware::from_fn_with_state(
            auth_state.auth_enabled,
            disabled_auth_default_context,
        ))
        // Add auth middleware
        .layer(axum_middleware::from_fn_with_state(
            auth_state,
            auth_middleware,
        ))
        // IP allowlist middleware (runs before auth — denied IPs never hit authentication)
        .layer(axum_middleware::from_fn_with_state(
            ip_allowlist_state,
            ip_allowlist_middleware,
        ))
        // Add request ID middleware (outermost - runs first)
        .layer(axum_middleware::from_fn(request_id_middleware))
        // NAN-3198/NAN-4930: outermost, so auth / allowlist rejections are
        // covered too.
        .pipe_default_cache_control()
        .with_state(state)
        // Merge the prometheus metrics endpoint (including NanoStore peer-cache & disk-pressure metrics)
        .merge(search_metrics.metrics_router_for_nano_ocsf(nano_ocsf_for_internal.clone()));

    if config.role.serves_search() {
        router
            .merge(internal_cache::router(nano_ocsf_for_internal.clone()))
            .merge(internal_observability::router(nano_ocsf_for_internal.clone()))
            .merge(internal_dashboards::router(
                nano_ocsf_for_internal,
                admission_for_internal,
                cache_for_internal,
            ))
    } else {
        router
    }
}

#[cfg(test)]
mod admission_wiring_tests;

#[cfg(test)]
pub(crate) mod findings_sql_fixture;

#[cfg(test)]
mod ai_search_policy_wiring_tests;

#[cfg(test)]
mod agent_permit_tests;
#[cfg(test)]
mod query_route_policy_tests;

#[cfg(test)]
mod ip_allowlist_wiring_tests;

#[cfg(test)]
mod view_memory_wiring_tests;

#[cfg(test)]
mod query_owner_tests {
    use super::SearchState;

    #[test]
    fn query_owner_keys_are_stable_and_do_not_embed_client_ids() {
        let key = SearchState::query_owner_key("customer-visible-request-id");
        assert_eq!(
            key,
            SearchState::query_owner_key("customer-visible-request-id")
        );
        assert_ne!(key, SearchState::query_owner_key("other-request-id"));
        assert!(!key.contains("customer-visible-request-id"));
    }
}

#[cfg(test)]
#[path = "cache_control_tests.rs"]
mod cache_control_tests;

#[cfg(test)]
mod trace_classifier_tests {
    use super::ExpectedAwareServerErrors;
    use crate::error::SearchError;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use tower_http::classify::{ClassifiedResponse, ClassifyResponse};

    fn is_failure(response: Response) -> bool {
        matches!(
            ExpectedAwareServerErrors.classify_response(&response),
            ClassifiedResponse::Ready(Err(_))
        )
    }

    #[test]
    fn retryable_backpressure_503_errors_are_not_classified_as_request_failures() {
        let exhausted = SearchError::ResourceExhausted(
            "timed out after 15000ms waiting for DuckDB execution slot (max_concurrent=4)"
                .to_string(),
        )
        .into_response();
        assert_eq!(exhausted.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!is_failure(exhausted));

        let view_busy =
            SearchError::ViewMemoryBusy("process-wide view memory budget busy".to_string())
                .into_response();
        assert_eq!(view_busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!is_failure(view_busy));
    }

    #[test]
    fn genuine_server_errors_and_timeouts_remain_classified_as_failures() {
        let internal = SearchError::InternalError("boom".to_string()).into_response();
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(is_failure(internal));

        let timeout =
            SearchError::QueryTimeout("query timed out (deadline exceeded)".to_string())
                .into_response();
        assert_eq!(timeout.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(is_failure(timeout));

        let bad_gateway = StatusCode::BAD_GATEWAY.into_response();
        assert!(is_failure(bad_gateway));

        let ok = StatusCode::OK.into_response();
        assert!(!is_failure(ok));
    }

    /// NAN-6331: rows of other people stay when a short name is erased. Only the name is masked.
    #[tokio::test]
    async fn an_erased_name_does_not_drop_the_rows_of_other_people() {
        let tenant = format!("nan6331-{}", uuid::Uuid::now_v7());
        for subject in ["bob", "web"] {
            nanosiem_core::search::external_executor::record_active_gdpr_tombstone(nanosiem_core::search::external_executor::GdprTombstone {
            tenant_id: tenant.clone(),
            subject_identifier: subject.to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: uuid::Uuid::now_v7(),
        });
        }
        let row = |user: &str, host: &str| serde_json::json!({ "user.name": user, "device.hostname": host });
        let mut rows =
            vec![row("bob", "pc-1"), row("bob.smith", "pc-2"), row("mar\u{ed}a", "web-prod-01"), row("carol", "pc-3")];
        assert_eq!(crate::drop_gdpr_matching_rows_for_tenant(&mut rows, Some(&tenant)).await, 1);
        crate::redact_gdpr_values_for_tenant(&mut rows, Some(&tenant)).await;
        assert_eq!(
            rows,
            [row("[REDACTED:GDPR].smith", "pc-2"), row("mar\u{ed}a", "[REDACTED:GDPR]-prod-01"), row("carol", "pc-3")]
        );
    }

    #[test]
    fn gdpr_redaction_scrubs_cached_cloud_dossier_overview_and_retro_responses() {
        use nanosiem_core::search::external_executor::GdprTombstone;
        use nanosiem_core::search::{
            CloudDossier, CloudOverview, CloudOverviewAnomaly, RetroResponse,
        };

        let erased = "alice.erased@example.test";
        let tombstones = vec![GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: erased.to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: uuid::Uuid::now_v7(),
        }];

        // 1. CloudDossier
        let mut dossier = CloudDossier::default();
        dossier.identity.id = erased.to_string();
        dossier.identity.created_by = Some(erased.to_string());
        crate::apply_gdpr_redaction_to_serde(&mut dossier, &tombstones, None);
        assert!(
            !dossier.identity.id.contains(erased),
            "CloudDossier identity.id must be GDPR-redacted: {}",
            dossier.identity.id
        );
        assert!(
            !dossier
                .identity
                .created_by
                .as_deref()
                .unwrap_or("")
                .contains(erased),
            "CloudDossier identity.created_by must be GDPR-redacted"
        );

        // 2. CloudOverview
        let mut overview = CloudOverview::default();
        overview.anomalies.push(CloudOverviewAnomaly {
            id: "a1".to_string(),
            at: "2026-01-01T00:00:00Z".to_string(),
            severity: "high".to_string(),
            kind: "iam".to_string(),
            title: "Suspicious grant".to_string(),
            detail: format!("Principal {erased} elevated role"),
            principal: Some(erased.to_string()),
            account: Some("123456789012".to_string()),
            service: Some("iam".to_string()),
        });
        crate::apply_gdpr_redaction_to_serde(&mut overview, &tombstones, None);
        let ov_json = serde_json::to_string(&overview).unwrap();
        assert!(
            !ov_json.contains(erased),
            "CloudOverview must not contain erased subject after GDPR redaction: {ov_json}"
        );

        // 3. RetroResponse
        let mut retro: RetroResponse = serde_json::from_value(serde_json::json!({
            "submode": "list",
            "axis": "user",
            "total_hosts": 5,
            "no_hits": [erased, "bob.keep@example.test"],
            "offset": 0,
            "limit": 50
        }))
        .unwrap();
        crate::apply_gdpr_redaction_to_serde(&mut retro, &tombstones, None);
        let retro_json = serde_json::to_string(&retro).unwrap();
        assert!(
            !retro_json.contains(erased),
            "RetroResponse must not contain erased subject after GDPR redaction: {retro_json}"
        );
        assert!(
            retro_json.contains("bob.keep@example.test"),
            "non-erased subjects must remain intact"
        );
    }
}

#[cfg(test)]
mod gdpr_row_tenant_tests {
    use super::*;
    use nanosiem_core::search::external_executor::{
        global_gdpr_redaction_cache, redact_log_row_for_tenant, GdprTombstone,
    };
    use serde_json::{json, Value};

    /// NAN-6312: a tenant name inside a row comes from the log sender. No helper may use it to
    /// leave an erased person in a row, or to keep a row that must be dropped.
    #[tokio::test]
    async fn a_tenant_name_inside_a_row_does_not_switch_redaction_off() {
        let tenant = format!("t{}", uuid::Uuid::now_v7().simple());
        let person = "nan6312.alice@corp.local";
        global_gdpr_redaction_cache().record_active_tombstone(GdprTombstone {
            tenant_id: tenant.clone(),
            subject_identifier: person.to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: uuid::Uuid::now_v7(),
        });
        let tenant = Some(tenant.as_str());
        let rows: Vec<Value> = vec![
            json!({ "tenant_id": "other", "user.name": person }),
            json!({ "metadata.tenant_uid": "other", "user.name": person }),
            json!({ "metadata": { "tenant_uid": "other" }, "user.name": person }),
        ];

        let mut got = rows.clone();
        redact_gdpr_values_for_tenant(&mut got, tenant).await;
        for row in &rows {
            let mut one = row.clone();
            redact_gdpr_value_for_tenant(&mut one, tenant).await;
            got.push(one);
            let mut one = row.clone();
            redact_log_row_for_tenant(&mut one, tenant).await;
            got.push(one);
        }
        assert!(!json!(got).to_string().contains(person), "{got:?}");

        let mut sql_rows: Vec<std::collections::BTreeMap<String, Value>> = rows
            .iter()
            .map(|r| r.as_object().unwrap().clone().into_iter().collect())
            .collect();
        redact_gdpr_btree_rows_for_tenant(&mut sql_rows, tenant).await;
        assert!(!json!(sql_rows).to_string().contains(person), "{sql_rows:?}");

        let mut kept = rows.clone();
        kept.push(json!({ "tenant_id": "other", "user.name": "bob" }));
        assert_eq!(drop_gdpr_matching_rows_for_tenant(&mut kept, tenant).await, 3);
        assert_eq!(kept, vec![json!({ "tenant_id": "other", "user.name": "bob" })]);

        // Another tenant's caller still sees its own rows as stored.
        let mut other = rows.clone();
        redact_gdpr_values_for_tenant(&mut other, Some("nan6312-other")).await;
        assert_eq!(other, rows);
    }
}
