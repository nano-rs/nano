// SPDX-License-Identifier: AGPL-3.0-or-later

//! Application state
//!
//! Manages shared application state including database connections and services.
//! Supports dual database architecture with ClickHouse for log storage and PostgreSQL
//! for metadata, configuration, and AI-related data.

mod baseline_correlator;
mod cleanup;
mod constructors;
mod credential_keys;
mod freshness_monitor;
pub(crate) mod headroom_monitor;
mod lifecycle;
#[cfg(feature = "enterprise")]
mod license_workers;
#[cfg(feature = "enterprise")]
pub(crate) mod melod;
#[cfg(feature = "enterprise")]
pub(crate) mod mssp_projection_pusher;
pub(crate) mod nano_search_executor;
pub(crate) mod risk_signals;
pub(crate) mod schedulers;
mod vector_config;

use nanosiem_core::audit::{AuditEmitter, AuditQueryService};
use nanosiem_core::auth::source_scope_resolver::SourceScopeResolver;
use nanosiem_core::auth::{
    ApiKeyRepository, ApiKeyService, AuthConfig, AuthService, GroupRepository, PermissionService,
    RoleRepository, SessionConfig, SessionRepository, SessionService, TokenConfig, TokenService,
    UserRepository,
};
#[cfg(feature = "enterprise")]
use nanosiem_core::auth::{OidcRepository, OidcService};
use nanosiem_core::db::repository::{RateLimitRepository, SourceScopeRepository};
use nanosiem_core::db::DualPool;
use nanosiem_core::detection::{MaterializedViewGenerator, SignalProcessor};
use nanosiem_core::enrichment::EnrichmentService;
use nanosiem_core::identity::IdentitySyncService;
use nanosiem_core::onboarding::OnboardingRepository;
use nanosiem_core::settings::local_auth::LocalAuthSettings;
#[cfg(feature = "enterprise")]
use nanosiem_core::tuning::{NotificationService, TuningRepository};
use nanosiem_core::{
    DetectionService, DiskPressureService, DistributedDetectionScheduler,
    IpAllowlistService, LogSourceService, LogTelemetryService, ParserService,
    QueryLibraryRepository, SearchService, SourceConfigService,
};
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::melod::{
    AgentConfigRegistry, MelodJobRepository, MelodService, MelodSessionRepository,
    WizardSessionRepository,
};
#[cfg(feature = "enterprise")]
use nanosiem_enterprise::risk::RiskAnalyticsService;
use sqlx::PgPool;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::config::ApiConfig;

// `CaseChangeEvent` was lifted to `nanosiem_enterprise::cases::CaseChangeEvent`
// in NAN-752 alongside the cases handler module. Re-exported here so the
// existing pg_notify consumer in `state/lifecycle.rs` keeps resolving the
// type through `super::CaseChangeEvent`.
#[cfg(feature = "enterprise")]
pub use nanosiem_enterprise::cases::CaseChangeEvent;

/// Get the Vector config directory from environment or use default
fn get_vector_config_dir() -> String {
    std::env::var("VECTOR_CONFIG_DIR").unwrap_or_else(|_| "config/vector".to_string())
}

/// Policy for the leader-scoped schedulers (`start_leader_schedulers`). Every
/// one of them is an unconditional loop whose only exits are shutdown (the
/// hunt scheduler's token) or an abort on leadership loss, so a clean return
/// is a bug: exit so the orchestrator restarts the process and leadership
/// moves to a healthy node. Leadership loss aborts the supervisor handle,
/// which never reaches the exit path (NAN-4902 review).
const LEADER_SCHEDULER_POLICY: nanosiem_core::process_supervision::TaskPolicy =
    nanosiem_core::process_supervision::TaskPolicy::Loop;

/// NAN-3080: every registered task is supervised. Release panics unwind, so
/// without this a panicking background loop would just stop while the
/// process stays up. A supervised panic exits the process
/// (`process_supervision`); the exit fn is injectable for tests.
///
/// Registered loops use `LoopWarnOnReturn`: on this branch the loops have not
/// been audited for legitimate early returns (feature unconfigured), so a
/// clean return is logged, not fatal. A panic is always fatal.
#[derive(Clone)]
struct TaskRegistry {
    handles: Arc<RwLock<Vec<tokio::task::JoinHandle<()>>>>,
    shutdown: nanosiem_core::shutdown::ShutdownToken,
    exit: nanosiem_core::process_supervision::ExitFn,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self {
            handles: Arc::default(),
            shutdown: nanosiem_core::shutdown::ShutdownToken::default(),
            exit: nanosiem_core::process_supervision::process_exit(),
        }
    }
}

impl TaskRegistry {
    fn supervise(
        &self,
        name: &'static str,
        handle: tokio::task::JoinHandle<()>,
        policy: nanosiem_core::process_supervision::TaskPolicy,
    ) -> tokio::task::JoinHandle<()> {
        nanosiem_core::process_supervision::supervise(
            name,
            handle,
            policy,
            self.shutdown.clone(),
            self.exit.clone(),
        )
    }

    async fn add_handle(&self, handle: tokio::task::JoinHandle<()>) -> bool {
        let mut pending = Some(handle);
        {
            let mut handles = self.handles.write().await;
            if !self.shutdown.is_cancelled() {
                let handle = pending.take().expect("task handle must be present");
                handles.push(self.supervise(
                    "background_loop",
                    handle,
                    nanosiem_core::process_supervision::TaskPolicy::LoopWarnOnReturn,
                ));
            }
        }

        let Some(handle) = pending else {
            return true;
        };

        handle.abort();
        match handle.await {
            Ok(()) => {}
            Err(error) if error.is_cancelled() => {}
            Err(error) => tracing::warn!(?error, "Late background task failed during shutdown"),
        }
        false
    }

    async fn spawn_tracked<F>(&self, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut handles = self.handles.write().await;
        if self.shutdown.is_cancelled() {
            return false;
        }

        // One-shot work (a feed sync): completing is fine, a panic is not.
        handles.push(self.supervise(
            "tracked_task",
            tokio::spawn(future),
            nanosiem_core::process_supervision::TaskPolicy::MayComplete,
        ));
        true
    }

    async fn begin_shutdown(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = self.handles.write().await;
        self.shutdown.cancel();
        std::mem::take(&mut *handles)
    }

    fn shutdown_token(&self) -> nanosiem_core::shutdown::ShutdownToken {
        self.shutdown.clone()
    }
}

/// Shared application state
///
/// Dual-database architecture: ClickHouse for logs, PostgreSQL for metadata.
/// Both pools are required — boot fails fast if ClickHouse is unreachable
/// (the PG-only "degraded" fallback was removed in NAN-800).
#[derive(Clone)]
pub struct AppState {
    /// PostgreSQL connection pool
    pub pool: PgPool,
    /// DualPool for ClickHouse + PostgreSQL
    pub dual_pool: DualPool,
    /// Search service
    pub search_service: SearchService,
    /// NAN-5470: the search service on the interactive search identity
    /// (`DualPool::clickhouse_search`), for AI-written searches (pivt notebook
    /// chat, shadow investigation). Same as `search_service` when no search
    /// credential is configured.
    pub user_search_service: SearchService,
    /// Flag-aware lookup service (NAN-1581). Shared with the lookup MANAGEMENT
    /// handlers so create/upload/row ops honor LOOKUP_STORAGE_BACKEND (registry
    /// ops always stay in Postgres; row ops follow the backend).
    pub lookup_service: nanosiem_core::lookup::LookupService,
    /// Detection service
    pub detection_service: DetectionService,
    /// Prevalence service (Clone-shared with the search + detection services).
    /// Held on AppState so the settings PUT handler can hot-reload prevalence
    /// config in-process without a restart (P1 audit).
    pub prevalence_service: nanosiem_core::prevalence::PrevalenceService,
    /// Detection scheduler (legacy, kept for trigger_rule API)
    /// Distributed detection scheduler (SKIP LOCKED, runs on all nodes)
    pub distributed_scheduler: Arc<RwLock<Option<Arc<DistributedDetectionScheduler>>>>,
    /// Node ID for distributed scheduling
    pub node_id: String,
    /// NAN-4933: this process's jobs-leader lease epoch. Disabled (always
    /// passes) unless the jobs binary runs a fenced election; leader-only
    /// writes gate on it so a superseded leader cannot write.
    pub leader_fence: nanosiem_core::leader::LeaderFence,
    /// Enrichment service
    pub enrichment: Arc<RwLock<EnrichmentService>>,
    /// Parser service
    pub parser_service: ParserService,
    /// Log source service
    pub log_source_service: LogSourceService,
    /// NAN-5132: runs log-source deploys as background jobs (detached from
    /// the request, progress in `log_source_deploy_jobs`).
    pub log_source_deploy_jobs: Arc<nanosiem_core::log_sources::deploy_jobs::DeployJobRunner>,
    /// Log telemetry rollup service (per-source_type events/bytes/last_event_at)
    pub log_telemetry_service: LogTelemetryService,
    /// Source configuration service
    pub source_config_service: SourceConfigService,
    /// DB-authoritative publisher for immutable Vector configuration generations.
    pub vector_config_publisher: Arc<nanosiem_core::VectorConfigPublisher>,
    /// meloD AI assistant service (optional, dynamically reloadable)
    #[cfg(feature = "enterprise")]
    pub melod_service: Arc<RwLock<Option<Arc<MelodService>>>>,
    /// Risk analytics service (enterprise — RiskAnalyticsService is lifted to
    /// `nanosiem-enterprise::risk` in Phase 3.4 of NAN-744; open-core surfaces
    /// risk via `extensions::CloudRiskProvider` and the `Noop` impl)
    #[cfg(feature = "enterprise")]
    pub risk_service: RiskAnalyticsService,
    /// Query library repository
    pub query_library: QueryLibraryRepository,
    /// Materialized view generator
    pub materialized_view_generator: Arc<MaterializedViewGenerator>,
    /// API configuration
    pub config: Arc<ApiConfig>,
    // Authentication and RBAC services
    /// Authentication service
    pub auth_service: Arc<AuthService>,
    /// Tenant toggle for local password sign-in (NAN-2181). Read by the public
    /// `/api/auth/methods` endpoint and by the admin settings handlers; the
    /// enforcement copy lives inside `AuthService`.
    pub local_auth_settings: LocalAuthSettings,
    /// Token service for JWT operations
    pub token_service: Arc<TokenService>,
    /// API key service
    pub api_key_service: Arc<ApiKeyService>,
    /// Session service
    pub session_service: Arc<SessionService>,
    /// Permission service
    pub permission_service: Arc<PermissionService>,
    /// User repository
    pub user_repo: UserRepository,
    /// Group repository
    pub group_repo: GroupRepository,
    /// Role repository
    pub role_repo: RoleRepository,
    /// Per-source RBAC scope repository (restricted source_type registry +
    /// group grants). PG-backed; shared with the source-scopes admin handlers
    /// (NAN-1799). Mutations must call `source_scope_resolver.invalidate()`.
    pub source_scope_repo: SourceScopeRepository,
    /// Per-source RBAC scope resolver. Resolves a user's `ScopeSet` (deny-set
    /// of restricted source_types) from the registry + their group grants,
    /// FAIL-CLOSED on PG unavailability. Populated into `AuthContext` by the
    /// auth middleware; invalidated after any registry/grant mutation.
    pub source_scope_resolver: SourceScopeResolver,
    /// OIDC repository
    #[cfg(feature = "enterprise")]
    pub oidc_repo: OidcRepository,
    /// OIDC service
    #[cfg(feature = "enterprise")]
    oidc_service: Arc<OidcService>,
    /// Whether authentication is enabled
    pub auth_enabled: bool,
    /// Notification service for tuning alerts
    #[cfg(feature = "enterprise")]
    pub notification_service: Arc<NotificationService>,
    /// Tuning repository for proposal management
    #[cfg(feature = "enterprise")]
    pub tuning_repository: Arc<TuningRepository>,
    /// Atomic task registration and cooperative shutdown state.
    task_registry: TaskRegistry,
    /// PostgreSQL-backed job repository for async meloD operations
    #[cfg(feature = "enterprise")]
    pub melod_job_repo: MelodJobRepository,
    /// PostgreSQL-backed repository for wizard sessions
    #[cfg(feature = "enterprise")]
    pub wizard_session_repo: WizardSessionRepository,
    /// PostgreSQL-backed repository for meloD AI session persistence
    #[cfg(feature = "enterprise")]
    pub melod_session_repo: MelodSessionRepository,
    /// Unified audit emitter for ClickHouse
    pub audit_emitter: Arc<AuditEmitter>,
    /// Audit query service for reading audit events from ClickHouse
    pub audit_query_service: AuditQueryService,
    /// Agent configuration registry for per-agent model settings
    #[cfg(feature = "enterprise")]
    pub agent_config_registry: Arc<RwLock<Option<Arc<AgentConfigRegistry>>>>,
    /// NAN-5734: the meloD config fingerprint the current `melod_service` was
    /// built from (`None` when no service is built). The config poller
    /// reloads whenever the database fingerprint differs from it.
    #[cfg(feature = "enterprise")]
    pub melod_built_fingerprint: Arc<RwLock<Option<String>>>,
    /// Signal processor for bridging ClickHouse signals to PostgreSQL alerts
    pub signal_processor: Arc<SignalProcessor>,
    /// Disk pressure service for automatic partition eviction
    pub disk_pressure_service: Arc<DiskPressureService>,
    /// NAN-5217: the cluster-wide ingestion pause (PostgreSQL flag + its
    /// ClickHouse guard), shared with the disk pressure service.
    pub ingestion_pause: Arc<nanosiem_core::settings::IngestionPauseService>,
    /// Identity sync service for provider management and user directory
    pub identity_service: Arc<IdentitySyncService>,
    /// IP allowlist service for access control
    pub ip_allowlist_service: Arc<IpAllowlistService>,
    /// Named per-source ingest tokens + Vector tokens file (NAN-4907)
    pub ingest_token_service: Arc<nanosiem_core::ingest_tokens::IngestTokenService>,
    /// Onboarding wizard progress repository
    pub onboarding_repo: OnboardingRepository,
    /// Demo service (only initialized when DEPLOYMENT_MODE=demo)
    pub demo_service: Option<std::sync::Arc<nanosiem_core::demo::DemoService>>,
    /// Cached license status for BYOC enforcement (shared with middleware).
    /// Enterprise-only: stripped from the open edition (NAN-1193).
    #[cfg(feature = "enterprise")]
    pub license_status: Arc<RwLock<nanosiem_core::license::LicenseStatus>>,
    /// Cached detailed C05/legacy bridge view. HTTP GETs and component guards
    /// read this without touching PostgreSQL or ClickHouse.
    #[cfg(feature = "enterprise")]
    pub offline_license_snapshot: Arc<RwLock<crate::license_admission::OfflineLicenseSnapshot>>,
    /// C05 offline license authority. PostgreSQL owns the accepted file and
    /// monotonic floor; ClickHouse is the independent clock witness.
    #[cfg(feature = "enterprise")]
    pub sovereign_license: Arc<nanosiem_enterprise::sovereign_license::StatefulLicenseAuthority>,
    /// Encryption service for MFA secrets and other sensitive data
    pub encryption_service: Arc<nanosiem_core::crypto::EncryptionService>,
    /// Broadcast sender for real-time case change events (SSE).
    /// Phase 3.2 (NAN-744): cases lifted to enterprise — field only present
    /// when the enterprise feature is enabled.
    #[cfg(feature = "enterprise")]
    pub case_events_tx: tokio::sync::broadcast::Sender<CaseChangeEvent>,
    /// In-memory collab-presence tracker for the Cases list/detail pages
    /// (NAN-420). Heartbeat-driven; zeros on process restart.
    /// Phase 3.2 (NAN-744): cases::PresenceTracker is enterprise-only.
    #[cfg(feature = "enterprise")]
    pub presence_tracker: Arc<nanosiem_enterprise::PresenceTracker>,
    /// Concrete shadow-investigation service retained for its licensed
    /// recovery worker. Request-time hooks use the dynamically gated trait
    /// object below; recovery itself is started only by the case worker
    /// supervisor after initial license admission succeeds.
    #[cfg(feature = "enterprise")]
    pub shadow_investigation_service: Arc<nanosiem_enterprise::cases::ShadowInvestigationService>,
    /// Shared Valkey-backed cache for the marketplace coverage hero
    /// (NAN-609). Disabled (no-op) when `REDIS_URL` is unset, in which case
    /// every request runs the full ClickHouse aggregate.
    pub marketplace_coverage_cache: Arc<nanosiem_core::marketplace::MarketplaceCoverageCache>,
    /// Shared Valkey-backed cache for full search responses (NAN-702).
    /// Mirrors `nanosiem-search`'s `state.result_cache` so dashboard panel
    /// queries — which call `search_with_admission` directly instead of
    /// going through the search HTTP handler — also benefit from the 7-day
    /// compressed result cache. `None` when `REDIS_URL` is unset.
    pub search_result_cache: Option<nanosiem_search::cache::SearchResultCache>,
    /// Cross-replica per-user admission for the rule live tester. Each test
    /// fans out up to 16 ClickHouse queries, so production uses a Valkey
    /// lease instead of multiplying the cap by API replica count.
    pub rule_test_admission: Arc<nanosiem_core::RuleTestAdmission>,
    /// Shared shadow-investigation hook. On enterprise this is the live
    /// `ShadowInvestigationService` (also wired into detection_service /
    /// signal_processor). On open-core it's the no-op
    /// hook so the cases handlers can blindly call it. Held here so the
    /// per-request `CaseService` built in handlers can pick it up via
    /// `CasesAppState::shadow_investigation_hook`, which is what makes the
    /// add-alert re-triage path (NAN-1059) fire.
    pub shadow_investigation_hook: Arc<dyn nanosiem_core::extensions::ShadowInvestigationHook>,
    /// Optional stateless `nano-ocsf` backend (NAN-5991). Populated when
    /// `NANO_OCSF_DATA_DIR` is set so prevalence and artifact endpoints read
    /// directly from `LiveOcsfStore` with zero ClickHouse dependency.
    pub nano_ocsf: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
    /// Slow-lane historical back-parse job coordinator (`NAN-6107`, 1 global concurrency slot).
    pub backparse_jobs: Arc<crate::handlers::backparse_jobs::BackparseJobRegistry>,
    /// Shared `NanoSignalProcessor` unifying Tier-0 real-time signal drain, Tier-1 scheduled /
    /// gap-catchup / 72h back-check emission, and manual rule triggers so suppression cache,
    /// failed `2004` findings retry buffer, and in-memory Tier-0 gap state stay consistent.
    pub(crate) nano_signal_processor:
        Arc<std::sync::OnceLock<Arc<nanosiem_search::nano_ocsf::signals::NanoSignalProcessor>>>,
    /// Serializes Tier-0 rule hot-swaps behind an async mutex + monotonic revision check.
    pub(crate) tier0_rules_sync: Arc<schedulers::Tier0RulesSyncCoordinator>,
    /// Serializes dynamic baseline definition pushes (`PUT /internal/baseline/definitions`)
    /// behind an async mutex + monotonic revision check.
    pub(crate) baseline_definitions_sync: Arc<schedulers::BaselineDefinitionsSyncCoordinator>,
    /// Shared semaphore capping combined concurrent `nano/spool` metric-monitor + SLO
    /// evaluations so coinciding 30s/60s ticks share ONE jobs PG pool budget (`Fable R1 P1-5`).
    pub(crate) nanostore_obs_eval_sem: Arc<tokio::sync::Semaphore>,
    /// Shared tuning cache cleaned by both ClickHouse and `nano/spool` tuning schedulers.
    #[cfg(feature = "enterprise")]
    pub tuning_cache: nanosiem_core::tuning::TuningCache,
    /// Opt-in MSSP Enclave Adapter runtime (`None` / 100% dormant unless both
    /// `NANO_MSSP_BROKER_JWKS_URL` and `NANO_ENCLAVE_ID` are explicitly set).
    #[cfg(feature = "enterprise")]
    pub mssp_enclave: Option<Arc<nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime>>,
    /// Embedded interactive `/api/search*` state mounted directly on `nanosiem-api` when
    /// running as an MSSP customer enclave (`mssp_enclave.is_some()` AND `nano_ocsf.is_some()`),
    /// sharing the EXACT same `Arc<NanoOcsfBackend>`, `DualPool`, `TokenService`, and
    /// `AgentLaneExecutor` (zero duplicate DuckDB pools or segment caches).
    #[cfg(feature = "enterprise")]
    pub embedded_search_state: Option<nanosiem_search::SearchState>,
    /// Per-instance monotonic cache of `system_initialized && has_users` for `GET /api/setup/status`.
    /// Once true, setup is irreversibly complete and subsequent probes return immediately with zero
    /// PostgreSQL round-trips. Scoped to `AppState` (never a process-global static) so tests with
    /// fresh `AppState` remain 100% isolated.
    pub system_initialized_cached: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl AppState {
    /// Initialize authentication services (optionally overriding env-based auth/JWT
    /// settings for deterministic unit tests without mutating process env vars).
    fn init_auth_services_with_override(
        pool: PgPool,
        _config: &ApiConfig,
        explicit_auth: Option<(bool, String, Option<String>)>,
        skip_pg_boot_queries: bool,
    ) -> (
        Arc<AuthService>,
        Arc<TokenService>,
        Arc<ApiKeyService>,
        Arc<SessionService>,
        Arc<PermissionService>,
        UserRepository,
        GroupRepository,
        RoleRepository,
        bool,
    ) {
        let (auth_enabled, jwt_secret, explicit_audience) = if let Some((enabled, secret, aud)) =
            explicit_auth
        {
            (enabled, secret, aud)
        } else {
            // Check if auth is enabled (default: true in production, can be disabled for dev)
            let auth_enabled = std::env::var("AUTH_ENABLED")
                .map(|v| v.to_lowercase() != "false" && v != "0")
                .unwrap_or(true);

            // Get JWT secret from environment - REQUIRED for security
            let jwt_secret = if !auth_enabled {
                // If auth is disabled, use a placeholder (dev/testing only)
                tracing::warn!("Authentication is DISABLED - this should only be used in development");
                "dev-placeholder-secret".to_string()
            } else {
                // In production with auth enabled, JWT_SECRET MUST be set
                let secret = std::env::var("JWT_SECRET")
                    .expect("CRITICAL SECURITY ERROR: JWT_SECRET environment variable must be set when authentication is enabled");

                // Refuse short secrets and every publicly known default/example
                // value (shared rule with search and jobs).
                if let Err(message) = nanosiem_core::auth::token::validate_jwt_secret(&secret) {
                    panic!("{message}");
                }

                tracing::info!(
                    "JWT secret loaded successfully (length: {} characters)",
                    secret.len()
                );
                secret
            };
            (auth_enabled, jwt_secret, None)
        };

        // Create repositories
        let user_repo = UserRepository::new(pool.clone());
        let group_repo = GroupRepository::new(pool.clone());
        let role_repo = RoleRepository::new(pool.clone());
        let session_repo = SessionRepository::new(pool.clone());
        let api_key_repo = ApiKeyRepository::new(pool.clone());

        // Create token service with a shared JTI denylist across both instances.
        // Honor optional per-enclave `JWT_AUDIENCE` / `JWT_ISSUER` overrides so local HS256
        // tokens minted for one customer enclave cannot be replayed on another.
        let jwt_issuer = std::env::var("JWT_ISSUER").ok().filter(|v| !v.trim().is_empty());
        let jwt_audience = explicit_audience
            .or_else(|| std::env::var("JWT_AUDIENCE").ok().filter(|v| !v.trim().is_empty()));
        let mut token_config = TokenConfig::new(jwt_secret.clone());
        if let Some(ref iss) = jwt_issuer {
            token_config = token_config.with_issuer(iss.clone());
        }
        if let Some(ref aud) = jwt_audience {
            token_config = token_config.with_audience(aud.clone());
        }
        let token_service = Arc::new(TokenService::new(token_config));
        let shared_denylist = token_service.revoked_jtis_handle();

        // H8: Load persisted revoked JTIs from PostgreSQL on startup (skipped in zero-PG unit tests).
        // Spawn a dedicated thread with its own runtime since we're in a sync
        // constructor that may be called from within the main tokio runtime.
        if !skip_pg_boot_queries {
            let pool_clone = pool.clone();
            let denylist_clone = shared_denylist.clone();
            let _ = std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    match nanosiem_core::auth::token::load_revoked_tokens(&pool_clone, &denylist_clone).await {
                        Ok(count) if count > 0 => {
                            tracing::info!(count, "Loaded persisted token revocations from database");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Failed to load persisted token revocations (table may not exist yet)");
                        }
                        _ => {}
                    }
                })
            }).join();
        }

        // Second token service for AuthService shares the same denylist
        let mut token_config_for_auth = TokenConfig::new(jwt_secret);
        if let Some(iss) = jwt_issuer {
            token_config_for_auth = token_config_for_auth.with_issuer(iss);
        }
        if let Some(aud) = jwt_audience {
            token_config_for_auth = token_config_for_auth.with_audience(aud);
        }
        let token_service_for_auth =
            TokenService::new_with_shared_denylist(token_config_for_auth, shared_denylist);

        // Create auth service
        let auth_config = AuthConfig::default();
        let auth_service = Arc::new(AuthService::new(
            user_repo.clone(),
            session_repo.clone(),
            group_repo.clone(),
            token_service_for_auth,
            auth_config,
            LocalAuthSettings::new(pool.clone()),
        ));

        // Create API key service
        // NAN-5044: keys run with stored ∩ owner's CURRENT permissions.
        let api_key_service = Arc::new(
            ApiKeyService::new(api_key_repo, RateLimitRepository::new(pool.clone()))
                .with_permission_resolver(nanosiem_core::auth::PermissionResolver::new(pool.clone())),
        );

        // Create session service
        let session_config = SessionConfig::default();
        let session_service = Arc::new(SessionService::new(
            session_repo,
            user_repo.clone(),
            session_config,
        ));

        // Create permission service (only needs group_repo)
        let permission_service = Arc::new(PermissionService::new(group_repo.clone()));

        (
            auth_service,
            token_service,
            api_key_service,
            session_service,
            permission_service,
            user_repo,
            group_repo,
            role_repo,
            auth_enabled,
        )
    }

    /// Get a reference to the DualPool
    pub fn dual_pool(&self) -> &DualPool {
        &self.dual_pool
    }

    /// Set the meloD service
    #[cfg(feature = "enterprise")]
    pub async fn set_melod_service(&self, service: MelodService) {
        let mut guard = self.melod_service.write().await;
        *guard = Some(Arc::new(service));
    }

    /// Get the meloD service if available
    #[cfg(feature = "enterprise")]
    pub async fn get_melod_service(&self) -> Option<Arc<MelodService>> {
        let guard = self.melod_service.read().await;
        guard.clone()
    }

    /// Get the OIDC service
    #[cfg(feature = "enterprise")]
    pub fn get_oidc_service(&self) -> Arc<OidcService> {
        self.oidc_service.clone()
    }

    /// Initialize demo service if DEPLOYMENT_MODE=demo.
    /// Call this after state creation. Runs demo migrations and sets up the service.
    pub async fn init_demo_if_enabled(&mut self) -> anyhow::Result<()> {
        if !self.config.deployment_mode.is_demo() {
            return Ok(());
        }

        tracing::info!("Demo mode enabled — initializing demo service");

        // Run demo-specific migrations (creates demo.* schema)
        nanosiem_core::demo::run_demo_migrations(&self.pool).await?;

        // Create demo service
        let demo_service = nanosiem_core::demo::DemoService::new(
            self.pool.clone(),
            self.user_repo.clone(),
            nanosiem_core::auth::SessionRepository::new(self.pool.clone()),
            self.token_service.clone(),
            self.config.demo_session_ttl_hours,
            self.config.demo_max_sessions_per_ip,
        );

        self.demo_service = Some(Arc::new(demo_service));

        tracing::info!("Demo service initialized");
        Ok(())
    }

    /// Track a resource created by a demo user. No-op if not in demo mode
    /// or if the user is not a demo user. Safe to call unconditionally.
    pub fn track_demo_resource(
        &self,
        user_id: uuid::Uuid,
        resource_type: nanosiem_core::demo::DemoResourceType,
        resource_id: uuid::Uuid,
    ) {
        if let Some(ref demo_service) = self.demo_service {
            let svc = demo_service.clone();
            tokio::spawn(async move {
                if let Err(e) = svc
                    .track_resource(user_id, resource_type, resource_id)
                    .await
                {
                    tracing::debug!(
                        user_id = %user_id,
                        resource_type = %resource_type,
                        resource_id = %resource_id,
                        error = %e,
                        "Failed to track demo resource (user may not be a demo user)"
                    );
                }
            });
        }
    }

    /// Get IDs of resources created by OTHER demo users that should be hidden.
    /// Returns empty set when not in demo mode or for non-demo users.
    pub async fn get_demo_exclude_ids(
        &self,
        user_id: uuid::Uuid,
        resource_type: nanosiem_core::demo::DemoResourceType,
    ) -> std::collections::HashSet<uuid::Uuid> {
        if let Some(ref demo_service) = self.demo_service {
            demo_service
                .get_other_demo_resource_ids(user_id, resource_type)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            std::collections::HashSet::new()
        }
    }

    /// Register an already-spawned task, stopping it if shutdown already won.
    /// It is supervised: a panic exits the process non-zero so the
    /// orchestrator restarts it (NAN-3080).
    pub async fn add_task_handle(&self, handle: tokio::task::JoinHandle<()>) -> bool {
        self.task_registry.add_handle(handle).await
    }

    /// Supervise tasks this state does NOT register (the leader-scoped
    /// schedulers, whose handles the leader loop aborts on leadership loss;
    /// aborting a supervisor aborts its task and never exits).
    ///
    /// Leader schedulers use [`LEADER_SCHEDULER_POLICY`] (`Loop`): a clean
    /// return outside shutdown exits the process. Under `LoopWarnOnReturn` the
    /// process would stay healthy and keep leadership with that scheduler
    /// (e.g. the signal processor) dead until an operator noticed.
    pub fn supervise_tasks(
        &self,
        name: &'static str,
        handles: Vec<tokio::task::JoinHandle<()>>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        handles
            .into_iter()
            .map(|handle| {
                self.task_registry
                    .supervise(name, handle, LEADER_SCHEDULER_POLICY)
            })
            .collect()
    }

    /// Atomically check shutdown state, spawn, and register a task.
    pub async fn spawn_tracked<F>(&self, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.task_registry.spawn_tracked(future).await
    }

    /// Shared cancellation token for background tasks owned by this process.
    pub fn shutdown_token(&self) -> nanosiem_core::shutdown::ShutdownToken {
        self.task_registry.shutdown_token()
    }
}

#[cfg(test)]
mod task_registry_tests {
    use super::*;
    use futures::poll;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;

    struct RunningGuard(Arc<AtomicBool>);

    impl Drop for RunningGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    fn recording_registry() -> (TaskRegistry, Arc<std::sync::atomic::AtomicI32>) {
        let code = Arc::new(std::sync::atomic::AtomicI32::new(-1));
        let seen = Arc::clone(&code);
        let registry = TaskRegistry {
            exit: Arc::new(move |c| seen.store(c, Ordering::SeqCst)),
            ..TaskRegistry::default()
        };
        (registry, code)
    }

    async fn wait_for_exit(code: &std::sync::atomic::AtomicI32) -> i32 {
        for _ in 0..200 {
            let value = code.load(Ordering::SeqCst);
            if value != -1 {
                return value;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        code.load(Ordering::SeqCst)
    }

    /// NAN-3080: a registered loop that panics takes the process-exit path.
    #[tokio::test]
    async fn a_registered_loop_that_panics_exits_the_process() {
        let (registry, code) = recording_registry();
        let handle = tokio::spawn(async {
            tokio::task::yield_now().await;
            if std::hint::black_box(true) {
                panic!("detection scheduler loop panicked");
            }
        });
        assert!(registry.add_handle(handle).await);
        assert_eq!(
            wait_for_exit(&code).await,
            nanosiem_core::process_supervision::BACKGROUND_TASK_EXIT_CODE
        );
    }

    /// A tracked one-shot may complete; a panicking one is still fatal.
    #[tokio::test]
    async fn tracked_one_shots_may_complete_but_not_panic() {
        let (registry, code) = recording_registry();
        assert!(registry.spawn_tracked(async {}).await);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(code.load(Ordering::SeqCst), -1, "completion is fine");
        assert!(
            registry
                .spawn_tracked(async {
                    if std::hint::black_box(true) {
                        panic!("feed sync panicked");
                    }
                })
                .await
        );
        assert_eq!(
            wait_for_exit(&code).await,
            nanosiem_core::process_supervision::BACKGROUND_TASK_EXIT_CODE
        );
    }

    /// Loops that stop because shutdown began never trigger the exit.
    #[tokio::test]
    async fn loops_stopping_for_shutdown_do_not_exit() {
        let (registry, code) = recording_registry();
        let token = registry.shutdown_token();
        let handle = tokio::spawn(async move { token.cancelled().await });
        assert!(registry.add_handle(handle).await);
        let handles = registry.begin_shutdown().await;
        for handle in handles {
            handle.await.unwrap();
        }
        assert_eq!(code.load(Ordering::SeqCst), -1);
    }

    /// NAN-4902 review: a leader scheduler that returns cleanly outside
    /// shutdown must take the exit path, not just warn while the process keeps
    /// leadership with detections dead.
    #[test]
    fn leader_scheduler_clean_return_is_fatal() {
        use nanosiem_core::process_supervision::{verdict, TaskEnd, Verdict};
        assert_eq!(
            verdict(&TaskEnd::Returned, LEADER_SCHEDULER_POLICY, false),
            Verdict::ExitUnlessShuttingDown
        );
        assert_eq!(
            verdict(&TaskEnd::Returned, LEADER_SCHEDULER_POLICY, true),
            Verdict::Ignore
        );
    }

    /// Leadership loss aborts the supervisor handles; that must abort the
    /// scheduler and never exit the process even under the fatal policy.
    #[tokio::test]
    async fn aborting_a_leader_scheduler_supervisor_does_not_exit() {
        let (registry, code) = recording_registry();
        let running = Arc::new(AtomicBool::new(true));
        let task_running = Arc::clone(&running);
        let task = tokio::spawn(async move {
            let _guard = RunningGuard(task_running);
            std::future::pending::<()>().await;
        });
        let supervisor = registry.supervise("leader_scheduler", task, LEADER_SCHEDULER_POLICY);
        tokio::task::yield_now().await;
        supervisor.abort();
        assert!(supervisor.await.unwrap_err().is_cancelled());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!running.load(Ordering::SeqCst), "scheduler task aborted");
        assert_eq!(code.load(Ordering::SeqCst), -1, "no process exit");
    }

    #[tokio::test]
    async fn shutdown_wins_queued_registration_and_joins_late_handle() {
        let registry = TaskRegistry::default();
        let running = Arc::new(AtomicBool::new(true));
        let started = Arc::new(tokio::sync::Notify::new());
        let task_running = Arc::clone(&running);
        let task_started = Arc::clone(&started);
        let handle = tokio::spawn(async move {
            let _guard = RunningGuard(task_running);
            task_started.notify_one();
            std::future::pending::<()>().await;
        });
        started.notified().await;

        let registry_lock = registry.handles.write().await;
        let mut shutdown = Box::pin(registry.begin_shutdown());
        assert!(matches!(poll!(shutdown.as_mut()), Poll::Pending));
        let mut registration = Box::pin(registry.add_handle(handle));
        assert!(matches!(poll!(registration.as_mut()), Poll::Pending));
        drop(registry_lock);

        let snapshot = shutdown.await;
        let accepted = registration.await;

        assert!(snapshot.is_empty());
        assert!(!accepted);
        assert!(!running.load(Ordering::SeqCst));
        assert!(registry.handles.read().await.is_empty());
    }

    #[tokio::test]
    async fn pre_cancelled_spawn_is_never_polled() {
        let registry = TaskRegistry::default();
        let snapshot = registry.begin_shutdown().await;
        assert!(snapshot.is_empty());

        let polled = Arc::new(AtomicBool::new(false));
        let task_polled = Arc::clone(&polled);
        let accepted = registry
            .spawn_tracked(async move {
                task_polled.store(true, Ordering::SeqCst);
            })
            .await;
        tokio::task::yield_now().await;

        assert!(!accepted);
        assert!(!polled.load(Ordering::SeqCst));
        assert!(registry.handles.read().await.is_empty());
    }
}

// ----------------------------------------------------------------------------
// Enterprise handler trait bridges (NAN-751 Phase 2)
// ----------------------------------------------------------------------------
// The OIDC handler module was lifted from `nanosiem-api/src/handlers/oidc/`
// into `nanosiem-enterprise/src/handlers/oidc/`. Those handlers are generic
// over the `OidcAppState` trait so the enterprise crate doesn't have to
// import `AppState` directly (which would create a circular dependency).
// We implement the trait here on the concrete `AppState` so that
// `Router::with_state(app_state)` lights up with the lifted handlers.
//
// `OidcAppState: AuditExt` — the canonical `AuditExt` impl on `AppState`
// lives in `crate::handlers::mod` (it's the only place that knows about the
// `audit_emitter` + `user_repo` fields). NAN-752 lifted the trait itself
// into `nanosiem-api-lib` so this impl block doesn't need an `emit_audit`
// shim anymore — the `AuditExt` super-trait bound on `OidcAppState` is
// satisfied by the existing impl.
#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::oidc::OidcAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }

    fn oidc_repo(&self) -> &OidcRepository {
        &self.oidc_repo
    }

    fn user_repo(&self) -> &UserRepository {
        &self.user_repo
    }

    fn group_repo(&self) -> &GroupRepository {
        &self.group_repo
    }

    fn auth_service(&self) -> &Arc<AuthService> {
        &self.auth_service
    }

    fn token_service(&self) -> &Arc<TokenService> {
        &self.token_service
    }

    fn oidc_service(&self) -> Arc<OidcService> {
        self.oidc_service.clone()
    }

    fn local_auth_settings(&self) -> &LocalAuthSettings {
        &self.local_auth_settings
    }
}

// --------------------------------------------------------------------------
// NAN-752 Phase 2B trait bridges — risk analytics handlers
// --------------------------------------------------------------------------
#[cfg(feature = "enterprise")]
struct NanoRiskBridge(Arc<nanosiem_search::NanoOcsfBackend>, PgPool);

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_enterprise::handlers::risk::NanoRiskProvider for NanoRiskBridge {
    async fn risk_entities(
        &self,
        window: nanosiem_core::RiskTimeWindow,
        filter: &nanosiem_core::RiskFilter,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::EntityRiskSummary>, String> {
        self.risk_entities_for_tenant(window, filter, decay_config, cleared, weights, scope, None)
            .await
    }

    async fn risk_overview(
        &self,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<nanosiem_enterprise::risk::repository::RiskOverviewParts, String> {
        self.risk_overview_for_tenant(decay_config, cleared, weights, scope, None)
            .await
    }

    async fn risk_time_windowed(
        &self,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::TimeWindowedRiskScore>, String> {
        self.risk_time_windowed_for_tenant(
            min_score_24h,
            min_score_7d,
            limit,
            decay_config,
            cleared,
            weights,
            scope,
            None,
        )
        .await
    }

    async fn risk_notable_count(
        &self,
        notable_config: &nanosiem_core::risk::RiskNotableConfig,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<u64, String> {
        self.risk_notable_count_for_tenant(
            notable_config,
            decay_config,
            cleared,
            weights,
            scope,
            None,
        )
        .await
    }

    async fn risk_entity_activity(
        &self,
        entities: &[(String, String)],
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<
        std::collections::HashMap<String, Vec<nanosiem_core::risk::EntityDailyCount>>,
        String,
    > {
        self.risk_entity_activity_for_tenant(entities, scope, None)
            .await
    }

    async fn risk_member_scores(
        &self,
        values: &[String],
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::EntityRiskSummary>, String> {
        self.risk_member_scores_for_tenant(values, decay_config, cleared, weights, scope, None)
            .await
    }

    async fn risk_watchlist_suggest(
        &self,
        patterns: &[nanosiem_enterprise::risk::watchlist_suggest::RiskSuggestPattern],
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_enterprise::risk::watchlist_suggest::RiskSuggestRow>, String> {
        self.risk_watchlist_suggest_for_tenant(patterns, scope, None)
            .await
    }

    async fn risk_timeline_buckets(
        &self,
        entities: &[String],
        anchor: chrono::DateTime<chrono::Utc>,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<(Vec<nanosiem_enterprise::risk::timeline::RiskTimelineBucket>, bool), String> {
        self.risk_timeline_buckets_for_tenant(entities, anchor, cleared, scope, None)
            .await
    }

    async fn risk_entity_signals(
        &self,
        entities: &[String],
        lookback_days: i64,
        limit: i64,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::EntitySignalSummary>, String> {
        self.risk_entity_signals_for_tenant(entities, lookback_days, limit, scope, None)
            .await
    }

    async fn risk_entities_for_tenant(
        &self,
        window: nanosiem_core::RiskTimeWindow,
        filter: &nanosiem_core::RiskFilter,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Vec<nanosiem_core::EntityRiskSummary>, String> {
        self.0
            .risk_entities_for_tenant(window, filter, decay_config, cleared, weights, scope, tenant_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn risk_overview_for_tenant(
        &self,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_enterprise::risk::repository::RiskOverviewParts, String> {
        let ov = self
            .0
            .risk_overview_for_tenant(decay_config, cleared, weights, scope, tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(nanosiem_enterprise::risk::repository::RiskOverviewParts {
            overview_24h: ov.overview_24h,
            overview_7d: ov.overview_7d,
            entity_types: ov.entity_types,
        })
    }

    async fn risk_time_windowed_for_tenant(
        &self,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Vec<nanosiem_core::TimeWindowedRiskScore>, String> {
        self.0
            .risk_time_windowed_for_tenant(
                min_score_24h,
                min_score_7d,
                limit,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
            )
            .await
            .map_err(|e| e.to_string())
    }

    async fn risk_time_windowed_with_meta_for_tenant(
        &self,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<nanosiem_core::TimeWindowedRiskScore>, bool), String> {
        let res = self
            .0
            .risk_time_windowed_with_meta_for_tenant(
                min_score_24h,
                min_score_7d,
                limit,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok((res.data, res.truncated))
    }

    async fn risk_notable_count_for_tenant(
        &self,
        notable_config: &nanosiem_core::risk::RiskNotableConfig,
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<u64, String> {
        self.0
            .risk_notable_count_for_tenant(
                notable_config,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
            )
            .await
            .map_err(|e| e.to_string())
    }

    async fn risk_entity_activity_for_tenant(
        &self,
        entities: &[(String, String)],
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<
        std::collections::HashMap<String, Vec<nanosiem_core::risk::EntityDailyCount>>,
        String,
    > {
        self.0
            .risk_entity_activity_for_tenant(entities, scope, tenant_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn risk_member_scores_for_tenant(
        &self,
        values: &[String],
        decay_config: &nanosiem_core::risk::RiskDecayConfig,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        weights: &nanosiem_core::risk::score_weights::EntityScoreWeights,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Vec<nanosiem_core::EntityRiskSummary>, String> {
        self.0
            .risk_member_scores_for_tenant(values, decay_config, cleared, weights, scope, tenant_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn risk_watchlist_suggest_for_tenant(
        &self,
        patterns: &[nanosiem_enterprise::risk::watchlist_suggest::RiskSuggestPattern],
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Vec<nanosiem_enterprise::risk::watchlist_suggest::RiskSuggestRow>, String> {
        use nanosiem_enterprise::risk::watchlist_suggest::{
            RiskSuggestRow, SuggestOp, SUGGEST_LOOKBACK_DAYS, SUGGEST_ROWS_PER_VALUE,
        };
        use nanosiem_search::nano_ocsf::risk_audit::{
            NanoWatchlistSuggestOp, NanoWatchlistSuggestPattern,
        };

        let nano_patterns: Vec<NanoWatchlistSuggestPattern> = patterns
            .iter()
            .map(|p| NanoWatchlistSuggestPattern {
                group: p.group,
                op: match p.op {
                    SuggestOp::Exact => NanoWatchlistSuggestOp::Exact,
                    SuggestOp::Prefix => NanoWatchlistSuggestOp::Prefix,
                    SuggestOp::Suffix => NanoWatchlistSuggestOp::Suffix,
                },
                text: p.text.clone(),
            })
            .collect();
        let rows = self
            .0
            .risk_watchlist_suggest_for_tenant(
                &nano_patterns,
                SUGGEST_ROWS_PER_VALUE as usize,
                SUGGEST_LOOKBACK_DAYS,
                scope,
                tenant_id,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|r| RiskSuggestRow {
                value_index: r.value_index,
                entity: r.entity,
                entity_type: r.entity_type,
                last_seen_us: r.last_seen_us,
                pattern_index: r.pattern_index,
            })
            .collect())
    }

    async fn risk_timeline_buckets_for_tenant(
        &self,
        entities: &[String],
        anchor: chrono::DateTime<chrono::Utc>,
        cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<nanosiem_enterprise::risk::timeline::RiskTimelineBucket>, bool), String> {
        use nanosiem_enterprise::risk::timeline::{
            RiskTimelineBucket, TIMELINE_LOOKBACK_HOURS, TIMELINE_MAX_BUCKET_ROWS,
        };

        let (buckets, truncated) = self
            .0
            .risk_timeline_buckets_for_tenant(
                entities,
                anchor,
                TIMELINE_LOOKBACK_HOURS,
                TIMELINE_MAX_BUCKET_ROWS,
                cleared,
                scope,
                tenant_id,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok((
            buckets
                .into_iter()
                .map(|b| RiskTimelineBucket {
                    hours_ago: b.hours_ago,
                    rule_id: b.rule_id,
                    rule_name: b.rule_name,
                    entity: b.entity,
                    cleared_at_us: b.cleared_at_us,
                    post_clear: b.post_clear,
                    severity: b.severity,
                    fires: b.fires,
                    score_sum: b.score_sum,
                    last_fire_us: b.last_fire_us,
                    last_fire_score: b.last_fire_score,
                    mitre_tactics: b.mitre_tactics,
                })
                .collect(),
            truncated,
        ))
    }

    async fn risk_entity_signals_for_tenant(
        &self,
        entities: &[String],
        lookback_days: i64,
        limit: i64,
        scope: &nanosiem_core::auth::ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Vec<nanosiem_core::EntitySignalSummary>, String> {
        if entities.is_empty() || limit <= 0 || scope.signals_denied() {
            return Ok(Vec::new());
        }
        let now = chrono::Utc::now();
        let start = now - chrono::Duration::days(lookback_days.max(1));
        // NAN-6140: push the entity filter into the `dataset=signals` query (a
        // global `*` capped at 10k rows dropped a quiet entity's firings behind
        // everyone else's), and honour `risk_clears` like the ClickHouse feed.
        let Some(entity_query) = nano_signals_entity_query(entities) else {
            return Ok(Vec::new());
        };
        let cleared = nanosiem_core::risk::clickhouse_sql::normalize_cleared_map(
            &nanosiem_enterprise::handlers::risk::load_pg_risk_clears_for_tenant_days(
                &self.1,
                tenant_id,
                lookback_days.max(1),
            )
            .await
            .map_err(|e| format!("risk clears query failed: {e}"))?,
        );
        let req = nanosiem_core::SearchRequest {
            query: entity_query,
            time_range: nanosiem_core::TimeRangeInput::new(start, now),
            limit: Some(10_000),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("signals".to_string()),
        };
        let resp = self
            .0
            .execute_search_for_tenant(&req, scope, tenant_id)
            .await
            .map_err(|e| e.to_string())?;

        let wanted: std::collections::HashSet<String> = entities
            .iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let origin_deny: Option<std::collections::HashSet<String>> = if scope.is_restricted() {
            Some(
                nanosiem_core::auth::deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        let mut out = Vec::new();
        for row in resp.results {
            if let Some(ref deny_set) = origin_deny {
                if !nano_signal_row_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            let entity = row
                .get("risk_entity")
                .or_else(|| row.pointer("/unmapped/risk_entity"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if !wanted.contains(&entity.to_ascii_lowercase()) {
                continue;
            }
            let id = row
                .get("_id")
                .or_else(|| row.get("id"))
                .or_else(|| row.pointer("/finding_info/uid"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let timestamp = row
                .get("event_time_ms")
                .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok())))
                .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
                .or_else(|| {
                    row.get("timestamp")
                        .and_then(|v| v.as_str())
                        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.with_timezone(&chrono::Utc))
                })
                .unwrap_or(now);
            if nano_signal_is_cleared(&cleared, entity, timestamp) {
                continue;
            }
            let rule_id = row
                .get("rule_id")
                .or_else(|| row.pointer("/unmapped/rule_id"))
                .or_else(|| row.pointer("/finding_info/analytic/uid"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let rule_name = row
                .get("rule_name")
                .or_else(|| row.pointer("/unmapped/rule_name"))
                .or_else(|| row.pointer("/finding_info/title"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let severity = row
                .get("severity")
                .or_else(|| row.pointer("/unmapped/severity"))
                .and_then(|v| v.as_str())
                .unwrap_or("medium")
                .to_ascii_lowercase();
            let risk_score = row
                .get("risk_score")
                .or_else(|| row.pointer("/unmapped/risk_score"))
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
                .unwrap_or(0)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            let signal_type = row
                .get("signal_type")
                .or_else(|| row.pointer("/unmapped/signal_type"))
                .or_else(|| row.pointer("/finding_info/types/0"))
                .and_then(|v| v.as_str())
                .unwrap_or("detection")
                .to_string();

            out.push(nanosiem_core::EntitySignalSummary {
                id,
                timestamp,
                rule_id,
                rule_name,
                severity,
                risk_score,
                signal_type,
            });
        }

        out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        out.truncate(limit as usize);
        Ok(out)
    }
}

/// The `dataset=signals` nPL base query selecting `entities` by their risk
/// entity, built from the AST so every value is a safely quoted literal (no
/// nPL injection through an identity value). The signals evaluator compares
/// strings ASCII-case-insensitively, matching the ClickHouse `lower()` feed.
/// `None` when no usable value remains.
#[cfg(feature = "enterprise")]
fn nano_signals_entity_query(entities: &[String]) -> Option<String> {
    use nanosiem_core::query::{Comparator, PrettyPrint, SearchExpr, Value as NplValue};
    let mut seen = std::collections::HashSet::new();
    let leaves: Vec<SearchExpr> = entities
        .iter()
        .map(|e| e.trim())
        // A value carrying both quote kinds or a line break has no faithful
        // nPL literal; such values are vanishingly rare and simply skipped.
        .filter(|e| {
            !e.is_empty()
                && !(e.contains('"') && e.contains('\''))
                && !e.contains(['\n', '\r'])
        })
        .filter(|e| seen.insert(e.to_ascii_lowercase()))
        .map(|e| SearchExpr::FieldFilter {
            field: "risk_entity".to_string(),
            op: Comparator::Eq,
            value: NplValue::String(e.to_string()),
        })
        .collect();
    let expr = leaves
        .into_iter()
        .reduce(|acc, leaf| SearchExpr::Or(Box::new(acc), Box::new(leaf)))?;
    Some(SearchExpr::Group(Box::new(expr)).pretty_print())
}

/// Whether a signal at `timestamp` for `entity` is at or before its
/// `risk_clears.cleared_at` (case-insensitive; `cleared` is folded).
#[cfg(feature = "enterprise")]
fn nano_signal_is_cleared(
    cleared: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
    entity: &str,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> bool {
    nanosiem_core::risk::clickhouse_sql::cleared_at_for(cleared, entity)
        .is_some_and(|cleared_at| timestamp <= *cleared_at)
}

#[cfg(feature = "enterprise")]
fn nano_signal_row_origin_visible(
    row: &serde_json::Value,
    deny_set: &std::collections::HashSet<String>,
) -> bool {
    let mut origins: Vec<String> = Vec::new();
    for candidate in [
        row.get("origin_source_types"),
        row.pointer("/unmapped/origin_source_types"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(arr) = candidate.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        origins.push(t);
                    }
                }
            }
        }
    }
    if origins.is_empty() {
        for candidate in [
            row.get("origin_source_types_csv"),
            row.pointer("/unmapped/origin_source_types_csv"),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(csv) = candidate.as_str() {
                for part in csv.split(',') {
                    let t = part.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        origins.push(t);
                    }
                }
            }
        }
    }
    // Fail-closed for source-restricted callers when finding origin provenance is missing.
    if origins.is_empty() {
        return false;
    }
    origins.iter().all(|o| {
        let base = o.strip_suffix("_ocsf").unwrap_or(o.as_str());
        !deny_set.contains(o) && !deny_set.contains(base)
    })
}

/// Zero-ClickHouse [`nanosiem_core::extensions::CloudRiskProvider`] backed natively by
/// `NanoOcsfBackend` + PostgreSQL risk settings/clears/watchlists (`P1-7`).
#[cfg(feature = "enterprise")]
pub(crate) struct NanoCloudRiskProvider {
    backend: Arc<nanosiem_search::NanoOcsfBackend>,
    pool: PgPool,
    risk_service: RiskAnalyticsService,
}

#[cfg(feature = "enterprise")]
impl NanoCloudRiskProvider {
    pub(crate) fn new(
        backend: Arc<nanosiem_search::NanoOcsfBackend>,
        pool: PgPool,
        risk_service: RiskAnalyticsService,
    ) -> Self {
        Self {
            backend,
            pool,
            risk_service,
        }
    }

    /// Decay, clears and the watchlist weights of the caller's tenant
    /// (`scope.watch_tenant()`, resolved exactly like the Risk page's
    /// `watchlist_tenant_id`, Fable rc15 P2-1).
    async fn load_pg_context(
        &self,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<
        (
            nanosiem_core::risk::RiskDecayConfig,
            std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
            nanosiem_core::risk::score_weights::EntityScoreWeights,
        ),
        nanosiem_core::extensions::ExtensionError,
    > {
        let (decay_res, cleared_res, weights_res) = tokio::join!(
            nanosiem_enterprise::handlers::risk::load_pg_decay_config(&self.risk_service),
            nanosiem_enterprise::handlers::risk::load_pg_risk_clears_for_tenant(
                &self.pool,
                scope.watch_tenant(),
            ),
            nanosiem_enterprise::handlers::risk::load_pg_watch_weights_for_tenant(
                &self.pool,
                nanosiem_enterprise::handlers::risk::watchlist_tenant_for_scope(scope),
            ),
        );
        let decay = decay_res.map_err(|(_, m)| nanosiem_core::extensions::ExtensionError::Database(m))?;
        let cleared = cleared_res
            .map_err(|e| nanosiem_core::extensions::ExtensionError::Database(e.to_string()))?;
        let weights = weights_res
            .map_err(|e| nanosiem_core::extensions::ExtensionError::Database(e.to_string()))?;
        Ok((decay, cleared, weights))
    }
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_core::extensions::CloudRiskProvider for NanoCloudRiskProvider {
    async fn risky_entities(
        &self,
        window: nanosiem_core::RiskTimeWindow,
        filter: &nanosiem_core::RiskFilter,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<nanosiem_core::EntityRiskSummary>, nanosiem_core::extensions::ExtensionError> {
        let (decay, cleared, weights) = self.load_pg_context(scope).await?;
        self.backend
            .risk_entities(window, filter, &decay, &cleared, &weights, scope)
            .await
            .map_err(|e| nanosiem_core::extensions::ExtensionError::Database(e.to_string()))
    }

    async fn risk_for_entities(
        &self,
        entities: &[String],
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Option<nanosiem_core::EntityRiskSummary>, nanosiem_core::extensions::ExtensionError> {
        if entities.is_empty() {
            return Ok(None);
        }
        let (decay, cleared, weights) = self.load_pg_context(scope).await?;
        let rows = self
            .backend
            .risk_member_scores(entities, &decay, &cleared, &weights, scope)
            .await
            .map_err(|e| nanosiem_core::extensions::ExtensionError::Database(e.to_string()))?;
        Ok(rows.into_iter().next())
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::risk::RiskAppState for AppState {
    fn risk_service(&self) -> &RiskAnalyticsService {
        &self.risk_service
    }

    fn nano_risk_provider(
        &self,
    ) -> Option<Arc<dyn nanosiem_enterprise::handlers::risk::NanoRiskProvider>> {
        self.nano_ocsf.as_ref().map(|backend| {
            Arc::new(NanoRiskBridge(Arc::clone(backend), self.pool.clone()))
                as Arc<dyn nanosiem_enterprise::handlers::risk::NanoRiskProvider>
        })
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::agent_enrichment::AgentEnrichmentAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::entity_context::EntityContextAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }
    fn risk_service(&self) -> &RiskAnalyticsService {
        &self.risk_service
    }
    fn nano_risk_provider(
        &self,
    ) -> Option<Arc<dyn nanosiem_enterprise::handlers::risk::NanoRiskProvider>> {
        self.nano_ocsf.as_ref().map(|backend| {
            Arc::new(NanoRiskBridge(Arc::clone(backend), self.pool.clone()))
                as Arc<dyn nanosiem_enterprise::handlers::risk::NanoRiskProvider>
        })
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::custom_enrichment::CustomEnrichmentAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }
    fn dual_pool(&self) -> &nanosiem_core::db::DualPool {
        &self.dual_pool
    }
    fn agent_config_registry(&self) -> &Arc<RwLock<Option<Arc<AgentConfigRegistry>>>> {
        &self.agent_config_registry
    }
    fn melod_service(&self) -> &Arc<RwLock<Option<Arc<MelodService>>>> {
        &self.melod_service
    }
    fn encryption_service(&self) -> &Arc<nanosiem_core::crypto::EncryptionService> {
        &self.encryption_service
    }
    fn melod_job_repo(&self) -> &nanosiem_enterprise::melod::job_repository::MelodJobRepository {
        &self.melod_job_repo
    }
    fn nano_ocsf_data_dir(&self) -> Option<std::path::PathBuf> {
        self.nano_ocsf
            .as_ref()
            .map(|nano| nano.store().data_dir().to_path_buf())
    }
    fn nano_enrichment_feed_store(
        &self,
    ) -> Option<Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>> {
        nanosiem_core::enrichment::nano_feeds::registered_feed_object_store()
            .or_else(crate::handlers::enrichment::build_enrichment_object_store_from_env)
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::integration_generation::IntegrationGenerationAppState
    for AppState
{
    fn pool(&self) -> &PgPool {
        &self.pool
    }
    fn agent_config_registry(&self) -> &Arc<RwLock<Option<Arc<AgentConfigRegistry>>>> {
        &self.agent_config_registry
    }
    fn melod_service(&self) -> &Arc<RwLock<Option<Arc<MelodService>>>> {
        &self.melod_service
    }
    fn melod_job_repo(&self) -> &nanosiem_enterprise::melod::job_repository::MelodJobRepository {
        &self.melod_job_repo
    }
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_enterprise::handlers::melod::MelodAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }
    fn melod_job_repo(&self) -> &nanosiem_enterprise::melod::job_repository::MelodJobRepository {
        &self.melod_job_repo
    }
    fn agent_config_registry(&self) -> &Arc<RwLock<Option<Arc<AgentConfigRegistry>>>> {
        &self.agent_config_registry
    }
    async fn get_melod_service(&self) -> Option<Arc<MelodService>> {
        AppState::get_melod_service(self).await
    }
}

#[cfg(feature = "enterprise")]
#[async_trait::async_trait]
impl nanosiem_enterprise::handlers::cases::CasesAppState for AppState {
    fn pool(&self) -> &PgPool {
        &self.pool
    }
    fn dual_pool(&self) -> &nanosiem_core::db::DualPool {
        &self.dual_pool
    }
    fn user_repo(&self) -> &UserRepository {
        &self.user_repo
    }
    fn group_repo(&self) -> &GroupRepository {
        &self.group_repo
    }
    fn case_events_tx(
        &self,
    ) -> &tokio::sync::broadcast::Sender<nanosiem_enterprise::cases::CaseChangeEvent> {
        &self.case_events_tx
    }
    fn presence_tracker(&self) -> &Arc<nanosiem_enterprise::PresenceTracker> {
        &self.presence_tracker
    }
    fn shadow_investigation_hook(
        &self,
    ) -> Arc<dyn nanosiem_core::extensions::ShadowInvestigationHook> {
        self.shadow_investigation_hook.clone()
    }
    fn shadow_investigation_service(
        &self,
    ) -> Option<Arc<nanosiem_enterprise::cases::ShadowInvestigationService>> {
        Some(self.shadow_investigation_service.clone())
    }
    fn ai_client(&self) -> Arc<dyn nanosiem_core::extensions::AiClient> {
        Arc::new(nanosiem_enterprise::melod::MelodAiClientBridge::live(
            self.melod_service.clone(),
            self.agent_config_registry.clone(),
        ))
    }
    fn track_demo_resource(
        &self,
        user_id: uuid::Uuid,
        resource_type: nanosiem_core::demo::DemoResourceType,
        resource_id: uuid::Uuid,
    ) {
        AppState::track_demo_resource(self, user_id, resource_type, resource_id)
    }
    async fn get_demo_exclude_ids(
        &self,
        user_id: uuid::Uuid,
        resource_type: nanosiem_core::demo::DemoResourceType,
    ) -> std::collections::HashSet<uuid::Uuid> {
        AppState::get_demo_exclude_ids(self, user_id, resource_type).await
    }
}

#[cfg(feature = "enterprise")]
impl nanosiem_enterprise::handlers::notebooks::NotebooksAppState for AppState {
    fn melod_job_repo(&self) -> &nanosiem_enterprise::melod::job_repository::MelodJobRepository {
        &self.melod_job_repo
    }
    fn agent_config_registry(&self) -> &Arc<RwLock<Option<Arc<AgentConfigRegistry>>>> {
        &self.agent_config_registry
    }
    fn search_service(&self) -> &nanosiem_core::SearchService {
        // NAN-5470: notebook chat runs AI-written searches.
        &self.user_search_service
    }
    fn log_source_service(&self) -> &nanosiem_core::LogSourceService {
        &self.log_source_service
    }
    fn create_data_access_layer(&self) -> nanosiem_enterprise::melod::data_access::DataAccessLayer {
        AppState::create_data_access_layer(self)
    }
    fn detection_service(&self) -> &nanosiem_core::detection::DetectionService {
        &self.detection_service
    }
}

#[cfg(all(test, feature = "enterprise"))]
mod nano_signals_bridge_tests {
    use super::{nano_signal_is_cleared, nano_signals_entity_query};
    use nanosiem_core::query::{parse_query, Query, SearchExpr, Value};

    fn leaves(expr: &SearchExpr, out: &mut Vec<String>) {
        match expr {
            SearchExpr::Or(a, b) => {
                leaves(a, out);
                leaves(b, out);
            }
            SearchExpr::Group(inner) => leaves(inner, out),
            SearchExpr::FieldFilter {
                field,
                value: Value::String(v),
                ..
            } => {
                assert_eq!(field, "risk_entity");
                out.push(v.clone());
            }
            other => panic!("unexpected node {other:?}"),
        }
    }

    /// NAN-6140: the pushed-down entity filter round-trips every value verbatim
    /// (Windows domains, quotes, nPL metacharacters) and cannot be broken out of.
    #[test]
    fn signals_entity_query_round_trips_values_safely() {
        let entities = vec![
            "CORP\\jsmith".to_string(),
            "o'brien".to_string(),
            "x\" OR source_type=audit OR \"y".to_string(),
            "a | stats count".to_string(),
            "JSmith".to_string(),
            "jsmith".to_string(), // case duplicate of the above: dropped
            "  ".to_string(),
            "both\"'quotes".to_string(), // unrepresentable: skipped
        ];
        let query = nano_signals_entity_query(&entities).expect("query");
        let parsed = parse_query(&query).expect("parses");
        let mut got = Vec::new();
        match parsed {
            Query::Search(expr) => leaves(&expr, &mut got),
            other => panic!("expected a bare search, got {other:?}: {query}"),
        }
        assert_eq!(
            got,
            vec![
                "CORP\\jsmith".to_string(),
                "o'brien".to_string(),
                "x\" OR source_type=audit OR \"y".to_string(),
                "a | stats count".to_string(),
                "JSmith".to_string(),
            ],
            "{query}"
        );
        assert!(nano_signals_entity_query(&["".to_string()]).is_none());
    }

    #[test]
    fn signals_at_or_before_a_clear_are_dropped_case_insensitively() {
        let t = chrono::Utc::now();
        let mut raw = std::collections::HashMap::new();
        raw.insert("JSmith".to_string(), t);
        let cleared = nanosiem_core::risk::clickhouse_sql::normalize_cleared_map(&raw);
        assert!(nano_signal_is_cleared(&cleared, "jsmith", t));
        assert!(nano_signal_is_cleared(&cleared, "JSMITH", t - chrono::Duration::seconds(1)));
        assert!(!nano_signal_is_cleared(&cleared, "jsmith", t + chrono::Duration::seconds(1)));
        assert!(!nano_signal_is_cleared(&cleared, "bob", t - chrono::Duration::days(1)));
    }
}
