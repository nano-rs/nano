// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoSIEM Search Service binary
//!
//! Requirements: 1.3, 3.1, 3.2, 3.3

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Configure prompt jemalloc dirty/muzzy page decay and cap arena count (`narenas:8`) so wide
/// interactive/long-haul `nano/spool` scans return freed Rust pages to the OS promptly instead of
/// hoarding idle per-vCPU arenas.
#[cfg(target_os = "linux")]
#[used]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8; 73] =
    b"dirty_decay_ms:2000,muzzy_decay_ms:2000,background_thread:true,narenas:8\0";

#[cfg(target_os = "macos")]
#[used]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8; 50] =
    b"dirty_decay_ms:2000,muzzy_decay_ms:2000,narenas:8\0";

use anyhow::Result;
use nanosiem_core::auth::{
    repository::ApiKeyRepository, ApiKeyService, PermissionResolver, SourceScopeResolver,
    TokenConfig, TokenService,
};
use nanosiem_core::db::repository::RateLimitRepository;
use nanosiem_core::db::ClickHouseMigrator;
use nanosiem_core::leader::lock_ids;
use nanosiem_core::{DualPool, DualPoolConfig, LeaderElection};
use std::net::SocketAddr;

use nanosiem_search::{
    create_router, AuthState, SearchConfig, SearchMetrics, SearchRuntimeConfig, SearchState,
};

fn main() -> Result<()> {
    nano_spool::install_rjem_allocator_hooks!();
    // NAN-5214: before anything can negotiate TLS with PostgreSQL.
    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    // NAN-4917 + NAN-5995: build an explicit bounded Tokio runtime so worker +
    // blocking pools preserve the 8 MiB AST stack while keeping idle threads < 64
    // and avoiding Tokio's default 512-thread blocking cap / macOS malloc arena bloat.
    let runtime_config = SearchRuntimeConfig::from_env();
    runtime_config
        .build_runtime()?
        .block_on(async_main(runtime_config))
}

async fn async_main(runtime_config: SearchRuntimeConfig) -> Result<()> {
    let _tracing_guard = nanosiem_core::telemetry::init_tracing("nanosiem-search");
    // NAN-6097: zero-new-crate opt-in Sentry Envelope v7 telemetry (no-op unless SENTRY_DSN is set).
    let _sentry_guard = nanosiem_core::sentry_telemetry::init_from_env("nanosiem-search");
    nano_budget::RuntimeResourceBudget::detect().log_resolved("nanosiem-search");

    tracing::info!(
        worker_threads = runtime_config.worker_threads,
        max_blocking_threads = runtime_config.max_blocking_threads,
        blocking_keep_alive_secs = runtime_config.thread_keep_alive_secs,
        ocsf_io_pool_threads = nano_spool::storage::reader::configured_io_pool_threads(),
        ocsf_query_cpu_threads = nano_spool::query::configured_query_cpu_threads(),
        ocsf_duckdb_pool_max = nano_spool::query::max_pooled_duckdb_conns(),
        "Starting NanoSIEM Search Service with bounded thread pools"
    );

    // Load configuration from CLI args (`--role all|search|agentlane`) and environment
    let config = SearchConfig::from_args_and_env(std::env::args())
        .map_err(|e| anyhow::anyhow!("Invalid search configuration: {e}"))?;
    let auth_enabled = std::env::var("AUTH_ENABLED")
        .map(|v| v.to_lowercase() != "false" && v != "0")
        .unwrap_or(true);
    tracing::info!(
        port = config.port,
        role = config.role.as_str(),
        nano_ocsf_mode = config.nano_ocsf_data_dir.is_some(),
        nano_ocsf_standalone = config.nano_ocsf_standalone,
        auth_enabled,
        "Configuration loaded"
    );

    let mut nano_backend_for_shutdown: Option<std::sync::Arc<nanosiem_search::NanoOcsfBackend>> =
        None;
    let (dual_pool, mut state, skip_ch_boot_tasks, allow_leader_election) =
        if let Some(ref data_dir) = config.nano_ocsf_data_dir {
            let nano_backend = std::sync::Arc::new(
                nanosiem_search::NanoOcsfBackend::open(data_dir).map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to open nano-ocsf data dir '{}': {}",
                        data_dir.display(),
                        e
                    )
                })?,
            );
            // NAN-6092: ensure startup orphan spill cleanup + 250ms WorkloadMonitor sampler active.
            let orphan_sweep = nano_backend.scratch_quota().sweep_orphans();
            nano_backend.workload_monitor().start_sampler();
            tracing::info!(
                pressure = nano_backend.workload_monitor().pressure_state().as_str(),
                scratch_root = %nano_backend.scratch_quota().root().display(),
                scratch_quota_bytes = nano_backend.scratch_quota().max_total_bytes(),
                orphans_removed = orphan_sweep.removed_dirs,
                max_live_jobs_per_owner = nano_backend.background_jobs().max_live_per_owner(),
                max_open_readers = nano_backend.multi_vm_cached_reader_capacity(),
                "NanoOcsf workload monitor, scratch quota manager, and lake-grade background jobs initialized"
            );
            nano_backend_for_shutdown = Some(std::sync::Arc::clone(&nano_backend));

            if config.nano_ocsf_standalone && !auth_enabled {
                tracing::info!(
                    data_dir = %data_dir.display(),
                    "Booting in standalone nano-ocsf mode (ZERO ClickHouse, ZERO PostgreSQL)"
                );
                let pg_url = std::env::var("DATABASE_URL")
                    .unwrap_or_else(|_| "postgres://unused@127.0.0.1:1/nanosiem".to_string());
                let dual_pool = DualPool::new_lazy_standalone(&pg_url).map_err(|e| {
                    anyhow::anyhow!("Failed to create standalone lazy pool: {}", e)
                })?;
                tracing::warn!("Authentication DISABLED - all requests will be allowed");
                let auth_state = AuthState::disabled();
                let state =
                    SearchState::new_standalone(dual_pool.clone(), auth_state, nano_backend).await;
                (dual_pool, state, true, false)
            } else {
                tracing::info!(
                    data_dir = %data_dir.display(),
                    "Booting in nano-ocsf mode (PostgreSQL connected, ZERO ClickHouse)"
                );
                let mut dual_pool_config =
                    DualPoolConfig::from_env_with_clickhouse_url("http://127.0.0.1:1".to_string())
                        .map_err(|e| anyhow::anyhow!("Failed to load database config: {}", e))?;
                apply_budget_pg_pool_default(&mut dual_pool_config);
                let dual_pool = DualPool::new_without_clickhouse(&dual_pool_config)
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to connect to PostgreSQL: {}", e))?;
                verify_postgres_schema(&dual_pool).await?;
                let auth_state = build_auth_state(&dual_pool, auth_enabled).await;
                let state =
                    SearchState::new_nano_ocsf(dual_pool.clone(), auth_state, nano_backend, false)
                        .await;
                (dual_pool, state, true, true)
            }
        } else {
            // Initialize DualPool (ClickHouse + PostgreSQL)
            tracing::info!("Connecting to databases...");
            let mut dual_pool_config = DualPoolConfig::from_env()
                .map_err(|e| anyhow::anyhow!("Failed to load database config: {}", e))?;
            apply_budget_pg_pool_default(&mut dual_pool_config);

            let mut dual_pool = DualPool::new(&dual_pool_config)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to connect to databases: {}", e))?;

            verify_postgres_schema(&dual_pool).await?;

            // Verify ClickHouse schema is up-to-date. The pre-deploy migrator
            // (NAN-607) is responsible for applying migrations — this is the
            // safety net that refuses to serve queries against a stale schema
            // (e.g., a deploy that bypassed the K8s pre-deploy Job or compose
            // `clickhouse-migrate` service).
            {
                let (admin_client, _) = dual_pool_config.create_admin_clickhouse_client();
                let migrator = ClickHouseMigrator::new(
                    admin_client,
                    dual_pool_config.clickhouse_database.clone(),
                );
                let migrations_path = std::path::Path::new("./clickhouse");
                // NAN-5271: an unset profile now means OCSF; never serve it against a
                // UDM install (search would query an absent `ocsf_logs`).
                if let Err(error) = migrator
                    .refuse_unset_profile_on_udm_install(
                        &std::env::var(nanosiem_core::schema::SCHEMA_PROFILE_ENV)
                            .unwrap_or_default(),
                    )
                    .await
                {
                    tracing::error!("Refusing to start: {error}");
                    return Err(anyhow::anyhow!("Refusing to start: {error}"));
                }
                migrator
                    .check_schema_up_to_date(migrations_path)
                    .await
                    .map_err(|e| anyhow::anyhow!("Refusing to start: {}", e))?;
                tracing::info!("ClickHouse schema version OK");
            }

            // Re-detect cluster state — DualPool::new() may have run before the init-db job
            // created distributed tables. The init container waits for the DB to exist, so
            // by now logs_distributed should be present in clustered deployments.
            dual_pool
                .refresh_cluster_state(&dual_pool_config.clickhouse_database)
                .await;

            // NAN-5484: every query nano-search runs is user-facing (searches, the
            // stream endpoint, field stats, background search jobs), so the whole
            // service runs as the interactive search identity (`nanosiem_search`: own
            // profile limits, hourly quota and query_log user). Compose and Helm
            // already set this service's CLICKHOUSE_USER to it; a launcher that keeps
            // CLICKHOUSE_USER=nanosiem and passes CLICKHOUSE_SEARCH_PASSWORD (the native
            // local stack, start-microservices-dev.sh) used to leave every search on
            // the app's uncapped identity while the boot log named nanosiem_search.
            let dual_pool = nanosiem_search::search_identity_pool(dual_pool);

            tracing::info!("Database connections established");

            let auth_state = build_auth_state(&dual_pool, auth_enabled).await;
            let state = SearchState::new(dual_pool.clone(), auth_state).await;
            (dual_pool, state, false, true)
        };

    // NAN-4915: background search job workers. On by default; an operator can
    // run a serve-only replica with SEARCH_JOB_WORKERS_ENABLED=false (jobs are
    // then executed by the other replicas — every replica can still submit,
    // attach, page and cancel). Skipped in nano-ocsf mode (no ClickHouse result store).
    let job_workers_enabled = !skip_ch_boot_tasks
        && config.role.serves_search()
        && std::env::var("SEARCH_JOB_WORKERS_ENABLED")
            .map(|v| v.to_lowercase() != "false" && v != "0")
            .unwrap_or(true);
    let _job_worker_handles = if job_workers_enabled {
        state.background_jobs.start()
    } else {
        tracing::info!("Background search job workers disabled");
        Vec::new()
    };

    // NAN-1582: when lookup row data lives in ClickHouse (the default), don't
    // serve `| lookup` / `inputlookup` / `ioc in lookup()` reads until the
    // one-time PG→CH backfill has finished — otherwise we'd read a partially
    // migrated `lookup_rows`. The search service never RUNS the backfill (single
    // runner via the PG sentinel, owned by the api/jobs pod); it only WAITS for
    // the claim to be released. Bounded so a stuck claim can't hang boot forever.
    if !skip_ch_boot_tasks
        && matches!(
            nanosiem_core::lookup::LookupStorageBackend::from_env(),
            nanosiem_core::lookup::LookupStorageBackend::ClickHouse
        )
        && nanosiem_core::lookup::is_backfill_in_progress(dual_pool.postgres()).await
    {
        const BACKFILL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
        const BACKFILL_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
        tracing::info!(
            "Lookup backfill in progress — waiting up to {}s before serving CH lookup reads...",
            BACKFILL_WAIT_TIMEOUT.as_secs()
        );
        let deadline = std::time::Instant::now() + BACKFILL_WAIT_TIMEOUT;
        loop {
            tokio::time::sleep(BACKFILL_POLL_INTERVAL).await;
            if !nanosiem_core::lookup::is_backfill_in_progress(dual_pool.postgres()).await {
                tracing::info!("Lookup backfill complete; proceeding to serve.");
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(anyhow::anyhow!(
                    "Lookup backfill did not complete within {}s; refusing to serve stale ClickHouse lookup data",
                    BACKFILL_WAIT_TIMEOUT.as_secs()
                ));
            }
            tracing::info!("Still waiting for lookup backfill to complete...");
        }
    }

    // Leader election for active/standby (gates readiness probe)
    // Default to false (active/active mode). Set to true for legacy active/standby.
    let leader_election_enabled = allow_leader_election
        && std::env::var("SEARCH_LEADER_ELECTION_ENABLED")
            .map(|v| v.to_lowercase() != "false" && v != "0")
            .unwrap_or(false);
    let election_shutdown = nanosiem_core::shutdown::ShutdownToken::new();
    let mut election_handle = None;

    if leader_election_enabled {
        tracing::info!("Search leader election enabled — starting advisory lock election");
        let election = LeaderElection::new(dual_pool.postgres().clone(), lock_ids::SEARCH_ACTIVE);
        let (rx, handle) = election.start(election_shutdown.clone());
        state.set_leader_rx(rx);
        election_handle = Some(handle);
    } else {
        tracing::warn!("Search leader election disabled (SEARCH_LEADER_ELECTION_ENABLED=false) — always serving traffic");
    }

    // Initialize metrics
    let (search_metrics, prometheus_layer) = SearchMetrics::new();

    // Create router
    let app = create_router(state, search_metrics, prometheus_layer, &config);

    // Start server with ConnectInfo support for capturing client IP addresses
    let bind_address = format!("0.0.0.0:{}", config.port);
    tracing::info!("Starting server on {}", bind_address);

    let listener = tokio::net::TcpListener::bind(&bind_address).await?;
    let make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let wait_for_shutdown = async {
        match nanosiem_core::shutdown::wait_for_shutdown_signal().await {
            Ok(signal) => tracing::info!(%signal, "Shutdown signal received"),
            Err(error) => tracing::error!(%error, "Shutdown signal handler failed"),
        }
    };
    let server_shutdown = nanosiem_core::shutdown::ShutdownToken::new();
    let graceful_shutdown = server_shutdown.clone();
    // Periodically purge unused jemalloc dirty/muzzy pages once search load drains to zero
    // in-flight queries (critical on macOS without `background_thread:true` and helpful after
    // large query spikes on Linux without causing page-fault churn under active load).
    let jemalloc_purge_task = nano_backend_for_shutdown.as_ref().map(|nano| {
        let monitor = nano.workload_monitor().clone();
        let shutdown = server_shutdown.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_purged_completed: u64 = 0;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => {
                        let cur_completed = monitor.total_completed_queries();
                        if monitor.active_inflight_queries() == 0
                            && cur_completed != last_purged_completed
                        {
                            let _ = nano_spool::sizing::purge_jemalloc_unused_pages();
                            last_purged_completed = cur_completed;
                        }
                    }
                }
            }
        })
    });
    let server = axum::serve(listener, make_service).with_graceful_shutdown(async move {
        graceful_shutdown.cancelled().await;
    });
    let cleanup = async move {
        if let Some(handle) = jemalloc_purge_task {
            let _ = handle.await;
        }
        if let Some(nano) = nano_backend_for_shutdown {
            nano.workload_monitor().stop_sampler();
            nano.background_jobs().stop_reaper();
        }
        election_shutdown.cancel();
        if let Some(handle) = election_handle {
            match handle.await {
                Ok(()) => {}
                Err(error) if error.is_cancelled() => {}
                Err(error) => tracing::warn!(?error, "Search leader election task failed"),
            }
        }
    };
    nanosiem_core::shutdown::run_server_with_shutdown(
        server,
        server_shutdown,
        wait_for_shutdown,
        cleanup,
    )
    .await?;

    Ok(())
}

fn apply_budget_pg_pool_default(config: &mut DualPoolConfig) {
    let explicit_pg_max = std::env::var("PG_MAX_CONNECTIONS")
        .ok()
        .filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&n| n > 0);
    if explicit_pg_max.is_none() {
        config.pg_max_connections = nano_budget::RuntimeResourceBudget::detect()
            .pg_pool_max_connections();
    }
}

async fn verify_postgres_schema(dual_pool: &DualPool) -> Result<()> {
    if let Err(error) =
        nanosiem_core::db::ensure_postgres_schema_is_current(dual_pool.postgres()).await
    {
        tracing::error!(%error, "Refusing to start: PostgreSQL schema is behind");
        return Err(anyhow::anyhow!(error));
    }
    #[cfg(feature = "enterprise")]
    {
        let overlay_migrator = sqlx::migrate!("../migrations/postgres-enterprise");
        if let Err(error) = nanosiem_core::db::ensure_migrator_is_current(
            dual_pool.postgres(),
            &overlay_migrator,
            "enterprise overlay",
        )
        .await
        {
            tracing::error!(%error, "Refusing to start: PostgreSQL schema is behind");
            return Err(anyhow::anyhow!(error));
        }
    }
    tracing::info!("PostgreSQL schema version OK");
    Ok(())
}

async fn build_auth_state(dual_pool: &DualPool, auth_enabled: bool) -> AuthState {
    if !auth_enabled {
        tracing::warn!("Authentication DISABLED - all requests will be allowed");
        return AuthState::disabled();
    }

    tracing::info!("Authentication enabled");

    let token_config = TokenConfig::default();
    let token_service = TokenService::new(token_config);

    if let Ok(redis_url) = std::env::var("REDIS_URL") {
        if !redis_url.is_empty() {
            match nanosiem_core::auth::token::redis_denylist_from_url(&redis_url).await {
                Ok(denylist) => {
                    token_service.set_redis(denylist);
                    tracing::info!(
                        "JWT JTI denylist initialized with Redis (cross-pod revocation enabled)"
                    );
                }
                Err(e) if token_service.revocation_fail_closed() => {
                    tracing::warn!(
                        error = %e,
                        "JWT JTI denylist unreachable at boot; retrying in the background (fail closed)"
                    );
                    nanosiem_core::auth::token::spawn_denylist_connect_retry(
                        redis_url.clone(),
                        vec![token_service.denylist_slot()],
                    );
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    "failed to initialize Redis JTI denylist; falling back to per-pod denylist"
                ),
            }
        }
    } else {
        tracing::info!(
            "REDIS_URL not set — JWT JTI denylist is per-pod (cross-pod logout revocation disabled)"
        );
    }

    nanosiem_core::auth::token::spawn_revocation_sync(
        dual_pool.postgres().clone(),
        token_service.revoked_jtis_handle(),
    );

    let api_key_repo = ApiKeyRepository::new(dual_pool.postgres().clone());
    let rate_limit_repo = RateLimitRepository::new(dual_pool.postgres().clone());
    let api_key_service = ApiKeyService::new(api_key_repo, rate_limit_repo)
        .with_permission_resolver(PermissionResolver::new(dual_pool.postgres().clone()));

    let permission_resolver = PermissionResolver::new(dual_pool.postgres().clone());
    let source_scope_resolver = SourceScopeResolver::new(dual_pool.postgres().clone());
    let user_status_resolver =
        nanosiem_core::auth::UserStatusResolver::new(dual_pool.postgres().clone());
    let agentlane_gate = std::sync::Arc::new(nanosiem_search::agentlane_gate::PgAgentLaneGate::new(
        dual_pool.postgres().clone(),
    ));
    let mssp_session_verifier =
        nanosiem_core::auth::PgMsspSessionVerifier::from_env(dual_pool.postgres().clone())
            .map(|v| std::sync::Arc::new(v) as std::sync::Arc<dyn nanosiem_core::auth::MsspSessionVerifier>);
    AuthState::new(token_service, Some(api_key_service), true)
        .with_permission_resolver(permission_resolver)
        .with_source_scope_resolver(source_scope_resolver)
        .with_user_status_resolver(user_status_resolver)
        .with_agentlane_gate(agentlane_gate)
        // Mythos f010: API keys / Agent Lane tokens run in their owner's tenant.
        .with_owner_tenant_claims(std::sync::Arc::new(
            nanosiem_search::middleware::PgOwnerTenantClaims::new(dual_pool.postgres().clone()),
        ))
        // Opt-in MSSP enclave session + kill-switch verifier (None when dormant).
        .with_mssp_session_verifier(mssp_session_verifier)
}
