// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoSIEM REST API Server
//!
//! Pure HTTP request handling. Background jobs (detection scheduling, signal
//! processing, enrichment sync, tuning, cleanup) run in the separate
//! nanosiem-jobs binary.

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Configure prompt jemalloc dirty/muzzy page decay and cap arena count (`narenas:8`) so embedded
/// `nano/spool` scans and API bursts return freed Rust pages to the OS promptly instead of
/// retaining idle per-vCPU arenas inside the cgroup.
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
use nanosiem_api::{create_router, ApiConfig, AppMetrics, AppState};
#[cfg(feature = "enterprise")]
use nanosiem_core::license::checker::LicenseCheckerConfig;
#[cfg(feature = "enterprise")]
use nanosiem_core::LicenseChecker;
use std::net::SocketAddr;

fn main() -> Result<()> {
    // NAN-6186: the nano-connector VRL worker for pre-save connector feed tests
    // (`POST /api/connector-feeds/test`). Dispatched before crypto providers,
    // tracing, configuration, pools, or the server exist so the sandboxed worker
    // stays single-threaded and well within its Linux rlimits/seccomp envelope.
    if std::env::args().nth(1).as_deref() == Some("vrl-worker") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        return nano_connector::vrl_exec::worker_main(&rest)
            .map_err(|error| anyhow::anyhow!("{error}"));
    }
    // NAN-5214: before anything can negotiate TLS with PostgreSQL.
    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    // NAN-5771: report the compiled content trust composition and exit.
    if std::env::args().nth(1).as_deref()
        == Some(nanosiem_core::content_bundle::contract::PRINT_TRUST_ARGUMENT)
    {
        println!("{}", nanosiem_core::content_bundle::contract::trust_label());
        return Ok(());
    }
    // NAN-4919: the Nano Pipe preview worker. It must run before tracing,
    // configuration, pools or the server exist, with nothing inherited.
    if std::env::args().nth(1).as_deref()
        == Some(nanosiem_parsers::parsers::pipe::sandbox::WORKER_ARGUMENT)
    {
        return nanosiem_parsers::parsers::pipe::sandbox::worker_main()
            .map_err(|error| anyhow::anyhow!("{error}"));
    }
    // NAN-5234: the parser-test worker (tenant VRL over sample events). Same
    // rule: dispatched before anything else exists.
    if std::env::args().nth(1).as_deref()
        == Some(nanosiem_parsers::parsers::test_sandbox::WORKER_ARGUMENT)
    {
        return nanosiem_parsers::parsers::test_sandbox::worker_main()
            .map_err(|error| anyhow::anyhow!("{error}"));
    }
    // Parser tests in this process run in workers of this executable.
    nanosiem_parsers::parsers::test_sandbox::register_current_executable();
    // NAN-6314: the same for submitted parser.yaml VRL that Parser Forge verifies.
    ocsf_forge::vrl_sandbox::run_worker_if_requested();
    // NAN-4919: the Vector tap relay sidecar (the only client of Vector's
    // loopback API). No database, no server state.
    if std::env::args().nth(1).as_deref() == Some(nanosiem_api::pipe_tap_relay::RELAY_ARGUMENT) {
        return nanosiem_api::pipe_tap_relay::relay_main();
    }
    // NAN-5880: the Agent Lane gate sidecar (ClickHouse's network namespace).
    // No database, no server state; it runs its own runtime.
    #[cfg(feature = "enterprise")]
    if std::env::args().nth(1).as_deref() == Some(nanosiem_enterprise::agentlane::gate::GATE_ARGUMENT) {
        return nanosiem_enterprise::agentlane::gate::gate_main();
    }
    // An open-core build has no gate: refuse the argument (non-zero exit)
    // instead of silently booting the full API inside the ClickHouse pod.
    #[cfg(not(feature = "enterprise"))]
    if let Some(error) = enterprise_only_argument(std::env::args().nth(1).as_deref()) {
        return Err(error);
    }
    // Scale default PG_MAX_CONNECTIONS via `nano-budget` when unset / `"auto"` BEFORE spawning
    // Tokio worker threads (strictly single-threaded!) so `DualPoolConfig::from_env()` honors
    // dynamic sizing while preserving any explicit operator override.
    let pg_max_is_auto = std::env::var("PG_MAX_CONNECTIONS")
        .ok()
        .map(|s| nano_budget::is_auto_or_empty(&s))
        .unwrap_or(true);
    if pg_max_is_auto {
        let budget_pg = nano_budget::RuntimeResourceBudget::detect().pg_pool_max_connections();
        // SAFETY: strictly single-threaded main() before Tokio runtime or any background thread starts.
        #[allow(unused_unsafe)]
        unsafe {
            std::env::set_var("PG_MAX_CONNECTIONS", budget_pg.to_string());
        }
    }
    // NAN-4917 + cgroup-bounded Tokio runtime: preserve the 8 MiB AST stack while
    // bounding worker + blocking thread pools to container CPU/RAM instead of
    // Tokio's default 512 blocking threads.
    build_bounded_tokio_runtime()?.block_on(async_main())
}

fn resolve_tokio_runtime_limits<F>(
    lookup: F,
    cpus: usize,
    mem_mib: u64,
) -> (usize, usize)
where
    F: Fn(&str) -> Option<String>,
{
    let parse_pos = |key: &str| -> Option<usize> {
        lookup(key)
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
    };
    let budget = nano_budget::RuntimeResourceBudget::for_testing(
        mem_mib.saturating_mul(nano_budget::MIB),
        cpus.max(1),
    );
    let default_workers = if mem_mib <= 5_120 {
        budget.search_worker_threads().min(4)
    } else {
        budget.search_worker_threads()
    };
    let worker_threads = parse_pos("NANO_API_WORKER_THREADS")
        .or_else(|| parse_pos("TOKIO_WORKER_THREADS"))
        .map(|n| n.clamp(1, 64))
        .unwrap_or(default_workers);

    let default_blocking = if mem_mib <= 5_120 {
        32
    } else if mem_mib <= 20_480 {
        64
    } else {
        128
    };
    let max_blocking_threads = parse_pos("NANO_API_MAX_BLOCKING_THREADS")
        .map(|n| n.clamp(4, 256))
        .unwrap_or(default_blocking);

    (worker_threads, max_blocking_threads)
}

fn build_bounded_tokio_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    let (worker_threads, max_blocking_threads) = resolve_tokio_runtime_limits(
        |key| std::env::var(key).ok(),
        budget.effective_cpus,
        budget.memory_mib(),
    );
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .max_blocking_threads(max_blocking_threads)
        .thread_keep_alive(std::time::Duration::from_secs(10))
        .thread_stack_size(nanosiem_core::query::complexity::RUNTIME_THREAD_STACK_SIZE)
        .thread_name("nanosiem-api-worker")
        .build()
}

/// The Agent Lane gate sidecar argument (`nanosiem-enterprise`'s
/// `GATE_ARGUMENT`; a test of the enterprise build checks they agree).
const AGENTLANE_GATE_ARGUMENT: &str = "--agentlane-gate";

/// NAN-5880 (review P3): an error for a sidecar argument this build cannot
/// run (the Agent Lane gate is enterprise-only), so the process exits
/// non-zero with a plain message.
#[cfg_attr(feature = "enterprise", allow(dead_code))]
fn enterprise_only_argument(arg: Option<&str>) -> Option<anyhow::Error> {
    (arg == Some(AGENTLANE_GATE_ARGUMENT)).then(|| {
        anyhow::anyhow!(
            "{AGENTLANE_GATE_ARGUMENT}: the Agent Lane gate is part of nano Enterprise and this is an open-core build. \
             Use the Enterprise image for the ClickHouse gate sidecar, or remove the sidecar."
        )
    })
}

#[cfg(test)]
mod edition_argument_tests {
    use super::*;

    #[test]
    fn the_gate_argument_is_refused_with_a_plain_message() {
        let e = enterprise_only_argument(Some("--agentlane-gate")).expect("refused");
        assert!(e.to_string().contains("nano Enterprise"), "{e}");
        assert!(enterprise_only_argument(None).is_none());
        assert!(enterprise_only_argument(Some("--other")).is_none());
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn the_argument_matches_the_enterprise_gate() {
        assert_eq!(AGENTLANE_GATE_ARGUMENT, nanosiem_enterprise::agentlane::gate::GATE_ARGUMENT);
    }
}

async fn async_main() -> Result<()> {
    let _tracing_guard = nanosiem_core::telemetry::init_tracing("nanosiem-api");
    nanosiem_api_lib::headers::start_trusted_proxy_host_resolver();
    nano_budget::RuntimeResourceBudget::detect().log_resolved("nanosiem-api");

    tracing::info!("Starting NanoSIEM API server");
    // Security review 2026-11-08: surface insecure-but-accepted deployment
    // settings (public install token, config delivery on the install token).
    nanosiem_core::deployment_posture::log_posture_at_boot("nano-api");

    // Load configuration
    let config = ApiConfig::from_env();
    tracing::info!(
        "Configuration loaded: host={}, port={}",
        config.host,
        config.port
    );

    // Initialize with DualPool (ClickHouse + PostgreSQL). Both are required;
    // the historical PG-only fallback was removed in NAN-800. A schema-behind
    // error for either store is a hard boot failure. (NAN-607)
    let mut state = match AppState::try_with_dual_pool(config.clone()).await {
        Ok(state) => state,
        Err(nanosiem_core::db::DualPoolError::SchemaBehind(msg))
        | Err(nanosiem_core::db::DualPoolError::PostgresSchemaBehind(msg)) => {
            tracing::error!("Refusing to start: {}", msg);
            return Err(anyhow::anyhow!("{}", msg));
        }
        Err(e) => {
            tracing::error!("Refusing to start: DualPool initialization failed: {}", e);
            return Err(anyhow::anyhow!("DualPool initialization failed: {}", e));
        }
    };

    // Establish one explicit admission authority before any licensed route or
    // worker starts. A partial online tuple and a never-checked fresh install
    // fail closed; no configuration falls through to C05/legacy authority.
    #[cfg(feature = "enterprise")]
    let license_boot = initialize_license_admission(&state).await;

    // Initialize demo service if DEPLOYMENT_MODE=demo
    if let Err(e) = state.init_demo_if_enabled().await {
        tracing::warn!(
            "Failed to initialize demo service: {}. Demo mode disabled.",
            e
        );
    }

    let nano_ocsf_mode = std::env::var("NANO_OCSF_DATA_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());

    if nano_ocsf_mode {
        tracing::info!("Running in nano-ocsf mode (PostgreSQL + stateless nano-ocsf, ZERO ClickHouse / ZERO Vector)");
    } else {
        tracing::info!("Running in dual-mode (ClickHouse + PostgreSQL)");
    }

    // NAN-4933: record this process's credential key ring (refuses to start
    // if a key id was reused for different material) and keep its ring
    // membership fresh so a key it writes with is never retired under it.
    state.register_credential_key_ring("api").await?;
    let credential_membership = state.start_credential_key_membership("api");
    state.add_task_handle(credential_membership).await;

    // === One-time PG→ClickHouse lookup row-data backfill (NAN-1581 Phase 2/3) ===
    // Only when LOOKUP_STORAGE_BACKEND=clickhouse: migrate every existing
    // Postgres `lookup_<name>` table's rows into the shared ClickHouse
    // `lookup_rows` table BEFORE the service serves lookup reads from CH (lookup
    // data has no upstream re-sync). Multi-pod-safe via a transactional claim in
    // `lookup_backfill_state`; per-table done-markers make it resumable; re-runs
    // are dedup-safe. The default (postgres) path skips this entirely.
    let lookup_backend = nanosiem_api::config::effective_lookup_storage_backend(
        state.nano_ocsf.is_some() || nanosiem_api::config::is_nano_ocsf_env_set(),
    );
    if matches!(
        lookup_backend,
        nanosiem_core::lookup::LookupStorageBackend::ClickHouse
    ) {
        tracing::info!("LOOKUP_STORAGE_BACKEND=clickhouse — running lookup backfill check...");
        match nanosiem_core::lookup::backfill_pg_to_clickhouse(
            state.pool.clone(),
            state.dual_pool.clickhouse().clone(),
        )
        .await
        {
            Ok(report) if report.ran => {
                let mismatches = report.mismatches().len();
                if mismatches > 0 {
                    tracing::error!(
                        "Lookup backfill completed with {} count mismatch(es); manual review required",
                        mismatches
                    );
                } else {
                    tracing::info!(
                        "Lookup backfill complete: {} table(s) processed",
                        report.tables.len()
                    );
                }
            }
            Ok(_) => {
                // This pod did NOT win the claim. Another pod may still be copying
                // the snapshot — if we boot straight into serving CH lookup reads
                // now, we'd serve an incomplete table. Wait for the global claim to
                // be released (backfill done) before proceeding to axum::serve.
                // Bounded so a stuck claim can't hang the pod forever; if it
                // elapses we fail readiness rather than serve stale data.
                const BACKFILL_POLL_INTERVAL: std::time::Duration =
                    std::time::Duration::from_secs(2);
                const BACKFILL_WAIT_TIMEOUT: std::time::Duration =
                    std::time::Duration::from_secs(300);

                if nanosiem_core::lookup::is_backfill_in_progress(&state.pool).await {
                    tracing::info!(
                        "Lookup backfill owned by another pod — waiting up to {}s for completion before serving CH lookup reads...",
                        BACKFILL_WAIT_TIMEOUT.as_secs()
                    );
                    let deadline = std::time::Instant::now() + BACKFILL_WAIT_TIMEOUT;
                    loop {
                        tokio::time::sleep(BACKFILL_POLL_INTERVAL).await;
                        if !nanosiem_core::lookup::is_backfill_in_progress(&state.pool).await {
                            tracing::info!(
                                "Lookup backfill completed by owning pod; proceeding to serve."
                            );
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
                } else {
                    tracing::info!("Lookup backfill already complete; proceeding.");
                }
            }
            Err(e) => tracing::error!(
                "Lookup backfill failed: {}. Lookup reads from ClickHouse may be incomplete.",
                e
            ),
        }
    }

    // Initialize meloD AI service if configured. The reload path lives in
    // the enterprise crate; open-core builds simply skip AI initialization.
    #[cfg(feature = "enterprise")]
    {
        tracing::info!("Checking meloD configuration...");
        match state.reload_melod_service().await {
            Ok(true) => {
                tracing::info!("meloD AI service initialized");
            }
            Ok(false) => {
                tracing::info!("meloD AI service not configured (disabled or no credentials)");
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to initialize meloD AI service: {}. AI features disabled.",
                    e
                );
            }
        }
    }

    // Deploy Vector pipeline configs (parsers, router, combiner, pipeline, sink).
    // Skipped in nano-ocsf mode where Vector is replaced by nano-spool serve.
    if nano_ocsf_mode {
        tracing::info!("Skipping Vector pipeline config deploy/reconcile (NANO_OCSF_DATA_DIR mode)");
    } else {
        tracing::info!("Deploying Vector pipeline configs...");
        match state.parser_service.deploy_to_vector_at_boot().await {
            Ok(left_out) if left_out.is_empty() => tracing::info!("Vector pipeline configs deployed"),
            Ok(left_out) => tracing::error!(
                ?left_out,
                "Vector pipeline configs deployed WITHOUT parsers that cannot be rendered; fix or disable them"
            ),
            Err(e) => tracing::warn!(
                "Vector pipeline boot render did not complete (the config, its reload, or the pipeline identity record): {}. Ingestion pipeline may be incomplete.",
                e
            ),
        }
        if state.parser_service.vector_config().pipeline_identity_pending().await {
            let parser_service = state.parser_service.clone();
            tokio::spawn(async move {
                use nanosiem_core::siem_health::vector_pipeline_gate as gate;
                let config = parser_service.vector_config();
                let pending_service = parser_service.clone();
                let render_service = parser_service.clone();
                let marker_path = config.pipeline_identity_path();
                let pending = move || {
                    let service = pending_service.clone();
                    async move { service.vector_config().pipeline_identity_pending().await }
                };
                let render = move || {
                    let service = render_service.clone();
                    async move { service.deploy_to_vector_at_boot().await.map(|_| ()) }
                };
                let outcome = gate::retry_until_recorded(
                    gate::BOOT_RENDER_RETRY,
                    marker_path.clone(),
                    config.pipeline_identity().unwrap_or_default(),
                    pending.clone(),
                    render.clone(),
                )
                .await;
                if matches!(outcome, gate::RetryOutcome::GaveUp(_)) {
                    gate::retry_slowly_until_recorded(gate::BOOT_RENDER_RETRY, &marker_path, pending, render).await;
                }
            });
        }

        tracing::info!("Syncing source configuration deployments...");
        match state
            .source_config_service
            .reconcile_on_boot(nanosiem_core::auth::CredentialUseGrant::system())
            .await
        {
            Ok(results) => {
                let ok = results.iter().filter(|r| r.success).count();
                let fail = results.iter().filter(|r| !r.success).count();
                tracing::info!(
                    "Source config sync complete: {} deployed, {} failed",
                    ok,
                    fail
                );
            }
            Err(e) => {
                tracing::warn!("Failed to sync source config deployments: {}. Ingestion may not work until manually deployed.", e);
            }
        }

        {
            let deploy_jobs = state.log_source_deploy_jobs.clone();
            let holds_pool = state.pool.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    nanosiem_parsers::log_sources::activation::release_stale(&holds_pool).await
                {
                    tracing::warn!(%error, "Releasing stale log-source activation holds failed");
                }
                match deploy_jobs.recover().await {
                    Ok((interrupted, pruned)) => {
                        tracing::info!(interrupted, pruned, "Deploy job recovery done")
                    }
                    Err(error) => tracing::warn!(%error, "Deploy job recovery failed"),
                }
            });
        }

        #[cfg(not(feature = "enterprise"))]
        {
            match state.reconcile_vector_config_publication().await {
                Ok(outcome) => tracing::info!(?outcome, "Vector config publication reconciled"),
                Err(error) => tracing::warn!(
                    %error,
                    "Initial Vector config publication failed; the background reconciler will retry"
                ),
            }
            state.install_generation_delivery();
            let vector_config_handle = state.start_vector_config_publication_reconciler();
            state.add_task_handle(vector_config_handle).await;
            tracing::info!("Vector config publication reconciler started");
        }
        #[cfg(feature = "enterprise")]
        {
            state.install_generation_delivery();
            let vector_config_handle = state.start_vector_config_publication_reconciler();
            state.add_task_handle(vector_config_handle).await;
            tracing::info!("Vector config publication reconciler started");
        }
    }

    // NAN-6186: Always start the ingest-token reconciler in BOTH Vector and
    // NanoStore modes (both open-core and enterprise). Previously this lived
    // inside the `else` (non-NanoStore) branch, which left `ingest_tokens.last_used_at`
    // and `request_count` frozen on single-VM NanoStore deployments (`kestrel`).
    // In NanoStore mode, `spawn_reconcile` scrapes `nano/spool` `/metrics` and
    // automatically skips static scraping whenever Multi-VM HPA pods register in
    // `nanostore_ingest_nodes` and flush exact atomic deltas directly to Postgres.
    let ingest_tokens_handle = state.ingest_token_service.clone().spawn_reconcile();
    state.add_task_handle(ingest_tokens_handle).await;
    tracing::info!(
        nano_ocsf_mode,
        tokens_file = %state.ingest_token_service.tokens_file().display(),
        "Ingest token reconcile started"
    );

    // === License status poller (reads cached status from PG, written by nanosiem-jobs) ===
    // Enterprise-only: the open edition ships no license / phone-home machinery
    // and runs unrestricted by construction (NAN-1193).
    #[cfg(feature = "enterprise")]
    if state.config.is_license_enabled() {
        // Poll for updates every 5 minutes (jobs service writes, API reads)
        let poll_state = state.clone();
        let poll_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            interval.tick().await; // Skip initial tick (already loaded above)
            loop {
                interval.tick().await;
                let repo = nanosiem_core::LicenseRepository::new(poll_state.pool.clone());
                match repo.get_status().await {
                    Ok(status) => {
                        *poll_state.license_status.write().await = status.for_online_admission();
                    }
                    Err(e) => tracing::debug!("License status poll failed: {}", e),
                }
            }
        });
        state.add_task_handle(poll_handle).await;
        tracing::info!("License status poller started (5m interval, reads from PG)");
    } else if state.config.online_license_config().is_ok() {
        // The single C05 authority task durably observes every 30 seconds.
        // Request handlers consume only its cached snapshot.
        let refresh_state = state.clone();
        let refresh_handle = tokio::spawn(async move {
            run_sovereign_license_refresh(refresh_state, license_boot).await;
        });
        state.add_task_handle(refresh_handle).await;
        // NAN-5893: keep the frozen-clock runtime across restarts.
        let checkpoint_handle = tokio::spawn(
            nanosiem_api::license_admission::run_runtime_checkpoints(state.clone()),
        );
        state.add_task_handle(checkpoint_handle).await;
        // NAN-5890: close admission at the monotonic hard stop or when no
        // validation lands within the outage grace, even if a stalled store
        // holds the refresh up.
        let enforcer_handle = tokio::spawn(
            nanosiem_api::license_admission::run_admission_enforcer(state.clone()),
        );
        state.add_task_handle(enforcer_handle).await;
        tracing::info!("C05/legacy license refresh started (30s interval, runtime checkpoint 2s)");
    } else {
        tracing::error!("Incomplete online license configuration remains locked until restart");
    }

    // === Per-instance tasks (API-specific) ===

    // meloD config poller (per-instance AI config, needed for API requests on
    // any pod). Enterprise only — the poller lives on the meloD service.
    #[cfg(feature = "enterprise")]
    {
        let supervisor = state.start_component_worker_supervisor(
            nanosiem_api::license_admission::WorkerCapability::Melod,
            "api_melod",
            |state| {
                // The recorder is an idle sink when no licensed producer is
                // running. Initializing it here makes a later hot C05 import
                // immediately usable; the component supervisor controls the
                // actual meloD poller and all producing routes are guarded.
                nanosiem_enterprise::melod::usage_recorder::init(state.pool.clone());
                vec![state.start_melod_config_poller()]
            },
        );
        state.add_task_handle(supervisor).await;
    }

    // Case change listener (per-instance SSE broadcast via pg_notify).
    // Phase 3.2 (NAN-744): cases moved to enterprise; the SSE listener
    // only spins up when the enterprise feature is enabled.
    #[cfg(feature = "enterprise")]
    {
        let supervisor = state.start_component_worker_supervisor(
            nanosiem_api::license_admission::WorkerCapability::Cases,
            "api_cases",
            |state| vec![state.start_case_change_listener()],
        );
        state.add_task_handle(supervisor).await;
    }

    // Per-instance enterprise extension workers (generic seam; nothing named
    // here): started in the background under the live license, after the
    // pools are ready and without blocking boot.
    #[cfg(feature = "enterprise")]
    {
        let supervisor = state.start_component_worker_supervisor(
            nanosiem_api::license_admission::WorkerCapability::Extensions,
            "api_extensions",
            |state| nanosiem_enterprise::handlers::extension_api_workers(state),
        );
        state.add_task_handle(supervisor).await;
    }

    // Opt-in MSSP Enclave -> Control Plane allowlist-only projection pusher
    // (100% dormant unless both `mssp_enclave` and `NANO_MSSP_CONTROL_PLANE_URL` are set).
    #[cfg(feature = "enterprise")]
    if let Some(pusher_handle) = state.start_mssp_projection_pusher() {
        state.add_task_handle(pusher_handle).await;
    }

    // Initialize metrics
    tracing::info!("Initializing Prometheus metrics...");
    let (app_metrics, prometheus_layer) = AppMetrics::new();
    tracing::info!("Prometheus metrics initialized");

    // Create router with metrics layer
    let app = create_router(state.clone()).layer(prometheus_layer).merge(
        app_metrics
            .metrics_router(nanosiem_core::auth::service_credential::LoopbackPolicy::RequireToken),
    );

    let wait_for_shutdown = async {
        match nanosiem_core::shutdown::wait_for_shutdown_signal().await {
            Ok(signal) => tracing::info!(%signal, "Shutdown signal received"),
            Err(error) => tracing::error!(%error, "Shutdown signal handler failed"),
        }
    };

    // Start server with ConnectInfo support for capturing client IP addresses
    let bind_address = config.bind_address();
    tracing::info!("Starting server on {}", bind_address);

    let listener = tokio::net::TcpListener::bind(&bind_address).await?;
    let make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let server_shutdown = nanosiem_core::shutdown::ShutdownToken::new();
    let graceful_shutdown = server_shutdown.clone();
    let server = axum::serve(listener, make_service).with_graceful_shutdown(async move {
        graceful_shutdown.cancelled().await;
    });
    let cleanup_state = state.clone();
    let cleanup = async move {
        tracing::info!("Stopping background tasks...");
        cleanup_state.shutdown_all_tasks().await;
        tracing::info!("Shutdown complete");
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

/// Returns the delay before the C05 refresher's first pass: sooner when the
/// boot refresh failed (NAN-5890).
#[cfg(feature = "enterprise")]
async fn initialize_license_admission(state: &AppState) -> std::time::Duration {
    let normal = nanosiem_api::license_admission::next_refresh_delay(Ok(()), false);
    match state.config.online_license_config() {
        Ok(Some(online)) => {
            let checker = LicenseChecker::new(
                LicenseCheckerConfig::from_license_url(
                    &online.url,
                    online.token,
                    online.deployment_id,
                    86_400,
                ),
                state.pool.clone(),
                state.license_status.clone(),
            );
            if let Err(error) = checker.initialize().await {
                tracing::error!(%error, "Initial online license check failed; using only a previously successful bounded cache");
            }
        }
        Ok(None) => return refresh_sovereign_license_status(state, true).await,
        Err(error) => {
            tracing::error!(%error, "Incomplete online license configuration; failing closed");
            let snapshot = nanosiem_api::license_admission::OfflineLicenseSnapshot::Unavailable(
                error.to_string(),
            );
            *state.license_status.write().await = snapshot.cached_status();
            *state.offline_license_snapshot.write().await = snapshot;
        }
    }
    normal
}

/// One durable C05 refresh. Returns how long to wait before the next one
/// (NAN-5890): 5s while a storage outage rides the grace (or `booting`), 2s
/// while a first import finishes, else 30s.
#[cfg(feature = "enterprise")]
async fn refresh_sovereign_license_status(state: &AppState, booting: bool) -> std::time::Duration {
    use nanosiem_api::license_admission::{next_refresh_delay, record_refresh_failure};
    match nanosiem_api::license_admission::refresh_offline_snapshot(state, true).await {
        Ok(snapshot) => {
            if let Some(grace) = snapshot.legacy_grace() {
                tracing::warn!(
                    grace_until = %grace.grace_until,
                    "Legacy offline license upgrade grace active; import a C05 license"
                );
            } else if let Some(view) = snapshot.c05_view() {
                if !view.valid {
                    tracing::warn!(
                        reason = view
                            .refusal
                            .as_deref()
                            .or(view.notice.as_deref())
                            .unwrap_or("C05 license refused"),
                        "Air-gapped deployment is locked by the C05 authority"
                    );
                }
            }
            next_refresh_delay(Ok(()), false)
        }
        Err(error) => {
            // `record_refresh_failure` owns the (rate-limited) logging.
            let kept = record_refresh_failure(state, &error).await;
            next_refresh_delay(Err(&error), kept || booting)
        }
    }
}

/// The API's durable C05 refresh loop (see `refresh_sovereign_license_status`
/// for the cadence).
#[cfg(feature = "enterprise")]
async fn run_sovereign_license_refresh(state: AppState, first_delay: std::time::Duration) {
    let mut delay = first_delay;
    loop {
        tokio::time::sleep(delay).await;
        delay = refresh_sovereign_license_status(&state, false).await;
    }
}
