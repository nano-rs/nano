// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL migration runner — open-tier path with safe fresh-init detection.
//!
//! This module owns the open-tier portion of the migration topology
//! introduced by NAN-747 (overlay split) and NAN-749 (fresh-init snapshot).
//! The one-shot `clickhouse_migrator` invokes [`run_postgres_migrations`]
//! before any ClickHouse DDL. API, jobs, and search only call
//! [`ensure_postgres_schema_is_current`] and refuse to serve if the one-shot
//! gate was skipped. The enterprise overlay (`migrations/postgres-enterprise/`)
//! stays at the feature-gated call sites because `nanosiem-core` does not see
//! the enterprise feature flag.
//!
//! Three deployment states (see `migrations/SPLIT_RATIONALE.md`):
//!
//! | State                | `_sqlx_migrations` | What runs here                                              |
//! |----------------------|--------------------|-------------------------------------------------------------|
//! | Legacy tenant        | populated 1..N     | `sqlx::migrate!("../migrations/postgres")` (unchanged path) |
//! | Fresh open install   | absent             | snapshot → backfill 1..=baseline → migrator runs 176+ only  |
//! | Fresh enterprise     | absent             | same as fresh open; caller layers the enterprise overlay    |
//!
//! The "baseline" cutoff is [`OPEN_INIT_BASELINE_VERSION`] — versions
//! at or below it are pre-applied via the snapshot and only need their
//! `_sqlx_migrations` row backfilled; versions above it must run normally
//! or their bodies are silently swallowed (NAN-791).
//!
//! Safety: misdetecting a legacy DB as fresh would be catastrophic. Three
//! independent layers guard against it:
//! 1. `is_fresh_database` requires BOTH (a) `_sqlx_migrations` missing AND
//!    (b) no well-known nanosiem table present. Either signal flips it to
//!    legacy.
//! 2. The snapshot file uses `IF NOT EXISTS` everywhere, so even if Layer 1
//!    misfires the snapshot is a no-op against a populated DB.
//! 3. `NANOSIEM_MIGRATION_MODE=legacy` env var bypasses detection entirely
//!    and forces the today-equivalent path. Pin this on known-existing
//!    deployments.

use sqlx::migrate::Migrator;
use sqlx::{PgPool, SqlSafeStr};
use std::collections::HashMap;
use thiserror::Error;
use tracing::{info, warn};

/// Embedded snapshot — applied only when [`run_postgres_migrations`] decides
/// it is operating against a truly fresh database. The snapshot creates the
/// open-tier schema as of legacy migration version 175.
///
/// Embedded via `include_str!` so the binary is self-contained; the
/// migrations directory does not need to be present at runtime (unlike
/// `nanosiem-core/src/demo/migrations.rs`, which is dev-only and reads
/// from the filesystem).
const OPEN_INIT_SNAPSHOT: &str =
    include_str!("../../../migrations/postgres-open/000_open_init.sql");

/// Highest legacy migration version baked into the open-init snapshot.
///
/// Versions `<=` this constant are pre-applied via DDL in
/// `000_open_init.sql` and need their `_sqlx_migrations` row backfilled
/// (with `execution_time = -1`) so that the subsequent `migrator.run()`
/// treats them as no-ops. Versions `>` this constant are **NOT** in the
/// snapshot and MUST run normally — backfilling them would silently swallow
/// their bodies (NAN-791: this exact bug silently broke fresh-tenant signup
/// after NAN-790 shipped the first post-baseline data migration).
///
/// Bump this only when the snapshot is regenerated (see
/// `tools/nan749_split_open_overlay.py`) and the new high-water mark of
/// migrations folded into the snapshot is known.
pub const OPEN_INIT_BASELINE_VERSION: i64 = 175;

/// Errors emitted by [`run_postgres_migrations`].
#[derive(Debug, Error)]
pub enum MigrationError {
    /// The open-init snapshot raw_sql execute failed.
    #[error("open-init snapshot apply failed: {0}")]
    SnapshotFailed(#[source] sqlx::Error),

    /// NAN-5269: the open-init snapshot did not finish (or could not start)
    /// within its budget. The snapshot is one implicit transaction; the
    /// diagnosis says whether it was rolled back or is still committing.
    #[error(
        "open-init snapshot did not finish within {timeout_secs} s: {diagnosis}. \
         Check the PostgreSQL leader (patronictl list on a postgres host: one Leader and, \
         with synchronous_mode on, a streaming Sync Standby) and the network path from \
         this host to it, then rerun install.sh on this host. Raise the budget with \
         NANO_PG_SNAPSHOT_TIMEOUT_SECS only if the leader is healthy but slow."
    )]
    SnapshotTimedOut { timeout_secs: u64, diagnosis: String },

    /// Backfilling `_sqlx_migrations` with rows for the legacy
    /// 1..=[`OPEN_INIT_BASELINE_VERSION`] history failed. Rare; usually only
    /// fires if the DB privilege model blocks INSERT into `_sqlx_migrations`.
    #[error("legacy migration history backfill failed: {0}")]
    BackfillFailed(#[source] sqlx::Error),

    /// `sqlx::migrate!("../migrations/postgres").run()` failed.
    #[error("postgres migrator failed: {0}")]
    MigratorFailed(#[from] sqlx::migrate::MigrateError),

    /// Pre-migration repair for the NAN-922 collision failed. See
    /// [`repair_nan922_185_collision`]. Rare; only fires if the DELETE
    /// against `_sqlx_migrations` is blocked (privilege model) or the
    /// table-exists probe fails.
    #[error("nan-922 collision repair failed: {0}")]
    RepairFailed(#[source] sqlx::Error),
}

/// A serving binary found that PostgreSQL does not match the migrations it
/// was compiled with. Only the one-shot migrator applies DDL; API, jobs and
/// search use this error to refuse startup before a missing relation can turn
/// every request into a runtime 503.
#[derive(Debug, Error)]
pub enum SchemaCheckError {
    #[error(
        "PostgreSQL migration history is unavailable while checking {label}: {source}; run clickhouse_migrator before starting serving processes"
    )]
    HistoryUnavailable {
        label: &'static str,
        #[source]
        source: sqlx::Error,
    },

    #[error(
        "PostgreSQL schema is behind this binary: {label} migration {version} ({description}) is not applied; run clickhouse_migrator"
    )]
    Pending {
        label: &'static str,
        version: i64,
        description: String,
    },

    #[error(
        "PostgreSQL schema is not healthy: {label} migration {version} ({description}) is recorded as failed; run clickhouse_migrator"
    )]
    Failed {
        label: &'static str,
        version: i64,
        description: String,
    },

    #[error(
        "PostgreSQL schema does not match this binary: {label} migration {version} ({description}) has a different checksum; run clickhouse_migrator and investigate migration drift"
    )]
    ChecksumMismatch {
        label: &'static str,
        version: i64,
        description: String,
    },
}

#[derive(Debug, Clone)]
struct AppliedMigrationState {
    version: i64,
    success: bool,
    checksum: Vec<u8>,
}

/// Mode for [`run_postgres_migrations`], controlled by the
/// `NANOSIEM_MIGRATION_MODE` environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationMode {
    /// Default: detect fresh vs legacy at runtime via `is_fresh_database`.
    Auto,
    /// Force the today-equivalent path: skip snapshot + backfill, just run
    /// `sqlx::migrate!("../migrations/postgres").run()`. Pin this on
    /// known-existing deployments as a belt-and-suspenders safety net.
    Legacy,
    /// Force the snapshot path even when detection would have said legacy.
    /// Useful only for integration tests; would be unsafe in production.
    Fresh,
}

impl MigrationMode {
    /// Read `NANOSIEM_MIGRATION_MODE` from the environment. Unrecognized
    /// values fall back to [`MigrationMode::Auto`] with a warning.
    pub fn from_env() -> Self {
        match std::env::var("NANOSIEM_MIGRATION_MODE")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("") | Some("auto") => Self::Auto,
            Some("legacy") => Self::Legacy,
            Some("fresh") => Self::Fresh,
            Some(other) => {
                warn!(
                    value = %other,
                    "unrecognized NANOSIEM_MIGRATION_MODE; defaulting to auto"
                );
                Self::Auto
            }
        }
    }
}

/// Returns `true` only when both signals indicate a truly fresh database:
/// `_sqlx_migrations` is absent AND no well-known nanosiem table exists.
///
/// The dual signal is deliberate. Either one alone could be misleading:
/// a partially-bootstrapped DB might have `users` but no migration history,
/// or a recovery scenario might drop `_sqlx_migrations` but keep the rest.
/// In either case we want to err on the side of "legacy" — false-positive
/// fresh detection is the dangerous failure mode (it would try to apply
/// the snapshot's `IF NOT EXISTS` no-ops, then backfill `_sqlx_migrations`
/// with `OPEN_INIT_BASELINE_VERSION` rows, leaving the DB in a confused state). False-negative is
/// safe: legacy path is what we did before NAN-749 anyway.
pub async fn is_fresh_database(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let has_sqlx_table: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;
    if has_sqlx_table {
        return Ok(false);
    }

    let has_known_table: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = 'public' \
         AND table_name IN ('logs', 'users', 'detection_rules', 'alerts'))",
    )
    .fetch_one(pool)
    .await?;
    Ok(!has_known_table)
}

/// Description that sqlx assigns to a migration whose filename is
/// `*_brand_rename_system_ai.sql`. sqlx strips the leading version + `_`,
/// drops the `.sql` extension, and replaces remaining `_` with spaces.
///
/// Used by [`repair_nan922_185_collision`] to identify a poisoned legacy row
/// without depending on checksum comparison (which would also need to know
/// the exact byte content of the pre-rename file).
const NAN922_BRAND_RENAME_DESCRIPTION: &str = "brand rename system ai";

/// NAN-926: heal tenants stuck on the NAN-922 migration-185 collision.
///
/// NAN-922 (PR #1350) renamed `185_brand_rename_system_ai.sql` →
/// `187_brand_rename_system_ai.sql` to resolve a parallel-PR version
/// collision (NAN-910 + NAN-918 both landed at 185). For tenants that had
/// already applied the OLD 185 (NAN-910's brand-rename), the rename leaves
/// `_sqlx_migrations.version=185` pinned to the old checksum. On the next
/// `sqlx::migrate!` run, sqlx finds that the file at version 185 is now
/// `185_seed_splunk_hec_routing_rules.sql` (different checksum) and aborts
/// with "migration 185 was previously applied but has been modified",
/// blocking every subsequent migration. NAN-922's commit body documented
/// the manual recovery (`DELETE FROM _sqlx_migrations WHERE version = 185`)
/// but humans missed it on the 0.1.532 rollout and broke both saturn and the
/// local docker stack.
///
/// This function makes the recovery automatic. It deletes the poisoned row
/// IFF all three signals line up:
///   1. `_sqlx_migrations` exists (skip on fresh DBs that haven't bootstrapped
///      it yet — `migrator.run()` will create it next).
///   2. There IS a row at version 185, and its description is
///      `brand rename system ai` (the exact slug derived from the pre-rename
///      filename — unambiguous; that description only ever existed in the old
///      185 file because no other migration shares that name).
///   3. There is NO row at version 187. Once 187 lands the brand-rename has
///      been re-applied under its new version and self-healing is done; we
///      MUST NOT touch the table again.
///
/// All three together are tight enough to never fire on a legitimate row.
/// Once 187 is applied this function is a permanent no-op for that DB. A
/// fresh DB never satisfies signal 2. A DB that already applied the new 185
/// (HEC seed rules) has a different description there and won't match.
///
/// Both re-applied migration bodies are idempotent on the re-run:
///   - `185_seed_splunk_hec_routing_rules.sql` → `INSERT ... ON CONFLICT DO NOTHING`
///   - `187_brand_rename_system_ai.sql` → `UPDATE ... WHERE email = '<old>'`
///     (matches zero rows post-recovery because the column was already
///     rewritten by the original NAN-910 run).
///
/// Errors are not silenced: callers receive [`MigrationError::RepairFailed`]
/// so a broken privilege model surfaces as a boot failure rather than
/// half-fixing the DB and proceeding.
pub async fn repair_nan922_185_collision(pool: &PgPool) -> Result<(), sqlx::Error> {
    let has_sqlx_table: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;
    if !has_sqlx_table {
        return Ok(());
    }

    let row_185: Option<(String,)> = sqlx::query_as(
        "SELECT description FROM public._sqlx_migrations WHERE version = 185",
    )
    .fetch_optional(pool)
    .await?;
    let Some((description_185,)) = row_185 else {
        return Ok(());
    };
    if description_185 != NAN922_BRAND_RENAME_DESCRIPTION {
        return Ok(());
    }

    let has_187: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public._sqlx_migrations WHERE version = 187)",
    )
    .fetch_one(pool)
    .await?;
    if has_187 {
        return Ok(());
    }

    warn!(
        "NAN-922 collision detected: removing poisoned _sqlx_migrations row \
         (version=185, description='{}') so the renamed brand-rename can \
         re-land at version=187. See NAN-926.",
        NAN922_BRAND_RENAME_DESCRIPTION
    );
    sqlx::query(
        "DELETE FROM public._sqlx_migrations \
         WHERE version = 185 AND description = $1",
    )
    .bind(NAN922_BRAND_RENAME_DESCRIPTION)
    .execute(pool)
    .await?;

    Ok(())
}

/// Insert one row per migration in `migrator` whose version is
/// `<= OPEN_INIT_BASELINE_VERSION` into `_sqlx_migrations`, marking each as
/// already-applied with the actual checksum from the embedded migration
/// source. After this call, `migrator.run()` sees those rows, validates
/// checksums (they match — same source), and is a no-op for those versions;
/// versions ABOVE the baseline are deliberately NOT backfilled so that
/// `migrator.run()` executes them normally.
///
/// `execution_time = -1` is the sqlx convention for "never actually ran"
/// and matches the upstream INSERT in `sqlx-postgres-0.8.6/src/migrate.rs`.
/// `ON CONFLICT (version) DO NOTHING` makes this safe even if Layer 1
/// detection somehow misfires on a partially-populated DB.
///
/// NAN-791: the cutoff is load-bearing. Before this guard, every migration
/// the binary knew about got pre-marked applied, so post-baseline data
/// migrations (e.g. NAN-790's `176_seed_baseline_fresh_deploy.sql`) had
/// their bodies silently swallowed on fresh tenants. The
/// `migrations_to_backfill` helper isolates the filter so it can be
/// unit-tested without a real PG.
async fn backfill_legacy_migration_history(
    pool: &PgPool,
    migrator: &Migrator,
) -> Result<(), sqlx::Error> {
    // Schema-qualify everything as `public.*`. The snapshot's pg_dump
    // preamble sets `search_path=''` which persists on the connection;
    // an unqualified `_sqlx_migrations` would fail with "relation does
    // not exist".
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS public._sqlx_migrations ( \
            version BIGINT PRIMARY KEY, \
            description TEXT NOT NULL, \
            installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), \
            success BOOLEAN NOT NULL, \
            checksum BYTEA NOT NULL, \
            execution_time BIGINT NOT NULL \
        )",
    )
    .execute(pool)
    .await?;

    let mut count = 0usize;
    for migration in migrations_to_backfill(migrator) {
        sqlx::query(
            "INSERT INTO public._sqlx_migrations \
               (version, description, success, checksum, execution_time) \
             VALUES ($1, $2, TRUE, $3, -1) \
             ON CONFLICT (version) DO NOTHING",
        )
        .bind(migration.version)
        .bind(migration.description.as_ref())
        .bind(migration.checksum.as_ref())
        .execute(pool)
        .await?;
        count += 1;
    }
    info!(
        rows = count,
        baseline = OPEN_INIT_BASELINE_VERSION,
        "Backfilled legacy migration history"
    );
    Ok(())
}

/// Pure filter: which migrations in `migrator` should be backfilled into
/// `_sqlx_migrations` because they're already applied via the open-init
/// snapshot. Anything strictly above [`OPEN_INIT_BASELINE_VERSION`] is left
/// alone so the migrator runs it normally.
///
/// Extracted so the cutoff logic can be unit-tested without a real PG
/// (NAN-791).
fn migrations_to_backfill(
    migrator: &Migrator,
) -> impl Iterator<Item = &sqlx::migrate::Migration> {
    migrator
        .iter()
        .filter(|m| m.version <= OPEN_INIT_BASELINE_VERSION)
}

fn validate_migrator_is_current(
    migrator: &Migrator,
    applied: &[AppliedMigrationState],
    label: &'static str,
) -> Result<(), SchemaCheckError> {
    let applied_by_version: HashMap<i64, &AppliedMigrationState> =
        applied.iter().map(|row| (row.version, row)).collect();

    for migration in migrator.iter() {
        let Some(row) = applied_by_version.get(&migration.version) else {
            return Err(SchemaCheckError::Pending {
                label,
                version: migration.version,
                description: migration.description.to_string(),
            });
        };
        if !row.success {
            return Err(SchemaCheckError::Failed {
                label,
                version: migration.version,
                description: migration.description.to_string(),
            });
        }
        if row.checksum.as_slice() != migration.checksum.as_ref() {
            return Err(SchemaCheckError::ChecksumMismatch {
                label,
                version: migration.version,
                description: migration.description.to_string(),
            });
        }
    }
    Ok(())
}

/// Refuse to serve when any migration embedded in `migrator` is pending,
/// failed, or has drifted. Applied rows from other migration sets are ignored,
/// which is required because core and enterprise overlays share SQLx's table.
pub async fn ensure_migrator_is_current(
    pool: &PgPool,
    migrator: &Migrator,
    label: &'static str,
) -> Result<(), SchemaCheckError> {
    let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .map_err(|source| SchemaCheckError::HistoryUnavailable { label, source })?;
    let applied: Vec<AppliedMigrationState> = rows
        .into_iter()
        .map(|(version, success, checksum)| AppliedMigrationState {
            version,
            success,
            checksum,
        })
        .collect();
    validate_migrator_is_current(migrator, &applied, label)
}

/// Whether `migrator` still has work to do on this database: a fresh database
/// (no history), a migration not yet applied, or one recorded as failed. A
/// checksum mismatch is not pending work (the run refuses it for its own
/// reason). Used to decide whether a missing `CREATE` on schema `public` must
/// stop the migrator or only warn (NAN-5269).
pub async fn migrator_has_pending_work(
    pool: &PgPool,
    migrator: &Migrator,
    label: &'static str,
) -> bool {
    match ensure_migrator_is_current(pool, migrator, label).await {
        Ok(()) => false,
        Err(err) => schema_check_means_pending(&err),
    }
}

/// Pure mapping behind [`migrator_has_pending_work`]; split out for tests.
pub fn schema_check_means_pending(err: &SchemaCheckError) -> bool {
    !matches!(err, SchemaCheckError::ChecksumMismatch { .. })
}

/// Whether the open/core PostgreSQL migrations have work to do here.
pub async fn postgres_migrations_pending(pool: &PgPool) -> bool {
    let migrator = sqlx::migrate!("../migrations/postgres");
    migrator_has_pending_work(pool, &migrator, "core").await
}

/// Validate the open/core PostgreSQL schema embedded in every serving binary.
pub async fn ensure_postgres_schema_is_current(pool: &PgPool) -> Result<(), SchemaCheckError> {
    let migrator = sqlx::migrate!("../migrations/postgres");
    ensure_migrator_is_current(pool, &migrator, "core").await
}

/// Default budget for the open-init snapshot. It applies in a few seconds on
/// any supported PostgreSQL; ten minutes leaves ample room for a slow disk
/// while still ending a run that would otherwise wait forever (NAN-5269).
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
/// Budget for each diagnostic query after a snapshot timeout.
const SNAPSHOT_DIAGNOSTIC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long to wait for a synchronous standby before the snapshot starts
/// (never longer than the snapshot budget itself).
const SYNC_STANDBY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

fn snapshot_timeout_from_env() -> std::time::Duration {
    parse_snapshot_timeout(std::env::var("NANO_PG_SNAPSHOT_TIMEOUT_SECS").ok().as_deref())
}

fn parse_snapshot_timeout(value: Option<&str>) -> std::time::Duration {
    let secs = value
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|secs| (30..=86_400).contains(secs))
        .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
    std::time::Duration::from_secs(secs)
}

async fn bounded<T>(
    future: impl std::future::Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, String> {
    match tokio::time::timeout(SNAPSHOT_DIAGNOSTIC_TIMEOUT, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!(
            "no answer within {} s",
            SNAPSHOT_DIAGNOSTIC_TIMEOUT.as_secs()
        )),
    }
}

/// What the server says about its commit path. `Some(names)` means commits
/// wait for a synchronous standby (`synchronous_standby_names` = names) and
/// none is streaming; `None` means commits can complete, or the state is not
/// visible to this role (then nothing is assumed).
async fn missing_sync_standby(pool: &PgPool) -> Result<Option<String>, String> {
    let (names, hidden, streaming): (String, i64, i64) = bounded(
        sqlx::query_as(
            "SELECT current_setting('synchronous_standby_names'), \
             (SELECT count(*) FROM pg_stat_replication WHERE state IS NULL), \
             (SELECT count(*) FROM pg_stat_replication \
              WHERE state = 'streaming' AND sync_state IN ('sync', 'quorum'))",
        )
        .fetch_one(pool),
    )
    .await?;
    Ok(missing_sync_standby_from(&names, hidden, streaming))
}

fn missing_sync_standby_from(names: &str, hidden: i64, streaming: i64) -> Option<String> {
    let names = names.trim();
    (!names.is_empty() && hidden == 0 && streaming == 0).then(|| names.to_string())
}

/// NAN-5269: apply the open-init snapshot on one dedicated connection with a
/// bounded wait. A v2.0.11 role-split install hung here for ten minutes with
/// no CPU and no tables, and only a manual abort ended it. `statement_timeout`
/// cannot help (the snapshot sets it to 0 itself), and neither PostgreSQL nor
/// this client notices a session stuck on a stalled network path or on a
/// synchronous standby that never confirms.
///
/// 1. Before any DDL: when commits would wait for a synchronous standby and
///    none is streaming (Patroni `synchronous_mode` while a replica is still
///    joining), wait up to two minutes for one (capped by the snapshot
///    budget), then fail with nothing
///    applied. Without this the snapshot's single commit waits forever.
/// 2. Apply with a bounded wait (`NANO_PG_SNAPSHOT_TIMEOUT_SECS`, default
///    600). On timeout, report what the session was doing and end it unless
///    it is already committing (a SyncRep wait), then fail so the migrator
///    exits (and Compose restarts it) instead of holding the install forever.
async fn apply_open_init_snapshot(
    pool: &PgPool,
    timeout: std::time::Duration,
) -> Result<(), MigrationError> {
    let sync_wait = SYNC_STANDBY_WAIT.min(timeout);
    let waited = std::time::Instant::now();
    loop {
        match missing_sync_standby(pool).await {
            Ok(None) => break,
            Ok(Some(names)) if waited.elapsed() < sync_wait => {
                warn!(
                    synchronous_standby_names = %names,
                    waited_secs = waited.elapsed().as_secs(),
                    "PostgreSQL commits wait for a synchronous standby and none is streaming; \
                     waiting before applying the open-init snapshot"
                );
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Ok(Some(names)) => {
                return Err(MigrationError::SnapshotTimedOut {
                    timeout_secs: sync_wait.as_secs(),
                    diagnosis: format!(
                        "nothing was applied: synchronous_standby_names is '{names}' but no \
                         synchronous standby has streamed for {} s, so the snapshot's commit \
                         could never complete",
                        sync_wait.as_secs()
                    ),
                });
            }
            Err(error) => {
                // Unknown is not a reason to block an install.
                warn!(%error, "could not read the PostgreSQL replication state; applying the snapshot anyway");
                break;
            }
        }
    }

    let mut connection = pool.acquire().await.map_err(MigrationError::SnapshotFailed)?;
    let backend_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .map_err(MigrationError::SnapshotFailed)?;
    let applied = tokio::time::timeout(
        timeout,
        sqlx::raw_sql(OPEN_INIT_SNAPSHOT).execute(&mut *connection),
    )
    .await;
    match applied {
        Ok(result) => {
            result.map_err(MigrationError::SnapshotFailed)?;
            Ok(())
        }
        Err(_) => {
            // Never return this connection to the pool: its protocol state is
            // unknown mid-query. Dropping it closes the socket.
            drop(connection.detach());
            let diagnosis = diagnose_stuck_snapshot(pool, backend_pid).await;
            tracing::error!(
                backend_pid,
                timeout_secs = timeout.as_secs(),
                %diagnosis,
                "open-init snapshot timed out"
            );
            Err(MigrationError::SnapshotTimedOut {
                timeout_secs: timeout.as_secs(),
                diagnosis,
            })
        }
    }
}

/// Read what the snapshot session was doing, then end it unless it is
/// already committing. Every query is bounded; an unreachable server is
/// itself the diagnosis.
async fn diagnose_stuck_snapshot(pool: &PgPool, backend_pid: i32) -> String {
    let mut parts = Vec::new();
    let mut committing = false;
    let activity: Result<Option<(Option<String>, Option<String>, Option<String>)>, String> =
        bounded(
            sqlx::query_as(
                "SELECT state, wait_event_type, wait_event FROM pg_stat_activity WHERE pid = $1",
            )
            .bind(backend_pid)
            .fetch_optional(pool),
        )
        .await;
    match activity {
        Ok(Some((state, wait_type, wait_event))) => {
            let state = state.unwrap_or_else(|| "unknown".into());
            committing = wait_event.as_deref() == Some("SyncRep");
            let waiting = match (wait_type, wait_event) {
                (Some(kind), Some(event)) => format!(", waiting on {kind}/{event}"),
                _ => String::new(),
            };
            parts.push(format!("session {backend_pid} is {state}{waiting}"));
            if state.starts_with("idle") {
                parts.push(
                    "PostgreSQL never received the whole snapshot: suspect the network path \
                     or the postgres-router between this host and the leader"
                        .into(),
                );
            }
            if committing {
                parts.push(
                    "the snapshot is committed on the leader and waits for a synchronous \
                     standby to confirm; restore replication (patronictl list), then run \
                     install.sh again: a database that holds the snapshot without its \
                     migration history needs support before a rerun"
                        .into(),
                );
            }
        }
        Ok(None) => parts.push(format!(
            "session {backend_pid} is gone from the server this host now reaches (a leader change?)"
        )),
        Err(error) => parts.push(format!("cannot read pg_stat_activity: {error}")),
    }
    match missing_sync_standby(pool).await {
        Ok(Some(names)) => parts.push(format!(
            "synchronous_standby_names is '{names}' but no synchronous standby is streaming, \
             so every commit waits for one"
        )),
        Ok(None) => {}
        Err(error) => parts.push(format!("cannot read replication state: {error}")),
    }
    if !committing {
        match bounded(
            sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
                .bind(backend_pid)
                .fetch_one(pool),
        )
        .await
        {
            Ok(true) => parts.push(format!(
                "ended session {backend_pid}, so its transaction rolled back"
            )),
            Ok(false) => {}
            Err(error) => {
                parts.push(format!("could not end session {backend_pid}: {error}"))
            }
        }
    }
    parts.join("; ")
}

/// Rewrite historical enterprise overlay migrations in memory before execution
/// so converting an existing open-core database (already past core migration
/// `430`, which widens `marketplace_catalog_execution_backend_check` to all six
/// backends including `'lookup'` and `'bulk_feed'`) to enterprise does not fail
/// when unapplied overlay migrations `9000049` and `9000095` re-add narrower
/// `CHECK` constraints before `9000192` re-widens the constraint.
///
/// The committed `.sql` files in `migrations/postgres-enterprise/` remain
/// untouched and each `Migration`'s original SHA-384 `checksum` is preserved
/// byte-for-byte so already-migrated enterprise databases and serving-process
/// `ensure_migrator_is_current` checks continue to match.
pub fn patch_enterprise_overlay_migrator(migrator: &mut Migrator) {
    const SUPERSET_EXECUTION_BACKEND_CHECK: &str =
        "CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector', 'lookup', 'bulk_feed'));";
    const NARROW_9000049_CHECK: &str =
        "CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector'));";
    const NARROW_9000095_CHECK: &str =
        "CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector', 'lookup'));";

    for migration in migrator.migrations.to_mut().iter_mut() {
        let needle = match migration.version {
            9000049 => NARROW_9000049_CHECK,
            9000095 => NARROW_9000095_CHECK,
            _ => continue,
        };
        let sql = migration.sql.as_str();
        if sql.contains(needle) {
            let rewritten = sql.replacen(needle, SUPERSET_EXECUTION_BACKEND_CHECK, 1);
            // SAFETY: `rewritten` is derived solely from the compile-time
            // embedded migration SQL with a static CHECK clause replacement.
            // `migration.checksum` is deliberately left untouched.
            migration.sql = sqlx::AssertSqlSafe(rewritten).into_sql_str();
        }
    }
}

/// Run open-tier PostgreSQL migrations.
///
/// Decides between the legacy path (today's behavior) and the fresh-init
/// path (NAN-749) based on [`MigrationMode::from_env`] and, when in
/// `Auto` mode, runtime detection via [`is_fresh_database`]. The enterprise
/// overlay (`migrations/postgres-enterprise/`) is NOT applied here — call
/// sites layer it under their own `#[cfg(feature = "enterprise")]` block
/// because `nanosiem-core` does not see the enterprise feature flag.
pub async fn run_postgres_migrations(pool: &PgPool) -> Result<(), MigrationError> {
    let mode = MigrationMode::from_env();

    // The macro path is resolved at compile time relative to the crate's
    // Cargo.toml (nanosiem-core/Cargo.toml), so `../migrations/postgres`
    // points to the workspace-root migrations directory.
    let mut open_migrator = sqlx::migrate!("../migrations/postgres");
    // ignore_missing(true) so this migrator tolerates the enterprise
    // overlay's applied rows (versions 9_000_001+) when present, plus any
    // future migrators that may share `_sqlx_migrations`.
    open_migrator.set_ignore_missing(true);

    let take_fresh_path = match mode {
        MigrationMode::Legacy => {
            info!("NANOSIEM_MIGRATION_MODE=legacy — skipping fresh-init detection");
            false
        }
        MigrationMode::Fresh => {
            warn!(
                "NANOSIEM_MIGRATION_MODE=fresh — forcing snapshot path; \
                 unsafe in production"
            );
            true
        }
        MigrationMode::Auto => match is_fresh_database(pool).await {
            Ok(fresh) => {
                info!(
                    fresh,
                    "Detected database state for migration mode (auto)"
                );
                fresh
            }
            Err(err) => {
                // Detection failure → degrade to legacy (the safe choice).
                // We log loudly so ops sees it, but we do NOT propagate;
                // the legacy path is exactly what we did before NAN-749.
                warn!(
                    error = %err,
                    "Fresh-database detection errored; falling back to legacy path"
                );
                false
            }
        },
    };

    if take_fresh_path {
        info!("Applying open-init snapshot (migrations/postgres-open/000_open_init.sql)");
        apply_open_init_snapshot(pool, snapshot_timeout_from_env()).await?;
        // Defense-in-depth: `tools/nan749_split_open_overlay.py` strips
        // `set_config('search_path', '', false)` from the snapshot at
        // generation time (load-bearing fix), but if a regenerated
        // snapshot ever ships with that line restored — or if a pool
        // connection reuses session state from elsewhere — RESET
        // search_path here ensures `public.*` resolves for the
        // subsequent backfill INSERTs and `migrator.run()`.
        sqlx::query("RESET search_path")
            .execute(pool)
            .await
            .map_err(MigrationError::SnapshotFailed)?;
        backfill_legacy_migration_history(pool, &open_migrator)
            .await
            .map_err(MigrationError::BackfillFailed)?;
        info!("Open-init snapshot applied; legacy history backfilled");
    }

    // NAN-926: self-heal the NAN-922 migration-185 rename collision before
    // sqlx::migrate! gets a chance to abort on the mismatched checksum. No-op
    // on fresh DBs (signal: _sqlx_migrations absent), DBs that already
    // applied the new 185 (signal: description mismatch), and DBs that have
    // already self-healed (signal: 187 row present).
    repair_nan922_185_collision(pool)
        .await
        .map_err(MigrationError::RepairFailed)?;

    info!("Running PostgreSQL migrations (sqlx::migrate!('../migrations/postgres'))");
    open_migrator.run(pool).await?;
    info!("PostgreSQL migrations complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied_rows(migrator: &Migrator) -> Vec<AppliedMigrationState> {
        migrator
            .iter()
            .map(|migration| AppliedMigrationState {
                version: migration.version,
                success: true,
                checksum: migration.checksum.to_vec(),
            })
            .collect()
    }

    #[test]
    fn serving_schema_check_rejects_a_pending_embedded_migration() {
        let migrator = sqlx::migrate!("../migrations/postgres");
        let latest = migrator.iter().last().expect("core migrations exist");
        let mut applied = applied_rows(&migrator);
        applied.retain(|row| row.version != latest.version);

        assert!(matches!(
            validate_migrator_is_current(&migrator, &applied, "core"),
            Err(SchemaCheckError::Pending { version, .. }) if version == latest.version
        ));
    }

    #[test]
    fn serving_schema_check_rejects_checksum_drift() {
        let migrator = sqlx::migrate!("../migrations/postgres");
        let mut applied = applied_rows(&migrator);
        applied.last_mut().expect("core migrations exist").checksum[0] ^= 0xff;

        assert!(matches!(
            validate_migrator_is_current(&migrator, &applied, "core"),
            Err(SchemaCheckError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn serving_schema_check_accepts_the_complete_embedded_set() {
        let migrator = sqlx::migrate!("../migrations/postgres");
        let applied = applied_rows(&migrator);
        validate_migrator_is_current(&migrator, &applied, "core").unwrap();
    }

    #[test]
    fn a_sync_standby_is_missing_only_when_commits_need_one_and_none_streams() {
        assert_eq!(missing_sync_standby_from("", 0, 0), None, "async replication");
        assert_eq!(
            missing_sync_standby_from("\"vm-6\"", 0, 0),
            Some("\"vm-6\"".to_string())
        );
        assert_eq!(missing_sync_standby_from("\"vm-6\"", 0, 1), None);
        assert_eq!(
            missing_sync_standby_from("\"vm-6\"", 1, 0),
            None,
            "rows this role cannot read are never treated as missing"
        );
    }

    #[test]
    fn snapshot_timeout_is_bounded_and_overridable() {
        let default = std::time::Duration::from_secs(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        assert_eq!(parse_snapshot_timeout(None), default);
        assert_eq!(parse_snapshot_timeout(Some("garbage")), default);
        assert_eq!(parse_snapshot_timeout(Some("0")), default, "0 must never mean forever");
        assert_eq!(parse_snapshot_timeout(Some("5")), default, "too short to apply the snapshot");
        assert_eq!(parse_snapshot_timeout(Some("999999")), default);
        assert_eq!(
            parse_snapshot_timeout(Some(" 1800 ")),
            std::time::Duration::from_secs(1800)
        );
    }

    #[test]
    fn migration_mode_from_env_parses_known_values() {
        // Note: these tests touch process env, so run them serially via
        // `cargo test -- --test-threads=1` if they ever flake. For now the
        // set of values is small and the parser is total.
        std::env::remove_var("NANOSIEM_MIGRATION_MODE");
        assert_eq!(MigrationMode::from_env(), MigrationMode::Auto);

        std::env::set_var("NANOSIEM_MIGRATION_MODE", "legacy");
        assert_eq!(MigrationMode::from_env(), MigrationMode::Legacy);

        std::env::set_var("NANOSIEM_MIGRATION_MODE", "FRESH");
        assert_eq!(MigrationMode::from_env(), MigrationMode::Fresh);

        std::env::set_var("NANOSIEM_MIGRATION_MODE", "garbage");
        assert_eq!(MigrationMode::from_env(), MigrationMode::Auto);

        std::env::remove_var("NANOSIEM_MIGRATION_MODE");
    }

    /// NAN-791: the backfill must skip migrations strictly above
    /// `OPEN_INIT_BASELINE_VERSION`. Otherwise post-baseline migrations
    /// get pre-marked applied and their bodies are silently swallowed on
    /// fresh tenants (originally surfaced as NAN-790's seed data being
    /// AWOL after deploy).
    #[test]
    fn migrations_to_backfill_excludes_post_baseline_versions() {
        let migrator = sqlx::migrate!("../migrations/postgres");

        for migration in migrations_to_backfill(&migrator) {
            assert!(
                migration.version <= OPEN_INIT_BASELINE_VERSION,
                "version {} leaked past baseline {} — backfill would swallow its body on fresh deploys",
                migration.version,
                OPEN_INIT_BASELINE_VERSION
            );
        }
    }

    /// NAN-791: the cutoff is only meaningful if there's at least one
    /// migration above the baseline. If this assertion fires, either the
    /// constant is stale (a snapshot regeneration absorbed everything) or
    /// the migrations directory is in a degenerate state.
    #[test]
    fn at_least_one_migration_lives_above_the_baseline() {
        let migrator = sqlx::migrate!("../migrations/postgres");

        let past_baseline = migrator
            .iter()
            .filter(|m| m.version > OPEN_INIT_BASELINE_VERSION)
            .count();

        assert!(
            past_baseline > 0,
            "no migrations past baseline {} — bump OPEN_INIT_BASELINE_VERSION to the new snapshot high-water mark, or this guard is the only thing keeping the filter honest",
            OPEN_INIT_BASELINE_VERSION
        );
    }

    /// NAN-926: the repair function looks up the poisoned row by its
    /// sqlx-derived description. That description is the slug taken from
    /// the renamed file at version 187 — if anyone ever renames
    /// `187_brand_rename_system_ai.sql`, the constant goes stale silently.
    /// This guard pins the constant against the embedded migrator so the
    /// build fails loudly instead.
    #[test]
    fn nan922_brand_rename_description_matches_embedded_187() {
        let migrator = sqlx::migrate!("../migrations/postgres");
        let m187 = migrator
            .iter()
            .find(|m| m.version == 187)
            .expect("embedded migrator must include version 187 (post-NAN-922 brand rename)");
        assert_eq!(
            m187.description.as_ref(),
            NAN922_BRAND_RENAME_DESCRIPTION,
            "187's description drifted from NAN922_BRAND_RENAME_DESCRIPTION \
             — the repair function will no-op against legitimately poisoned \
             tenants. Update the constant if 187 was intentionally renamed."
        );
    }

    /// NAN-791: every migration `<= OPEN_INIT_BASELINE_VERSION` that the
    /// binary embeds must be selected for backfill — a fresh tenant relies
    /// on those rows landing so `migrator.run()` treats the DDL the
    /// snapshot already applied as a no-op rather than re-running it and
    /// hitting "relation already exists" errors.
    #[test]
    fn migrations_to_backfill_covers_full_pre_baseline_range() {
        let migrator = sqlx::migrate!("../migrations/postgres");

        let expected: Vec<i64> = migrator
            .iter()
            .filter(|m| m.version <= OPEN_INIT_BASELINE_VERSION)
            .map(|m| m.version)
            .collect();
        let actual: Vec<i64> = migrations_to_backfill(&migrator)
            .map(|m| m.version)
            .collect();

        assert_eq!(
            expected, actual,
            "backfill set diverged from pre-baseline range — filter is wrong"
        );
    }

    /// Drop `--` line comments and `/* … */` block comments so the table
    /// extractors below only ever see executable SQL.
    ///
    /// NAN-2184: without this, English prose in a migration's header comment
    /// trips the keyword regexes. `270_credentials_use_permission.sql` says
    /// "…that already references one, only when it holds credentials:use",
    /// and `\bREFERENCES\s+(\w+)` happily captured `one` as a table name,
    /// failing the drift guard for a migration that touches nothing but
    /// `permissions`, `role_permissions` and `roles`.
    ///
    /// Single-quoted string literals are stepped over so a `--` or `/*` inside
    /// a literal is not mistaken for a comment opener. Doubled `''` escapes are
    /// handled by simply re-entering the literal on the next quote.
    fn strip_sql_comments(sql: &str) -> String {
        strip_noise(sql, false)
    }

    /// [`strip_sql_comments`] plus emptied string literals — the form the
    /// table-name extractors should see.
    ///
    /// NAN-2184: comment stripping alone is not enough, because migrations also
    /// carry English prose inside `COMMENT ON TABLE … IS '…'`. 271 says
    /// "…credential references live exclusively in source_configurations", so
    /// `\bREFERENCES\s+(\w+)` captured `live`. No pattern in `created_tables`
    /// or `referenced_tables` legitimately matches inside a literal, so the
    /// safest input is one with literal bodies removed.
    ///
    /// `guarded_tables` is the exception — its patterns read table names OUT of
    /// literals (`relname = 'foo'`) — so it uses [`strip_sql_comments`].
    ///
    /// TRADEOFF: DDL hidden in a literal — `EXECUTE 'CREATE TABLE …'`, dynamic
    /// SQL via `format()` — becomes invisible to the guard. No post-baseline
    /// core migration does that today (verified when this landed). A future
    /// migration that needs dynamic DDL must either avoid it or teach this
    /// function to unwrap the `EXECUTE` payload, or the drift check will
    /// silently pass on a table the open snapshot lacks.
    fn executable_sql(sql: &str) -> String {
        strip_noise(sql, true)
    }

    /// Byte scanner. Safe on UTF-8 input: every delimiter it looks for (`'`,
    /// `-`, `/`, `*`, `\n`) is ASCII, and UTF-8 continuation bytes are always
    /// >= 0x80, so a multi-byte character can never be mistaken for one. Bytes
    /// are copied through verbatim, so the output is still valid UTF-8.
    fn strip_noise(sql: &str, blank_literals: bool) -> String {
        let b = sql.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\'' => {
                    out.push(b'\'');
                    i += 1;
                    while i < b.len() {
                        if !blank_literals {
                            out.push(b[i]);
                        }
                        if b[i] == b'\'' {
                            if blank_literals {
                                out.push(b'\'');
                            }
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                b'-' if b.get(i + 1) == Some(&b'-') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                    // Keep the newline so `\b` boundaries either side survive.
                    out.push(b'\n');
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                        i += 1;
                    }
                    i = (i + 2).min(b.len());
                    out.push(b' ');
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).expect("byte-exact copy of UTF-8 input stays UTF-8")
    }

    /// Bare (schema-stripped, lowercased) table names that a chunk of SQL
    /// CREATEs. Used to model what tables exist on a fresh OPEN database.
    fn created_tables(sql: &str) -> std::collections::HashSet<String> {
        let sql = &executable_sql(sql);
        let re = regex::Regex::new(
            r"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)",
        )
        .unwrap();
        re.captures_iter(sql)
            .map(|c| c[1].to_lowercase())
            .collect()
    }

    /// Bare table names a chunk of SQL READS/WRITES in a way that requires the
    /// table to already exist: FK targets, ALTER TABLE, CREATE INDEX ... ON,
    /// and INSERT/UPDATE/DELETE targets. Deliberately conservative — anything
    /// matched here must resolve to a table that exists on open.
    fn referenced_tables(sql: &str) -> std::collections::HashSet<String> {
        let sql = &executable_sql(sql);
        let patterns = [
            r"(?i)\bREFERENCES\s+(?:public\.)?([a-z_][a-z0-9_]*)",
            r"(?i)\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)",
            r"(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?\S+\s+ON\s+(?:public\.)?([a-z_][a-z0-9_]*)",
            r"(?i)\bINSERT\s+INTO\s+(?:public\.)?([a-z_][a-z0-9_]*)",
            r"(?i)\bUPDATE\s+(?:public\.)?([a-z_][a-z0-9_]*)\s+SET\b",
            r"(?i)\bDELETE\s+FROM\s+(?:public\.)?([a-z_][a-z0-9_]*)",
        ];
        let mut out = std::collections::HashSet::new();
        for p in patterns {
            for c in regex::Regex::new(p).unwrap().captures_iter(sql) {
                out.insert(c[1].to_lowercase());
            }
        }
        out
    }

    /// Bare table names a migration existence-GUARDS before touching — e.g.
    /// `IF EXISTS (SELECT 1 FROM pg_class WHERE relname = 'foo')` or
    /// `to_regclass('public.foo') IS NOT NULL`. A reference wrapped in such a
    /// guard is a no-op on open (the table is absent), so it's safe and must
    /// not trip the drift check. 178_playbook_repo_rename is the canonical
    /// example. (Conservative: a guard anywhere in the migration exempts every
    /// reference to that table in it — fine for the all-or-nothing guard blocks
    /// these migrations actually use.)
    fn guarded_tables(sql: &str) -> std::collections::HashSet<String> {
        let sql = &strip_sql_comments(sql);
        let patterns = [
            r"(?i)\brelname\s*=\s*'(?:public\.)?([a-z_][a-z0-9_]*)'",
            r"(?i)\btablename\s*=\s*'(?:public\.)?([a-z_][a-z0-9_]*)'",
            r"(?i)\bto_regclass\s*\(\s*'(?:public\.)?([a-z_][a-z0-9_]*)'",
            r"(?i)\binformation_schema\.tables\b[^;]*?\btable_name\s*=\s*'([a-z_][a-z0-9_]*)'",
        ];
        let mut out = std::collections::HashSet::new();
        for p in patterns {
            for c in regex::Regex::new(p).unwrap().captures_iter(sql) {
                out.insert(c[1].to_lowercase());
            }
        }
        out
    }

    /// NAN-1502: the open-core snapshot-drift guard.
    ///
    /// `tools/nan749_split_open_overlay.py` deliberately strips enterprise
    /// tables (cases, notebooks, shadow_investigations, agent_model_config, …)
    /// from the open snapshot — they only exist once the enterprise overlay
    /// runs. A core (`migrations/postgres/`) migration ABOVE the baseline that
    /// references such a table therefore runs on the open fresh-init path
    /// where the table is absent and aborts EVERY fresh open-edition deploy
    /// (`relation "<t>" does not exist`). It sails through dev because
    /// enterprise/legacy DBs have the table from history.
    ///
    /// This bit us as NAN-1251 (cases, → NAN-1265) and again as NAN-1488
    /// (shadow_investigations, migrations 204/205/206) + the NAN-1501 bedrock
    /// fix (agent_model_config, 207) → NAN-1502. The fix for each was to move
    /// the migration into `migrations/postgres-enterprise/`.
    ///
    /// This guard models a fresh open DB (snapshot tables only) and walks the
    /// post-baseline core migrations, asserting every table they touch is
    /// either in the snapshot or created by an earlier post-baseline core
    /// migration. It runs in the normal test suite (no DB needed), so it fails
    /// at PR time instead of on a customer's first boot.
    /// NAN-2184: the drift guard used to read prose as SQL. Both real cases
    /// that broke it are pinned here — a `--` comment (migration 270) and a
    /// `COMMENT ON TABLE … IS '…'` literal (migration 271).
    #[test]
    fn table_extractors_ignore_comments_and_string_literals() {
        // `--` comment: "references one, only when…" is English, not a FK.
        let line_comment = "-- that already references one, only when it holds x\n\
             INSERT INTO permissions (id) VALUES ('a') ON CONFLICT DO NOTHING;";
        let refs = referenced_tables(line_comment);
        assert!(!refs.contains("one"), "prose in a -- comment read as a table: {refs:?}");
        assert!(refs.contains("permissions"), "real INSERT target lost: {refs:?}");

        // String literal: "references live exclusively in …" is English too.
        let in_literal = "COMMENT ON TABLE log_sources IS \
             'Transport connections and credential references live exclusively here';\n\
             ALTER TABLE log_sources DROP COLUMN foo;";
        let refs = referenced_tables(in_literal);
        assert!(!refs.contains("live"), "prose in a literal read as a table: {refs:?}");
        assert!(refs.contains("log_sources"), "real ALTER target lost: {refs:?}");

        // Block comments too.
        let block = "/* REFERENCES nope */ CREATE TABLE real_one (id int);";
        assert!(!referenced_tables(block).contains("nope"));
        assert!(created_tables(block).contains("real_one"));
    }

    /// A `--` inside a string literal is data, not a comment opener; stripping
    /// from it would swallow the rest of the statement and hide real tables.
    #[test]
    fn double_dash_inside_a_literal_does_not_start_a_comment() {
        let sql = "INSERT INTO settings (v) VALUES ('a -- not a comment');\n\
             ALTER TABLE alerts ADD COLUMN x int;";
        let refs = referenced_tables(sql);
        assert!(refs.contains("settings"), "{refs:?}");
        assert!(refs.contains("alerts"), "statement after the literal was swallowed: {refs:?}");
    }

    /// `guarded_tables` must keep reading names OUT of literals — that is how
    /// existence guards are expressed — so it only strips comments.
    #[test]
    fn guarded_tables_still_reads_names_from_literals() {
        let sql = "-- relname = 'decoy'\n\
             DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_class WHERE relname = 'cases') \
             THEN NULL; END IF; END $$;";
        let g = guarded_tables(sql);
        assert!(g.contains("cases"), "guard name lost: {g:?}");
        assert!(!g.contains("decoy"), "guard read from a comment: {g:?}");

        // The information_schema form (migration 426). A column lookup is not
        // a table guard.
        let g = guarded_tables(
            "IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = \
             current_schema() AND table_name = 'on_demand') THEN NULL; END IF; \
             SELECT 1 FROM information_schema.columns WHERE table_name = 'other';",
        );
        assert!(g.contains("on_demand"), "guard name lost: {g:?}");
        assert!(!g.contains("other"), "column lookup read as a table guard: {g:?}");
    }

    #[test]
    fn post_baseline_core_migrations_only_touch_open_tables() {
        let mut available = created_tables(OPEN_INIT_SNAPSHOT);
        let migrator = sqlx::migrate!("../migrations/postgres");

        let mut ordered: Vec<_> = migrator
            .iter()
            .filter(|m| m.version > OPEN_INIT_BASELINE_VERSION)
            .collect();
        ordered.sort_by_key(|m| m.version);

        for m in ordered {
            let created = created_tables(m.sql.as_str());
            let guarded = guarded_tables(m.sql.as_str());
            for t in referenced_tables(m.sql.as_str()) {
                if guarded.contains(&t) {
                    continue;
                }
                assert!(
                    available.contains(&t) || created.contains(&t),
                    "Open fresh-init snapshot drift (NAN-1502): core migration {} touches \
                     table `{}`, which is not in the open snapshot (000_open_init.sql) nor \
                     created by a post-baseline core migration. If `{}` is enterprise-stripped \
                     (see ENTERPRISE_TABLES in tools/nan749_split_open_overlay.py), move this \
                     migration to migrations/postgres-enterprise/; otherwise add the table to \
                     the open snapshot.",
                    m.version, t, t
                );
            }
            available.extend(created);
        }
    }

    /// NAN-5056: a table that a post-baseline OPEN migration creates is, by
    /// definition, open schema. If the snapshot splitter still lists it in
    /// `ENTERPRISE_TABLES`, the next `000_open_init.sql` regeneration strips it
    /// again while the creating migration stays marked applied — the exact
    /// drift that hid `match_reviews` and `siem_health_finding_suppressions`
    /// from every fresh open install.
    ///
    /// The splitter is stripped from the public mirror, so only a genuinely
    /// absent file skips the check.
    #[test]
    fn tables_created_by_open_migrations_are_not_split_as_enterprise() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tools/nan749_split_open_overlay.py");
        let splitter = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipping: snapshot splitter absent (stripped mirror)");
                return;
            }
            Err(err) => panic!("read {path}: {err}"),
        };
        let start = splitter
            .find("ENTERPRISE_TABLES = {")
            .expect("splitter declares ENTERPRISE_TABLES");
        let end = start + splitter[start..].find("\n}").expect("ENTERPRISE_TABLES set closes");
        let block: String = splitter[start..end]
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let enterprise: std::collections::HashSet<String> = regex::Regex::new(r#""([a-z_][a-z0-9_]*)""#)
            .unwrap()
            .captures_iter(&block)
            .map(|c| c[1].to_string())
            .collect();
        assert!(
            enterprise.contains("tuning_notifications"),
            "ENTERPRISE_TABLES parse returned an implausible set: {enterprise:?}"
        );

        let migrator = sqlx::migrate!("../migrations/postgres");
        let mut restored = std::collections::BTreeSet::new();
        for m in migrator.iter().filter(|m| m.version > OPEN_INIT_BASELINE_VERSION) {
            for table in created_tables(m.sql.as_str()) {
                if enterprise.contains(&table) {
                    restored.insert(format!("{} (core {})", table, m.version));
                }
            }
        }
        assert!(
            restored.is_empty(),
            "open migrations create tables the snapshot splitter would strip as enterprise: \
             {restored:?}. Remove them from ENTERPRISE_TABLES in \
             tools/nan749_split_open_overlay.py."
        );
    }

    #[test]
    fn patch_enterprise_overlay_migrator_widens_9000049_and_9000095_preserving_checksums() {
        use sqlx::migrate::{Migration, MigrationType};

        let sql_49 = "ALTER TABLE marketplace_catalog\n\
            DROP CONSTRAINT IF EXISTS marketplace_catalog_execution_backend_check;\n\
            ALTER TABLE marketplace_catalog\n\
            ADD CONSTRAINT marketplace_catalog_execution_backend_check\n\
            CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector'));";
        let sql_50 = "CREATE TABLE IF NOT EXISTS untouched_table (id UUID PRIMARY KEY);";
        let sql_95 = "ALTER TABLE marketplace_catalog\n\
            DROP CONSTRAINT IF EXISTS marketplace_catalog_execution_backend_check;\n\
            ALTER TABLE marketplace_catalog\n\
            ADD CONSTRAINT marketplace_catalog_execution_backend_check\n\
            CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector', 'lookup'));";

        let orig_49 = Migration::new(
            9000049,
            "integration instances".into(),
            MigrationType::Simple,
            sql_49.into_sql_str(),
            false,
        );
        let orig_50 = Migration::new(
            9000050,
            "untouched overlay".into(),
            MigrationType::Simple,
            sql_50.into_sql_str(),
            false,
        );
        let orig_95 = Migration::new(
            9000095,
            "marketplace lookup backend".into(),
            MigrationType::Simple,
            sql_95.into_sql_str(),
            false,
        );

        let expected_49_checksum = orig_49.checksum.clone();
        let expected_50_checksum = orig_50.checksum.clone();
        let expected_95_checksum = orig_95.checksum.clone();

        let mut migrator = Migrator::with_migrations(vec![orig_49, orig_50, orig_95]);
        patch_enterprise_overlay_migrator(&mut migrator);

        let superset = "CHECK (execution_backend IN ('deno', 'native', 'identity', 'collector', 'lookup', 'bulk_feed'));";

        let m49 = migrator.iter().find(|m| m.version == 9000049).unwrap();
        assert_eq!(m49.checksum, expected_49_checksum, "9000049 checksum must remain untouched");
        assert!(m49.sql.as_str().contains(superset), "9000049 SQL must emit 6-value superset");
        assert!(
            !m49.sql.as_str().contains("('deno', 'native', 'identity', 'collector');"),
            "9000049 SQL must no longer narrow execution_backend"
        );

        let m95 = migrator.iter().find(|m| m.version == 9000095).unwrap();
        assert_eq!(m95.checksum, expected_95_checksum, "9000095 checksum must remain untouched");
        assert!(m95.sql.as_str().contains(superset), "9000095 SQL must emit 6-value superset");
        assert!(
            !m95.sql.as_str().contains("('deno', 'native', 'identity', 'collector', 'lookup');"),
            "9000095 SQL must no longer narrow execution_backend"
        );

        let m50 = migrator.iter().find(|m| m.version == 9000050).unwrap();
        assert_eq!(m50.checksum, expected_50_checksum, "untouched checksum must remain untouched");
        assert_eq!(m50.sql.as_str(), sql_50, "untouched migration SQL must remain byte-for-byte identical");
    }
}
