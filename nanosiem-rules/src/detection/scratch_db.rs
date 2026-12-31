// SPDX-License-Identifier: AGPL-3.0-or-later

//! A migrated PostgreSQL database of its own for one test, on the server named
//! by `NANOSIEM_TEST_DATABASE_URL` (needs `NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1`).

use sqlx::PgPool;
use uuid::Uuid;

pub(crate) struct ScratchDb {
    pub pool: PgPool,
    name: String,
}

impl ScratchDb {
    pub async fn create() -> Self {
        let url = nanosiem_test_db::require_pg_url();
        nanosiem_test_db::assert_destructive_opt_in("scratch database tests");
        let name = format!("nano_rules_{}", Uuid::new_v4().simple());
        // sql-lint: allow (test only; the name is a fixed prefix and a UUID)
        admin(&url, format!("CREATE DATABASE {name}")).await;
        let pool = nanosiem_test_db::connect_pg(
            nanosiem_test_db::pg_pool_options(30),
            &nanosiem_test_db::with_database(&url, &name),
        )
        .await;
        nanosiem_core::db::run_postgres_migrations(&pool).await.expect("migrations");
        Self { pool, name }
    }

    /// Call at the end of the test; a panicking test leaves its database behind.
    pub async fn drop(self) {
        self.pool.close().await;
        // sql-lint: allow (test only; the name `create` built)
        admin(&nanosiem_test_db::require_pg_url(), format!("DROP DATABASE {} WITH (FORCE)", self.name)).await;
    }
}

async fn admin(url: &str, sql: String) {
    let pool = nanosiem_test_db::connect_pg(nanosiem_test_db::pg_pool_options(1), url).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await.expect("scratch database statement");
    pool.close().await;
}

/// Run on a 16 MB stack: a rule's nested search futures overflow the default
/// 2 MB test thread in unoptimized builds.
pub(crate) fn run(test: impl std::future::Future<Output = ()> + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(test))
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}
