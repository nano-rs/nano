// SPDX-License-Identifier: AGPL-3.0-or-later

//! Database connection pool management

use sqlx::postgres::{PgPool, PgPoolOptions};
use std::time::Duration;
use thiserror::Error;

use super::DatabaseConfig;

/// Database connection errors
#[derive(Error, Debug)]
pub enum DatabaseError {
    #[error("Failed to connect to database: {0}")]
    ConnectionError(#[from] sqlx::Error),
    #[error("Database health check failed: {0}")]
    HealthCheckError(String),
}

/// Configure per-connection OLTP session defaults on a PostgreSQL pool:
/// 1. When `write_key_id` is present, declares the active credential write key
///    for the rotation write-fence trigger (NAN-4933).
/// 2. Disables PostgreSQL LLVM JIT (`SET jit = off`) on a best-effort basis so
///    complex visibility / aggregation queries over 50k+ row OLTP tables never
///    burn 1.5-3s compiling LLVM IR for a sub-10ms query. Best-effort ignores
///    errors on restricted connection proxies (e.g., PgBouncer transaction mode).
pub(crate) fn apply_oltp_session_hooks(
    pool_options: PgPoolOptions,
    write_key_id: Option<String>,
) -> PgPoolOptions {
    pool_options.after_connect(move |conn, _meta| {
        let write_key_id = write_key_id.clone();
        Box::pin(async move {
            if let Some(key_id) = write_key_id {
                sqlx::query("SELECT set_config($1, $2, false)")
                    .bind(crate::crypto::rotation::WRITE_KEY_SETTING)
                    .bind(key_id)
                    .execute(&mut *conn)
                    .await?;
            }
            let _ = sqlx::query("SET jit = off").execute(&mut *conn).await;
            Ok(())
        })
    })
}

/// Database connection pool wrapper with health check support
#[derive(Clone)]
pub struct Database {
    pool: PgPool,
}

impl Database {
    /// Create a new database connection pool
    pub async fn new(config: &DatabaseConfig) -> Result<Self, DatabaseError> {
        super::tls_provider::install_default_crypto_provider();
        let mut pool_options = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(Duration::from_secs(config.connect_timeout_secs))
            .idle_timeout(Duration::from_secs(config.idle_timeout_secs))
            .test_before_acquire(config.test_before_acquire);

        // Set max lifetime if configured
        if config.max_lifetime_secs > 0 {
            pool_options = pool_options.max_lifetime(Duration::from_secs(config.max_lifetime_secs));
        }

        // NAN-4933: declare this process's credential write key (the write
        // fence refuses undeclared secret writes once enforced), and disable
        // PG LLVM JIT on OLTP control-plane connections in one `after_connect`.
        let write_key_id = crate::crypto::EncryptionService::process_ring()
            .ok()
            .map(|cipher| cipher.active_key_id().to_owned());
        pool_options = apply_oltp_session_hooks(pool_options, write_key_id);

        let connect_options = super::slow_query::pg_connect_options_from_url(&config.url)?;
        let pool = pool_options.connect_with(connect_options).await?;

        Ok(Self { pool })
    }

    /// Connect to database using a URL string with default settings
    pub async fn connect(url: &str) -> Result<Self, DatabaseError> {
        let config = DatabaseConfig {
            url: url.to_string(),
            ..Default::default()
        };
        Self::new(&config).await
    }

    /// Get a reference to the underlying connection pool
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Check if the database connection is healthy
    pub async fn health_check(&self) -> Result<(), DatabaseError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| DatabaseError::HealthCheckError(e.to_string()))?;
        Ok(())
    }

    /// Close all connections in the pool
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
