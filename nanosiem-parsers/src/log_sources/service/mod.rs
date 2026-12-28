// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log Source service for business logic
//!
//! Handles validation, deployment, and lifecycle management of log sources.
//!
//! Organized into focused submodules:
//! - `crud` — Create, read, update, delete operations
//! - `status` — Enable, disable, toggle operations
//! - `validation` — VRL validation and testing
//! - `deployment` — Deploy, undeploy, deploy_all operations
//! - `health` — Health metrics and ingestion history
//! - `versioning` — Version management, publish, revert, draft status
//! - `helpers` — Parser conversion utilities

mod crud;
pub use crud::DeletedLogSource;
mod deployment;
mod health;
mod helpers;
mod nanostore;
pub use nanostore::{NanostorePipelineBatchLockGuard, NanostorePipelineLockGuard};
pub mod ocsf_attestation;
pub use ocsf_attestation::{OcsfGateInput, OcsfGateOutcome, OcsfPrecheck};
pub mod pipe;
mod status;
mod validation;
pub use validation::bound_live_test_samples;
mod versioning;

#[cfg(test)]
#[path = "match_field_tests.rs"]
mod match_field_tests;

#[cfg(test)]
#[path = "identity_guard_tests.rs"]
mod identity_guard_tests;

#[cfg(test)]
#[path = "draft_status_tests.rs"]
mod draft_status_tests;

#[cfg(test)]
#[path = "canonical_source_type_tests.rs"]
mod canonical_source_type_tests;

use clickhouse::Client as ClickHouseClient;
use sqlx::PgPool;
use std::sync::Arc;
use thiserror::Error;

use super::repository::{LogSourceRepository, LogSourceRepositoryError};
use super::version_repository::{LogSourceVersionError, LogSourceVersionRepository};
use nanosiem_core::db::DualPool;
use crate::parsers::{VectorConfigError, VectorConfigManager, VrlValidator};

#[derive(Error, Debug)]
pub enum LogSourceServiceError {
    #[error("Repository error: {0}")]
    RepositoryError(#[from] LogSourceRepositoryError),
    #[error("Invalid VRL: {0}")]
    InvalidVrl(String),
    /// Every parser-test worker is busy (NAN-5234): retry shortly (HTTP 429).
    #[error("{0}")]
    ParserTestBusy(String),
    /// NAN-5401: a save, publish or deploy waited the full
    /// `BOUNDED_VALIDATION_MAX_WAIT` for a parser validation worker slot.
    /// Nothing was judged invalid; retry (HTTP 503).
    #[error("{0}")]
    ValidationBusy(String),
    #[error("Invalid source type: {0}")]
    InvalidSourceType(String),
    #[error("Invalid source config: {0}")]
    InvalidSourceConfig(String),
    /// NAN-5839: the timezone setting is not an IANA zone name or a
    /// supported fixed offset (see [`nanosiem_core::timezone::normalize_source_timezone`]).
    #[error("{0}")]
    InvalidTimezone(String),
    /// NAN-2158: `match_field` names a COLUMN in generated ClickHouse SQL, so a
    /// non-identifier value is an injection payload, not a typo.
    #[error("Invalid match_field: {0}")]
    InvalidMatchField(String),
    /// NAN-2311: the requested name generates a Vector identifier another log
    /// source already owns. Distinct from a duplicate NAME — the names differ
    /// visibly, which is exactly why the plain `UNIQUE(name)` lets it through
    /// and the generated namespace does not.
    #[error("{0}")]
    NameCollision(String),
    #[error("Log source must be validated before enabling")]
    NotValidated,
    /// NAN-5789: a fetch log source (kafka, aws_s3, gcp_pubsub,
    /// azure_event_hubs) saved without a usable `dispatch_source_config_id`.
    /// Such a source cannot render, so it is refused at save (HTTP 400 with a
    /// field error), drafts included.
    #[error("{message}")]
    MissingSourceConfiguration { field: &'static str, message: String },
    #[error("Vector config error: {0}")]
    VectorConfigError(#[from] VectorConfigError),
    #[error("VRL validation failed: {0}")]
    VrlValidationFailed(String),
    #[error("Vector validation failed: {0}")]
    VectorValidationFailed(String),
    #[error("Deployment failed: {0}")]
    DeploymentFailed(String),
    #[error("Reload failed")]
    ReloadFailed,
    /// NAN-5079: an OCSF parser generation was refused at publish/deploy:
    /// a sample failed, the payload is over limit, or no receipt exists.
    #[error("OCSF validation failed: {0}")]
    OcsfValidationFailed(String),
    #[error("Rollback failed: {0}")]
    RollbackFailed(String),
    #[error("Version error: {0}")]
    VersionError(#[from] LogSourceVersionError),
}

/// NAN-5678: how long a delete waits for other deletes to share its Vector
/// reload. Short next to the reload itself (tens of seconds to minutes with
/// many parsers deployed), long enough to catch a client deleting in parallel.
const DELETE_BATCH_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

/// Log source service for managing log sources
#[derive(Clone)]
pub struct LogSourceService {
    pool: PgPool,
    ch_client: Option<ClickHouseClient>,
    /// Schema profile the live test lab and Nano Pipe samples read raw
    /// messages under (`validation.rs::fetch_recent_messages`). NAN-5347: the
    /// sample read used the pool's UDM `logs` table unconditionally, so on an
    /// OCSF install "test against live data" never found a sample. Resolved
    /// once at construction, like every other env-derived profile read.
    schema: nanosiem_core::schema::SchemaId,
    /// Carried through to LogSourceRepository so rollup-backed reads pick
    /// the `_distributed` wrapper in cluster mode (NAN-734).
    table_names: nanosiem_core::db::TableNames,
    vector_config: Arc<VectorConfigManager>,
    vrl_validator: Arc<VrlValidator>,
    /// NAN-5678: concurrent deletes share one render and one Vector reload
    /// (`crud.rs::delete_many`). Shared by every clone of the service.
    delete_batcher: Arc<crate::log_sources::change_batch::ChangeBatcher<uuid::Uuid, Result<crud::DeletedLogSource, crud::BatchFailure>>>,
    /// NAN-5889: passing verdicts of [`Self::validate_vrl`], shared by every
    /// clone of the service, so a publish does not compile the same parser
    /// again after its save or its OCSF gate did.
    valid_vrl_memo: Arc<validation::ValidVrlMemo>,
}

impl LogSourceService {
    /// Create with DualPool and a config manager shared with `ParserService`.
    ///
    /// NAN-2297: this is the ONLY constructor, deliberately. It used to have a
    /// `with_dual_pool_and_config_dir` sibling that built its own
    /// `VectorConfigManager` from a path — which gave this service a private
    /// deploy mutex while it staged into the same directory as `ParserService`
    /// and `SourceConfigService`. Two mutexes, zero mutual exclusion, and a
    /// concurrent publish and parser deploy able to prune each other's promoted
    /// files. Taking the manager by `Arc` makes that miswiring unrepresentable
    /// rather than merely discouraged: there is no way to construct this service
    /// with a lock nobody else holds.
    pub fn with_dual_pool_and_vector_config(
        dual_pool: &DualPool,
        vector_config: Arc<VectorConfigManager>,
    ) -> Self {
        Self {
            pool: dual_pool.postgres().clone(),
            ch_client: Some(dual_pool.clickhouse().clone()),
            schema: nanosiem_core::schema::active_profile_from_env()
                .map(|p| p.id())
                .unwrap_or(nanosiem_core::schema::SchemaId::Udm),
            table_names: dual_pool.table_names(),
            vector_config,
            vrl_validator: Arc::new(VrlValidator::new()),
            delete_batcher: Arc::new(crate::log_sources::change_batch::ChangeBatcher::new(DELETE_BATCH_WINDOW)),
            valid_vrl_memo: Arc::new(validation::ValidVrlMemo::new(validation::VALID_VRL_MEMO_CAPACITY)),
        }
    }

    fn repository(&self) -> LogSourceRepository {
        if let Some(ref ch_client) = self.ch_client {
            LogSourceRepository::with_clickhouse(
                self.pool.clone(),
                ch_client.clone(),
                self.table_names.clone(),
            )
        } else {
            LogSourceRepository::new(self.pool.clone())
        }
    }

    fn version_repository(&self) -> LogSourceVersionRepository {
        LogSourceVersionRepository::new(self.pool.clone())
    }
}
