// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rule Version Manager for AI Detection Auto-Tuning
//!
//! Manages detection rule versioning for tracking changes and enabling reverts:
//! - Creates new versions when tuning is applied
//! - Retrieves active and historical versions
//! - Activates specific versions
//! - Reverts to previous versions with audit trail
//! - Tracks version metadata (author, reason, proposal link)

use chrono::{Duration, Utc};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use super::{RuleVersion, VersionChangeReason};

// Enterprise AI-tuning rollbacks of a tuning log (plan, lock/validate, mark
// reverted). A child module so the open-core mirror strip removes the source,
// not just the build (NAN-5281).
#[cfg(feature = "enterprise")]
#[path = "versions_tuning_revert.rs"]
mod tuning_revert;
#[cfg(feature = "enterprise")]
pub use tuning_revert::TuningRevertPlan;

/// Errors that can occur during version management operations
#[derive(Error, Debug)]
pub enum VersionManagerError {
    #[error("Database error: {0}")]
    DatabaseError(String),

    #[error("Rule not found: {0}")]
    RuleNotFound(Uuid),

    #[error("Version not found: {0}")]
    VersionNotFound(i32),

    #[error("No active version found for rule: {0}")]
    NoActiveVersion(Uuid),

    #[error("Invalid version data: {0}")]
    InvalidVersionData(String),

    #[error("Version conflict: {0}")]
    VersionConflict(String),

    #[error("Tuning log not found: {0}")]
    TuningLogNotFound(Uuid),

    #[error("Tuning log cannot be reverted: {0}")]
    TuningLogNotRevertible(Uuid),
}

/// Attempt threshold at which a failing runtime-sync job escalates to a slow
/// 15-minute capped retry cadence and emits a `Critical` system-health alert.
///
/// Transient storage/infrastructure outages NEVER stop automatic claiming so
/// rules recover automatically as soon as storage returns. Only rows carrying
/// an explicit `[poison]` deterministic-failure marker stop automatic claims
/// once they reach [`MAX_RUNTIME_SYNC_ATTEMPTS`].
pub const MAX_RUNTIME_SYNC_ATTEMPTS: i32 = 10;

/// Prefix stamped onto `last_error` when a runtime-sync failure is proven to be
/// a deterministic poison error (e.g. permanently invalid rule syntax) rather
/// than a transient infrastructure outage.
pub const RUNTIME_SYNC_POISON_PREFIX: &str = "[poison] ";

/// Returns `true` once a runtime-sync job has reached the escalation threshold.
pub const fn is_runtime_sync_dead_letter(attempts: i32) -> bool {
    attempts >= MAX_RUNTIME_SYNC_ATTEMPTS
}

/// Returns `true` when a runtime-sync error is deterministic/unrecoverable without
/// an operator editing the rule (syntax/schema error), as opposed to a transient
/// storage outage that must keep retrying at capped slow backoff.
pub fn is_deterministic_runtime_sync_poison(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    if lower.contains("timeout")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("temporarily unavailable")
        || lower.contains("memory_limit_exceeded")
        || lower.contains("503")
        || lower.contains("502")
        || lower.contains("504")
    {
        return false;
    }
    lower.starts_with("[poison]")
        || lower.contains("syntax_error")
        || lower.contains("unknown_identifier")
        || lower.contains("type_mismatch")
        || lower.contains("invalid rule query")
}

const CLAIM_PENDING_RUNTIME_SYNC_SQL: &str = r#"
SELECT rule_id, desired_version_id
FROM detection_rule_runtime_sync_jobs
WHERE NOT (attempts >= $1 AND COALESCE(last_error, '') LIKE '[poison]%')
  AND (status = 'pending'
       OR updated_at <= NOW() - (
           CASE
               WHEN attempts >= $1 THEN INTERVAL '15 minutes'
               ELSE INTERVAL '5 seconds' * LEAST(attempts, 60)
           END
       ))
  AND (claimed_by IS NULL OR claimed_at < NOW() - INTERVAL '5 minutes')
ORDER BY updated_at
FOR UPDATE SKIP LOCKED
LIMIT 1
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRevertResult {
    pub version_id: i32,
    pub changed: bool,
    /// True only when this request replayed an already-committed tuning-log revert.
    pub replayed: bool,
    /// The PostgreSQL rollback committed, but the real-time execution view still
    /// needs to be reconciled to this version.
    pub runtime_sync_required: bool,
    /// This caller owns the persisted reconciliation lease and may rebuild the view.
    pub runtime_sync_claimed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRuntimeSync {
    pub rule_id: Uuid,
    pub desired_version_id: i32,
}

impl From<sqlx::Error> for VersionManagerError {
    fn from(err: sqlx::Error) -> Self {
        VersionManagerError::DatabaseError(err.to_string())
    }
}

fn same_rule_content(left: &RuleVersion, right: &RuleVersion) -> bool {
    left.query == right.query
        && left.name == right.name
        && left.description == right.description
        && left.severity == right.severity
}

fn rule_row_matches_target(
    query: &str,
    name: &str,
    description: &Option<String>,
    severity: &str,
    target: &RuleVersion,
) -> bool {
    query == target.query
        && name == target.name
        && description == &target.description
        && severity == target.severity
}

/// Compact snapshot of a rule's pre-mutation state used to backfill `v1`
/// (`initial_creation`) inside an already-locked version-write transaction.
#[derive(Debug, Clone)]
pub(crate) struct RuleVersionBaseline {
    pub query: String,
    pub name: String,
    pub description: Option<String>,
    pub severity: String,
    pub enabled: bool,
    pub created_at: chrono::DateTime<Utc>,
}

impl RuleVersionBaseline {
    pub(crate) fn from_version(version: &RuleVersion) -> Self {
        Self {
            query: version.query.clone(),
            name: version.name.clone(),
            description: version.description.clone(),
            severity: version.severity.clone(),
            enabled: version.enabled,
            created_at: version.created_at,
        }
    }
}

/// Rule version manager service
#[derive(Clone)]
pub struct RuleVersionManager {
    pg_pool: PgPool,
}

impl RuleVersionManager {
    /// Create a new rule version manager
    pub fn new(pg_pool: PgPool) -> Self {
        Self { pg_pool }
    }

    /// Insert a new version inside a caller-owned transaction that already holds
    /// `FOR UPDATE` on `detection_rules` for `version.rule_id`.
    ///
    /// When the rule has zero rows in `detection_rule_versions` and `baseline` is
    /// provided, first backfills `v1` (`initial_creation`) preserving
    /// `baseline.created_at` (marking `v1` active only when `version.is_active` is
    /// false so the rule can never enter a 0-active state), then inserts `version`
    /// as `v2`.
    pub(crate) async fn insert_version_with_baseline_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        baseline: Option<&RuleVersionBaseline>,
        version: &RuleVersion,
    ) -> Result<i32, sqlx::Error> {
        let current_max: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0)
             FROM detection_rule_versions
             WHERE rule_id = $1",
        )
        .bind(version.rule_id)
        .fetch_one(&mut **tx)
        .await?;

        let next_version_number = if current_max == 0 {
            if let Some(base) = baseline {
                // Keep the backfilled v1 active if the incoming version is non-active
                // so a rule can never end up with zero active version rows.
                let baseline_active = !version.is_active;
                sqlx::query(
                    "INSERT INTO detection_rule_versions (
                        rule_id, version_number, query, name, description, severity,
                        enabled, is_active, created_at, created_by, change_reason,
                        tuning_proposal_id, reverted_from_version
                    ) VALUES ($1, 1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, NULL, NULL)",
                )
                .bind(version.rule_id)
                .bind(&base.query)
                .bind(&base.name)
                .bind(&base.description)
                .bind(&base.severity)
                .bind(base.enabled)
                .bind(baseline_active)
                .bind(base.created_at)
                .bind(VersionChangeReason::InitialCreation.to_string())
                .execute(&mut **tx)
                .await?;
                2
            } else {
                1
            }
        } else {
            current_max + 1
        };

        // The rule-row lock serializes all version writers. Deactivate and
        // insert in the same transaction so an insert failure rolls back the
        // deactivation instead of committing a zero-active state.
        if version.is_active {
            sqlx::query(
                "UPDATE detection_rule_versions
                 SET is_active = false
                 WHERE rule_id = $1",
            )
            .bind(version.rule_id)
            .execute(&mut **tx)
            .await?;
        }

        sqlx::query_scalar(
            "INSERT INTO detection_rule_versions (
                rule_id, version_number, query, name, description, severity,
                enabled, is_active, created_by, change_reason,
                tuning_proposal_id, reverted_from_version
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id",
        )
        .bind(version.rule_id)
        .bind(next_version_number)
        .bind(&version.query)
        .bind(&version.name)
        .bind(&version.description)
        .bind(&version.severity)
        .bind(version.enabled)
        .bind(version.is_active)
        .bind(version.created_by)
        .bind(&version.change_reason)
        .bind(version.tuning_proposal_id)
        .bind(version.reverted_from_version)
        .fetch_one(&mut **tx)
        .await
    }

    /// Create a new version for a detection rule
    ///
    /// This method creates a new version entry with incremented version number,
    /// preserving all rule metadata and tracking the change reason.
    ///
    /// # Arguments
    /// * `version` - The version data to create
    ///
    /// # Returns
    /// * `i32` - The ID of the created version
    ///
    /// # Errors
    /// * `RuleNotFound` - If the rule doesn't exist
    /// * `DatabaseError` - If the database operation fails
    pub async fn create_version(&self, version: RuleVersion) -> Result<i32, VersionManagerError> {
        self.create_version_with_baseline(None, version).await
    }

    /// Create a new version for a detection rule, atomically snapshotting an
    /// inactive `v1` (`initial_creation`) baseline first if the rule currently
    /// has zero rows in `detection_rule_versions`.
    ///
    /// Preserves the pre-mutation state (and `baseline.created_at`) on
    /// legacy/imported rules that lacked a `v1` snapshot so the first edit
    /// becomes `v2` and remains revertible.
    pub async fn create_version_with_baseline(
        &self,
        baseline: Option<RuleVersion>,
        version: RuleVersion,
    ) -> Result<i32, VersionManagerError> {
        let mut tx = self.pg_pool.begin().await?;

        // Every rule-version writer takes the same parent-row lock. This makes
        // MAX+1 allocation safe and serializes active-version replacement.
        let locked_rule: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM detection_rules WHERE id = $1 FOR UPDATE")
                .bind(version.rule_id)
                .fetch_optional(&mut *tx)
                .await?;

        if locked_rule.is_none() {
            return Err(VersionManagerError::RuleNotFound(version.rule_id));
        }

        let baseline_snapshot = baseline.as_ref().map(RuleVersionBaseline::from_version);
        let version_id = Self::insert_version_with_baseline_in_tx(
            &mut tx,
            baseline_snapshot.as_ref(),
            &version,
        )
        .await?;

        tx.commit().await?;

        Ok(version_id)
    }

    /// Seed an active `v1` (`initial_creation`) snapshot if and only if the rule
    /// currently has zero rows in `detection_rule_versions`. Returns `Some(id)`
    /// when seeded, or `None` when version history already exists.
    pub async fn ensure_initial_version(
        &self,
        initial: RuleVersion,
    ) -> Result<Option<i32>, VersionManagerError> {
        let mut tx = self.pg_pool.begin().await?;

        let locked_rule: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM detection_rules WHERE id = $1 FOR UPDATE")
                .bind(initial.rule_id)
                .fetch_optional(&mut *tx)
                .await?;

        if locked_rule.is_none() {
            return Err(VersionManagerError::RuleNotFound(initial.rule_id));
        }

        let current_max: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0)
             FROM detection_rule_versions
             WHERE rule_id = $1",
        )
        .bind(initial.rule_id)
        .fetch_one(&mut *tx)
        .await?;

        if current_max > 0 {
            tx.commit().await?;
            return Ok(None);
        }

        let version_id: i32 = sqlx::query_scalar(
            "INSERT INTO detection_rule_versions (
                rule_id, version_number, query, name, description, severity,
                enabled, is_active, created_at, created_by, change_reason,
                tuning_proposal_id, reverted_from_version
            ) VALUES ($1, 1, $2, $3, $4, $5, $6, true, $7, $8, $9, NULL, NULL)
            RETURNING id",
        )
        .bind(initial.rule_id)
        .bind(&initial.query)
        .bind(&initial.name)
        .bind(&initial.description)
        .bind(&initial.severity)
        .bind(initial.enabled)
        .bind(initial.created_at)
        .bind(initial.created_by)
        .bind(VersionChangeReason::InitialCreation.to_string())
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Some(version_id))
    }

    /// Get the active version for a detection rule
    ///
    /// # Arguments
    /// * `rule_id` - UUID of the detection rule
    ///
    /// # Returns
    /// * `RuleVersion` - The active version
    ///
    /// # Errors
    /// * `NoActiveVersion` - If no active version exists
    /// * `RuleNotFound` - If the rule doesn't exist
    pub async fn get_active_version(
        &self,
        rule_id: Uuid,
    ) -> Result<RuleVersion, VersionManagerError> {
        let row = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE rule_id = $1 AND is_active = true
            "#,
        )
        .bind(rule_id)
        .fetch_optional(&self.pg_pool)
        .await?;

        match row {
            Some(row) => Ok(RuleVersion {
                id: row.get("id"),
                rule_id: row.get("rule_id"),
                version_number: row.get("version_number"),
                query: row.get("query"),
                name: row.get("name"),
                description: row.get("description"),
                severity: row.get("severity"),
                enabled: row.get("enabled"),
                is_active: row.get("is_active"),
                created_at: row.get("created_at"),
                created_by: row.get("created_by"),
                change_reason: row.get("change_reason"),
                tuning_proposal_id: row.get("tuning_proposal_id"),
                reverted_from_version: row.get("reverted_from_version"),
            }),
            None => Err(VersionManagerError::NoActiveVersion(rule_id)),
        }
    }

    /// Get all versions for a detection rule
    ///
    /// Returns versions in descending order by version number (newest first).
    ///
    /// # Arguments
    /// * `rule_id` - UUID of the detection rule
    ///
    /// # Returns
    /// * `Vec<RuleVersion>` - List of all versions
    pub async fn get_version_history(
        &self,
        rule_id: Uuid,
    ) -> Result<Vec<RuleVersion>, VersionManagerError> {
        let rows = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE rule_id = $1
            ORDER BY version_number DESC
            "#,
        )
        .bind(rule_id)
        .fetch_all(&self.pg_pool)
        .await?;

        let versions = rows
            .into_iter()
            .map(|row| RuleVersion {
                id: row.get("id"),
                rule_id: row.get("rule_id"),
                version_number: row.get("version_number"),
                query: row.get("query"),
                name: row.get("name"),
                description: row.get("description"),
                severity: row.get("severity"),
                enabled: row.get("enabled"),
                is_active: row.get("is_active"),
                created_at: row.get("created_at"),
                created_by: row.get("created_by"),
                change_reason: row.get("change_reason"),
                tuning_proposal_id: row.get("tuning_proposal_id"),
                reverted_from_version: row.get("reverted_from_version"),
            })
            .collect();

        Ok(versions)
    }

    /// Activate a specific version of a detection rule
    ///
    /// This method deactivates all other versions and marks the specified
    /// version as active. It also updates the main detection_rules table
    /// to reflect the activated version.
    ///
    /// # Arguments
    /// * `rule_id` - UUID of the detection rule
    /// * `version_id` - ID of the version to activate
    ///
    /// # Errors
    /// * `VersionNotFound` - If the version doesn't exist
    /// * `RuleNotFound` - If the rule doesn't exist
    pub async fn activate_version(
        &self,
        rule_id: Uuid,
        version_id: i32,
    ) -> Result<(), VersionManagerError> {
        // Start a transaction
        let mut tx = self.pg_pool.begin().await?;

        // A deleted (archived) rule is never rewritten (NAN-5672).
        let locked_rule: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM detection_rules WHERE id = $1 AND archived = FALSE FOR UPDATE",
        )
                .bind(rule_id)
                .fetch_optional(&mut *tx)
                .await?;
        if locked_rule.is_none() {
            return Err(VersionManagerError::RuleNotFound(rule_id));
        }

        // Verify the version exists and belongs to the rule
        let row = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE id = $1 AND rule_id = $2
            "#,
        )
        .bind(version_id)
        .bind(rule_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(VersionManagerError::VersionNotFound(version_id))?;

        let version = RuleVersion {
            id: row.get("id"),
            rule_id: row.get("rule_id"),
            version_number: row.get("version_number"),
            query: row.get("query"),
            name: row.get("name"),
            description: row.get("description"),
            severity: row.get("severity"),
            enabled: row.get("enabled"),
            is_active: row.get("is_active"),
            created_at: row.get("created_at"),
            created_by: row.get("created_by"),
            change_reason: row.get("change_reason"),
            tuning_proposal_id: row.get("tuning_proposal_id"),
            reverted_from_version: row.get("reverted_from_version"),
        };

        // Deactivate all versions for this rule
        sqlx::query(
            "UPDATE detection_rule_versions 
             SET is_active = false 
             WHERE rule_id = $1",
        )
        .bind(rule_id)
        .execute(&mut *tx)
        .await?;

        // Activate the specified version
        sqlx::query(
            "UPDATE detection_rule_versions 
             SET is_active = true 
             WHERE id = $1",
        )
        .bind(version_id)
        .execute(&mut *tx)
        .await?;

        // Update the main detection_rules table with the activated version
        // Note: archived/mode (which replaced the old 'enabled' column) are not changed
        // during version activation — rule enablement is managed separately
        sqlx::query(
            "UPDATE detection_rules
             SET query = $1, name = $2, description = $3, severity = $4
             WHERE id = $5",
        )
        .bind(&version.query)
        .bind(&version.name)
        .bind(&version.description)
        .bind(&version.severity)
        .bind(rule_id)
        .execute(&mut *tx)
        .await?;

        // Commit the transaction
        tx.commit().await?;

        Ok(())
    }

    /// Revert a detection rule to a previous version
    ///
    /// This method creates a new version entry marking it as a revert,
    /// activates the previous version, and disables auto-tuning for 7 days.
    ///
    /// # Arguments
    /// * `rule_id` - UUID of the detection rule
    /// * `version_id` - ID of the version to revert to
    /// * `reverted_by` - User UUID performing the revert
    ///
    /// # Returns
    /// The version created (or reused) for the revert and its reconciliation state.
    ///
    /// # Errors
    /// * `VersionNotFound` - If the version doesn't exist
    /// * `RuleNotFound` - If the rule doesn't exist
    pub async fn revert_to_version(
        &self,
        rule_id: Uuid,
        version_id: i32,
        reverted_by: Uuid,
    ) -> Result<VersionRevertResult, VersionManagerError> {
        self.revert_to_version_inner(rule_id, version_id, reverted_by, None, None, None)
            .await
    }

    /// Revert while claiming any required runtime reconciliation for this node.
    pub async fn revert_to_version_claimed(
        &self,
        rule_id: Uuid,
        version_id: i32,
        reverted_by: Uuid,
        sync_owner: &str,
        expected_rule_mode: &str,
        expected_detection_mode: &str,
    ) -> Result<VersionRevertResult, VersionManagerError> {
        self.revert_to_version_inner(
            rule_id,
            version_id,
            reverted_by,
            None,
            Some(sync_owner),
            Some((expected_rule_mode, expected_detection_mode)),
        )
        .await
    }

    async fn revert_to_version_inner(
        &self,
        rule_id: Uuid,
        version_id: i32,
        reverted_by: Uuid,
        // Only enterprise AI tuning passes a tuning log to mark reverted.
        #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
        tuning_log: Option<(Uuid, String)>,
        runtime_sync_owner: Option<&str>,
        expected_modes: Option<(&str, &str)>,
    ) -> Result<VersionRevertResult, VersionManagerError> {
        let _runtime_lock =
            crate::detection::materialized_view::acquire_rule_runtime_lock(&self.pg_pool, rule_id)
                .await?;
        // Start a transaction
        let mut tx = self.pg_pool.begin().await?;

        // Serialize reverts and version-number allocation for this rule. The
        // actual rule row is authoritative; version history can lag imports.
        let locked_rule = sqlx::query(
            r#"
            SELECT query, name, description, severity, mode, detection_mode
            FROM detection_rules
            -- A deleted (archived) rule is never rewritten (NAN-5672).
            WHERE id = $1 AND archived = FALSE
            FOR UPDATE
            "#,
        )
        .bind(rule_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(VersionManagerError::RuleNotFound(rule_id))?;
        let locked_query: String = locked_rule.get("query");
        let locked_name: String = locked_rule.get("name");
        let locked_description: Option<String> = locked_rule.get("description");
        let locked_severity: String = locked_rule.get("severity");
        let rule_mode: String = locked_rule.get("mode");
        let detection_mode: String = locked_rule.get("detection_mode");
        if let Some((expected_rule_mode, expected_detection_mode)) = expected_modes {
            if rule_mode != expected_rule_mode || detection_mode != expected_detection_mode {
                return Err(VersionManagerError::VersionConflict(
                    "Rule execution mode changed while the rollback was being validated"
                        .to_string(),
                ));
            }
        }

        // Enterprise AI tuning: lock and validate the tuning log being reverted
        // (an already-committed revert replays instead).
        #[cfg(feature = "enterprise")]
        if let Some((log_id, _)) = tuning_log.as_ref() {
            if let Some(replayed) = tuning_revert::lock_and_check_tuning_log(
                &mut tx,
                rule_id,
                version_id,
                *log_id,
                runtime_sync_owner,
            )
            .await?
            {
                tx.commit().await?;
                return Ok(replayed);
            }
        }

        // Get the version to revert to
        let row = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE id = $1 AND rule_id = $2
            "#,
        )
        .bind(version_id)
        .bind(rule_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(VersionManagerError::VersionNotFound(version_id))?;

        let target_version = RuleVersion {
            id: row.get("id"),
            rule_id: row.get("rule_id"),
            version_number: row.get("version_number"),
            query: row.get("query"),
            name: row.get("name"),
            description: row.get("description"),
            severity: row.get("severity"),
            enabled: row.get("enabled"),
            is_active: row.get("is_active"),
            created_at: row.get("created_at"),
            created_by: row.get("created_by"),
            change_reason: row.get("change_reason"),
            tuning_proposal_id: row.get("tuning_proposal_id"),
            reverted_from_version: row.get("reverted_from_version"),
        };

        // Get the current active version
        let current_version_row = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE rule_id = $1 AND is_active = true
            ORDER BY version_number DESC
            LIMIT 1
            FOR UPDATE
            "#,
        )
        .bind(rule_id)
        .fetch_optional(&mut *tx)
        .await?;

        let current_version = current_version_row.map(|row| RuleVersion {
            id: row.get("id"),
            rule_id: row.get("rule_id"),
            version_number: row.get("version_number"),
            query: row.get("query"),
            name: row.get("name"),
            description: row.get("description"),
            severity: row.get("severity"),
            enabled: row.get("enabled"),
            is_active: row.get("is_active"),
            created_at: row.get("created_at"),
            created_by: row.get("created_by"),
            change_reason: row.get("change_reason"),
            tuning_proposal_id: row.get("tuning_proposal_id"),
            reverted_from_version: row.get("reverted_from_version"),
        });

        let actual_matches_target = rule_row_matches_target(
            &locked_query,
            &locked_name,
            &locked_description,
            &locked_severity,
            &target_version,
        );
        let already_active = actual_matches_target
            && current_version
                .as_ref()
                .is_some_and(|current| same_rule_content(current, &target_version));
        let (revert_version_id, changed) = if already_active {
            (current_version.as_ref().expect("checked above").id, false)
        } else {
            let next_version_number: i32 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(version_number), 0) + 1
                 FROM detection_rule_versions
                 WHERE rule_id = $1",
            )
            .bind(rule_id)
            .fetch_one(&mut *tx)
            .await?;

            let revert_version_id: i32 = sqlx::query_scalar(
                "INSERT INTO detection_rule_versions (
                    rule_id, version_number, query, name, description, severity,
                    enabled, is_active, created_by, change_reason,
                    tuning_proposal_id, reverted_from_version
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, $8, $9, $10, $11)
                RETURNING id",
            )
            .bind(rule_id)
            .bind(next_version_number)
            .bind(&target_version.query)
            .bind(&target_version.name)
            .bind(&target_version.description)
            .bind(&target_version.severity)
            .bind(target_version.enabled)
            .bind(Some(reverted_by))
            .bind(VersionChangeReason::Revert.to_string())
            .bind(target_version.tuning_proposal_id)
            .bind(current_version.as_ref().map(|version| version.id))
            .fetch_one(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE detection_rule_versions
                 SET is_active = false
                 WHERE rule_id = $1",
            )
            .bind(rule_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE detection_rule_versions SET is_active = true WHERE id = $1")
                .bind(revert_version_id)
                .execute(&mut *tx)
                .await?;

            // archived/mode are intentionally unchanged; lifecycle is managed separately.
            sqlx::query(
                "UPDATE detection_rules
                 SET query = $1, name = $2, description = $3, severity = $4,
                     updated_at = NOW()
                 WHERE id = $5",
            )
            .bind(&target_version.query)
            .bind(&target_version.name)
            .bind(&target_version.description)
            .bind(&target_version.severity)
            .bind(rule_id)
            .execute(&mut *tx)
            .await?;

            (revert_version_id, true)
        };

        #[cfg(feature = "enterprise")]
        if let Some((log_id, reason)) = tuning_log {
            tuning_revert::mark_tuning_log_reverted(
                &mut tx,
                log_id,
                &reason,
                reverted_by,
                version_id,
                revert_version_id,
            )
            .await?;
        }

        // Disable auto-tuning for 7 days only when the revert actually changed
        // the rule (no-op reverts such as reverting across a hints/pause-only
        // version must not silently suppress auto-tuning).
        if changed {
            let disabled_until = Utc::now() + Duration::days(7);
            sqlx::query(
                "UPDATE detection_rules
                 SET auto_tuning_disabled_until = CASE
                        WHEN auto_tuning_disabled_until IS NULL
                             OR auto_tuning_disabled_until < $1 THEN $1
                        ELSE auto_tuning_disabled_until
                     END
                 WHERE id = $2",
            )
            .bind(disabled_until)
            .bind(rule_id)
            .execute(&mut *tx)
            .await?;
        }

        if detection_mode == "real-time" && changed {
            sqlx::query(
                r#"
                INSERT INTO detection_rule_runtime_sync_jobs (
                    rule_id, desired_version_id, status, attempts,
                    claimed_by, claimed_at, last_error
                )
                VALUES (
                    $1, $2, 'pending', 0, $3::TEXT,
                    CASE WHEN $3::TEXT IS NULL THEN NULL ELSE NOW() END,
                    NULL
                )
                ON CONFLICT (rule_id) DO UPDATE SET
                    desired_version_id = EXCLUDED.desired_version_id,
                    status = 'pending',
                    attempts = 0,
                    claimed_by = EXCLUDED.claimed_by,
                    claimed_at = EXCLUDED.claimed_at,
                    last_error = NULL,
                    updated_at = NOW()
                "#,
            )
            .bind(rule_id)
            .bind(revert_version_id)
            .bind(runtime_sync_owner)
            .execute(&mut *tx)
            .await?;
        } else if detection_mode != "real-time" {
            sqlx::query("DELETE FROM detection_rule_runtime_sync_jobs WHERE rule_id = $1")
                .bind(rule_id)
                .execute(&mut *tx)
                .await?;
        }

        if let Some(owner) = runtime_sync_owner {
            sqlx::query(
                r#"
                UPDATE detection_rule_runtime_sync_jobs
                SET claimed_by = $3, claimed_at = NOW(), updated_at = NOW()
                WHERE rule_id = $1 AND desired_version_id = $2
                  AND (claimed_by IS NULL OR claimed_by = $3
                       OR claimed_at < NOW() - INTERVAL '5 minutes')
                "#,
            )
            .bind(rule_id)
            .bind(revert_version_id)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        }

        let runtime_job: Option<Option<String>> = sqlx::query_scalar(
            "SELECT claimed_by FROM detection_rule_runtime_sync_jobs
             WHERE rule_id = $1 AND desired_version_id = $2",
        )
        .bind(rule_id)
        .bind(revert_version_id)
        .fetch_optional(&mut *tx)
        .await?;
        let runtime_sync_required = runtime_job.is_some();
        let runtime_sync_claimed = runtime_sync_owner.is_some_and(|owner| {
            runtime_job.as_ref().and_then(|claim| claim.as_deref()) == Some(owner)
        });

        // Commit the transaction
        tx.commit().await?;

        Ok(VersionRevertResult {
            version_id: revert_version_id,
            changed,
            replayed: false,
            runtime_sync_required,
            runtime_sync_claimed,
        })
    }

    /// Claim one pending real-time reconciliation job using a stale-safe lease.
    ///
    /// Rows that have reached [`MAX_RUNTIME_SYNC_ATTEMPTS`] are excluded
    /// (dead-lettered) so a poison DDL failure cannot spin forever.
    pub async fn claim_pending_runtime_sync(
        &self,
        owner: &str,
    ) -> Result<Option<PendingRuntimeSync>, VersionManagerError> {
        let mut tx = self.pg_pool.begin().await?;
        let row = sqlx::query(CLAIM_PENDING_RUNTIME_SYNC_SQL)
            .bind(MAX_RUNTIME_SYNC_ATTEMPTS)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let pending = PendingRuntimeSync {
            rule_id: row.get("rule_id"),
            desired_version_id: row.get("desired_version_id"),
        };
        sqlx::query(
            r#"
            UPDATE detection_rule_runtime_sync_jobs
            SET claimed_by = $3, claimed_at = NOW(), updated_at = NOW()
            WHERE rule_id = $1 AND desired_version_id = $2
            "#,
        )
        .bind(pending.rule_id)
        .bind(pending.desired_version_id)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(pending))
    }

    /// Queue reconciliation for a rule update whose PostgreSQL write committed
    /// but whose external runtime DDL failed or timed out.
    pub async fn enqueue_runtime_sync(
        &self,
        rule_id: Uuid,
        desired_version_id: i32,
    ) -> Result<(), VersionManagerError> {
        let affected = sqlx::query(
            r#"
            INSERT INTO detection_rule_runtime_sync_jobs (
                rule_id, desired_version_id, status, attempts,
                claimed_by, claimed_at, last_error
            )
            SELECT $1, $2, 'pending', 0, NULL, NULL, NULL
            FROM detection_rules
            WHERE id = $1
            ON CONFLICT (rule_id) DO UPDATE SET
                desired_version_id = EXCLUDED.desired_version_id,
                status = 'pending',
                attempts = 0,
                claimed_by = NULL,
                claimed_at = NULL,
                last_error = NULL,
                updated_at = NOW()
            "#,
        )
        .bind(rule_id)
        .bind(desired_version_id)
        .execute(&self.pg_pool)
        .await?
        .rows_affected();
        if affected == 0 {
            return Err(VersionManagerError::RuleNotFound(rule_id));
        }
        Ok(())
    }

    /// Renew a reconciliation lease before an external DDL attempt.
    pub async fn renew_runtime_sync_lease(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
    ) -> Result<bool, VersionManagerError> {
        Ok(sqlx::query(
            "UPDATE detection_rule_runtime_sync_jobs
             SET claimed_at = NOW(), updated_at = NOW()
             WHERE rule_id = $1 AND desired_version_id = $2 AND claimed_by = $3",
        )
        .bind(pending.rule_id)
        .bind(pending.desired_version_id)
        .bind(owner)
        .execute(&self.pg_pool)
        .await?
        .rows_affected()
            == 1)
    }

    /// Complete only when the caller owns the lease and PostgreSQL still has
    /// the exact rule revision whose DDL was rendered.
    pub async fn complete_runtime_sync(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
        expected_rule_revision: chrono::DateTime<Utc>,
    ) -> Result<bool, VersionManagerError> {
        let completed = sqlx::query(
            "DELETE FROM detection_rule_runtime_sync_jobs job
             USING detection_rules rule
             WHERE job.rule_id = $1
               AND job.desired_version_id = $2
               AND job.claimed_by = $3
               AND rule.id = job.rule_id
               AND rule.updated_at = $4",
        )
        .bind(pending.rule_id)
        .bind(pending.desired_version_id)
        .bind(owner)
        .bind(expected_rule_revision)
        .execute(&self.pg_pool)
        .await?
        .rows_affected()
            == 1;
        if completed {
            let health = nanosiem_core::system_health::SystemHealthRepository::new(self.pg_pool.clone());
            let _ = health
                .resolve_by_dedup_key(&format!(
                    "detection:runtime_sync:dead_letter:{}",
                    pending.rule_id
                ))
                .await;
        }
        Ok(completed)
    }

    /// Complete an orphan-view cleanup after the PostgreSQL rule was deleted.
    pub async fn complete_deleted_runtime_sync(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
    ) -> Result<bool, VersionManagerError> {
        let completed = sqlx::query(
            "DELETE FROM detection_rule_runtime_sync_jobs
             WHERE rule_id = $1 AND desired_version_id = $2 AND claimed_by = $3
               AND NOT EXISTS (SELECT 1 FROM detection_rules WHERE id = $1)",
        )
        .bind(pending.rule_id)
        .bind(pending.desired_version_id)
        .bind(owner)
        .execute(&self.pg_pool)
        .await?
        .rows_affected()
            == 1;
        if completed {
            let health = nanosiem_core::system_health::SystemHealthRepository::new(self.pg_pool.clone());
            let _ = health
                .resolve_by_dedup_key(&format!(
                    "detection:runtime_sync:dead_letter:{}",
                    pending.rule_id
                ))
                .await;
        }
        Ok(completed)
    }

    /// Record a failed reconciliation and release it for distributed retry.
    ///
    /// Transient infrastructure/storage failures ALWAYS continue retrying at a
    /// slow 15-minute capped backoff once `attempts` reaches
    /// [`MAX_RUNTIME_SYNC_ATTEMPTS`] while raising a deduplicated `Critical`
    /// system-health alert (auto-resolved on completion). Only deterministic
    /// poison errors (`[poison]`) halt automatic retries at the attempt cap.
    pub async fn fail_runtime_sync(
        &self,
        pending: &PendingRuntimeSync,
        owner: &str,
        error: &str,
    ) -> Result<bool, VersionManagerError> {
        let is_poison = is_deterministic_runtime_sync_poison(error);
        let stored_error = if is_poison && !error.starts_with(RUNTIME_SYNC_POISON_PREFIX) {
            format!("{RUNTIME_SYNC_POISON_PREFIX}{error}")
        } else {
            error.to_string()
        };
        let attempts: Option<i32> = sqlx::query_scalar(
            r#"
            UPDATE detection_rule_runtime_sync_jobs
            SET status = 'failed', attempts = attempts + 1,
                claimed_by = NULL, claimed_at = NULL,
                last_error = LEFT($4, 2000), updated_at = NOW()
            WHERE rule_id = $1 AND desired_version_id = $2 AND claimed_by = $3
            RETURNING attempts
            "#,
        )
        .bind(pending.rule_id)
        .bind(pending.desired_version_id)
        .bind(owner)
        .bind(&stored_error)
        .fetch_optional(&self.pg_pool)
        .await?;

        let Some(attempts) = attempts else {
            return Ok(false);
        };

        if is_runtime_sync_dead_letter(attempts) {
            if is_poison {
                tracing::error!(
                    rule_id = %pending.rule_id,
                    desired_version_id = pending.desired_version_id,
                    attempts,
                    max_attempts = MAX_RUNTIME_SYNC_ATTEMPTS,
                    "Detection rule runtime sync job quarantined after deterministic poison error; update or revert rule to re-trigger"
                );
                metrics::counter!(
                    "nano_poison_batch_dead_letter_total",
                    "queue" => "rule_runtime_sync",
                )
                .increment(1);
            } else {
                tracing::error!(
                    rule_id = %pending.rule_id,
                    desired_version_id = pending.desired_version_id,
                    attempts,
                    "Detection rule runtime sync failing repeatedly on transient error; continuing at 15m capped backoff until storage recovers"
                );
            }
            let health = nanosiem_core::system_health::SystemHealthRepository::new(self.pg_pool.clone());
            let (title, summary) = if is_poison {
                (
                    "Detection rule runtime sync quarantined after repeated poison failures",
                    format!(
                        "Real-time detection rule {} (version {}) hit a deterministic runtime error {} time(s) \
                         and was quarantined at the {} attempt cap. Last error: {}",
                        pending.rule_id,
                        pending.desired_version_id,
                        attempts,
                        MAX_RUNTIME_SYNC_ATTEMPTS,
                        nanosiem_core::db::pg_text::pg_safe_error_text(&stored_error),
                    ),
                )
            } else {
                (
                    "Detection rule runtime sync stalled on repeated transient failures",
                    format!(
                        "Real-time detection rule {} (version {}) has failed runtime reconciliation {} time(s) \
                         and is retrying at 15-minute capped backoff until storage recovers. Last error: {}",
                        pending.rule_id,
                        pending.desired_version_id,
                        attempts,
                        nanosiem_core::db::pg_text::pg_safe_error_text(&stored_error),
                    ),
                )
            };
            let mut event = nanosiem_core::system_health::PublishHealthEvent::new(
                format!("detection:runtime_sync:dead_letter:{}", pending.rule_id),
                nanosiem_core::system_health::HealthCategory::Integration,
                nanosiem_core::system_health::HealthSeverity::Critical,
                title,
                summary,
                "rule_runtime_sync",
                "rule_version_manager",
            );
            event.resource_type = "detection_rule".to_string();
            event.resource_id = Some(pending.rule_id.to_string());
            event.remediation = Some(
                "Inspect the rule query and storage runtime logs. Transient outages recover automatically; for deterministic syntax errors, edit or revert the rule to reset attempts."
                    .to_string(),
            );
            if let Err(err) = health.publish(&event).await {
                tracing::debug!(
                    rule_id = %pending.rule_id,
                    error = %err,
                    "Best-effort system health publish for stalled/quarantined runtime sync failed"
                );
            }
        }

        Ok(true)
    }

    /// Get a specific version by ID
    ///
    /// # Arguments
    /// * `version_id` - ID of the version to retrieve
    ///
    /// # Returns
    /// * `RuleVersion` - The requested version
    ///
    /// # Errors
    /// * `VersionNotFound` - If the version doesn't exist
    pub async fn get_version(&self, version_id: i32) -> Result<RuleVersion, VersionManagerError> {
        let row = sqlx::query(
            r#"
            SELECT 
                id, rule_id, version_number, query, name, description,
                severity, enabled, is_active, created_at,
                created_by, change_reason, tuning_proposal_id,
                reverted_from_version
            FROM detection_rule_versions
            WHERE id = $1
            "#,
        )
        .bind(version_id)
        .fetch_optional(&self.pg_pool)
        .await?;

        match row {
            Some(row) => Ok(RuleVersion {
                id: row.get("id"),
                rule_id: row.get("rule_id"),
                version_number: row.get("version_number"),
                query: row.get("query"),
                name: row.get("name"),
                description: row.get("description"),
                severity: row.get("severity"),
                enabled: row.get("enabled"),
                is_active: row.get("is_active"),
                created_at: row.get("created_at"),
                created_by: row.get("created_by"),
                change_reason: row.get("change_reason"),
                tuning_proposal_id: row.get("tuning_proposal_id"),
                reverted_from_version: row.get("reverted_from_version"),
            }),
            None => Err(VersionManagerError::VersionNotFound(version_id)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_manager_error_display() {
        let err = VersionManagerError::RuleNotFound(Uuid::now_v7());
        assert!(err.to_string().contains("Rule not found"));

        let err = VersionManagerError::VersionNotFound(123);
        assert!(err.to_string().contains("Version not found"));

        let err = VersionManagerError::NoActiveVersion(Uuid::now_v7());
        assert!(err.to_string().contains("No active version found"));
    }

    #[test]
    fn idempotent_revert_requires_identical_mutated_rule_content() {
        let base = RuleVersion {
            id: 1,
            rule_id: Uuid::now_v7(),
            version_number: 1,
            query: "source_type=windows".to_string(),
            name: "Rule".to_string(),
            description: Some("Description".to_string()),
            severity: "high".to_string(),
            enabled: true,
            is_active: true,
            created_at: Utc::now(),
            created_by: None,
            change_reason: "edit".to_string(),
            tuning_proposal_id: None,
            reverted_from_version: None,
        };
        let mut target = base.clone();
        target.id = 2;
        target.version_number = 2;
        assert!(same_rule_content(&base, &target));

        target.severity = "low".to_string();
        assert!(!same_rule_content(&base, &target));

        assert!(!rule_row_matches_target(
            "source_type=linux",
            &base.name,
            &base.description,
            &base.severity,
            &base,
        ));
    }

    #[test]
    fn runtime_sync_dead_letter_cap_is_enforced_in_claim_query() {
        assert!(MAX_RUNTIME_SYNC_ATTEMPTS >= 3);
        assert!(!is_runtime_sync_dead_letter(0));
        assert!(!is_runtime_sync_dead_letter(MAX_RUNTIME_SYNC_ATTEMPTS - 1));
        assert!(is_runtime_sync_dead_letter(MAX_RUNTIME_SYNC_ATTEMPTS));
        assert!(is_runtime_sync_dead_letter(MAX_RUNTIME_SYNC_ATTEMPTS + 5));
        assert!(
            CLAIM_PENDING_RUNTIME_SYNC_SQL.contains("LIKE '[poison]%'")
                && CLAIM_PENDING_RUNTIME_SYNC_SQL.contains("INTERVAL '15 minutes'"),
            "claim query must quarantine deterministic poison rows while continuing slow-backoff retries on transient outages"
        );
        assert!(is_deterministic_runtime_sync_poison("Code: 62. SYNTAX_ERROR: bad query"));
        assert!(!is_deterministic_runtime_sync_poison("HTTP 503 connection refused timeout"));
    }

    // `revert_migration_persists_results_and_runtime_reconciliation` used to live
    // here. It `include_str!`s an ENTERPRISE migration (9000031), and the open-core
    // mirror strips `migrations/postgres-enterprise/` — so in the mirror this file
    // still compiled under `cargo check` but its test target did not, which took
    // down every unit test in `nanosiem-core` for anyone cloning the public repo.
    // Moved to `tests/tuning_revert_integration.rs`, which the strip drops whole.
    // Nothing enterprise-only may be `include_str!`d from `src/` — not even under
    // `#[cfg(test)]`. See NAN-2205.
}
