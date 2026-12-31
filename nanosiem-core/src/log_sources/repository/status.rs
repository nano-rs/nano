// SPDX-License-Identifier: AGPL-3.0-or-later

//! Status operations for log sources (enable, disable, validation, deploy markers)

use std::collections::HashSet;

use uuid::Uuid;

use super::helpers::row_to_log_source;
use super::{LogSourceRepository, LogSourceRepositoryError};
use crate::log_sources::types::LogSource;

/// Pre-computed OCSF sample-validation receipt stamped atomically inside the
/// same `UPDATE log_sources` statement / transaction as forged activation or
/// active publish (`NAN-6239`), eliminating the two-transaction gap with
/// `log_sources_updated_at`.
///
/// The `expected_extension_*` fields are matched against the row-locked tuple
/// inside PostgreSQL so a concurrent extension edit between pre-computation
/// and commit fails closed (omitting the receipt rather than stamping a wrong
/// hash) without rolling back the live promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgedOcsfAttestation<'a> {
    pub schema_version: &'a str,
    pub parser_sha256: &'a str,
    pub sample_sha256: &'a str,
    pub sample_count: i32,
    pub expected_extension_enabled: bool,
    pub expected_extension_vrl: Option<&'a str>,
}

impl LogSourceRepository {
    /// Whether this exact parser generation already passed nano's OCSF sample
    /// gate (NAN-5079). The receipt stores no customer event content.
    pub async fn has_ocsf_validation_attestation(
        &self,
        id: Uuid,
        schema_version: &str,
        parser_sha256: &str,
    ) -> Result<bool, LogSourceRepositoryError> {
        let present = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (\
                SELECT 1 FROM log_sources \
                WHERE id = $1 \
                  AND ocsf_validation_schema_version = $2 \
                  AND ocsf_validation_parser_sha256 = $3 \
                  AND ocsf_validation_sample_count > 0 \
                  AND ocsf_validated_at IS NOT NULL\
            )",
        )
        .bind(id)
        .bind(schema_version)
        .bind(parser_sha256)
        .fetch_one(&self.pool)
        .await?;
        Ok(present)
    }

    /// Advance the sample-validation receipt for a parser generation after
    /// every supplied sample passed VRL execution and OCSF validation.
    ///
    /// Returns the row's new `updated_at`: the `log_sources_updated_at`
    /// trigger bumps it on this write like on any other, so a caller that
    /// pinned the revision it checked must continue at the returned one
    /// (NAN-5297: publish used to CAS against the pre-receipt revision and
    /// 409'd against its own write).
    ///
    /// NAN-6239: never mutates `deployed_at` (preserving
    /// `active_parser_published_at` / NAN-6222); pending-deploy detection reads
    /// `pipeline_updated_at`, which PostgreSQL's
    /// `log_sources_pipeline_updated_at` trigger leaves untouched on
    /// attestation-only writes.
    ///
    /// With `expected_updated_at`, the write is a compare-and-swap against the
    /// revision the caller validated: a concurrent edit in between is
    /// `StaleVersion`, never a receipt stamped onto a generation nobody checked.
    pub async fn set_ocsf_validation_attestation(
        &self,
        id: Uuid,
        schema_version: &str,
        parser_sha256: &str,
        sample_sha256: &str,
        sample_count: i32,
        expected_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<chrono::DateTime<chrono::Utc>, LogSourceRepositoryError> {
        let updated_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar(SET_OCSF_VALIDATION_ATTESTATION_SQL)
                .bind(id)
                .bind(schema_version)
                .bind(parser_sha256)
                .bind(sample_sha256)
                .bind(sample_count)
                .bind(expected_updated_at)
                .fetch_optional(&self.pool)
                .await?;
        match updated_at {
            Some(updated_at) => Ok(updated_at),
            None => {
                // Classify the miss only; the CAS above already refused it.
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM log_sources WHERE id = $1)")
                        .bind(id)
                        .fetch_one(&self.pool)
                        .await?;
                if exists {
                    Err(LogSourceRepositoryError::StaleVersion(id))
                } else {
                    Err(LogSourceRepositoryError::NotFound(id.to_string()))
                }
            }
        }
    }

    /// The stored OCSF receipt, if any: (schema version, parser fingerprint,
    /// sample count, validated at).
    pub async fn ocsf_validation_attestation(
        &self,
        id: Uuid,
    ) -> Result<Option<(String, String, i32, chrono::DateTime<chrono::Utc>)>, LogSourceRepositoryError>
    {
        let row = sqlx::query_as::<_, (Option<String>, Option<String>, Option<i32>, Option<chrono::DateTime<chrono::Utc>>)>(
            "SELECT ocsf_validation_schema_version, ocsf_validation_parser_sha256, \
                    ocsf_validation_sample_count, ocsf_validated_at \
             FROM log_sources WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;
        Ok(match row {
            (Some(version), Some(parser), Some(count), Some(at)) => Some((version, parser, count, at)),
            _ => None,
        })
    }

    /// Enable a log source
    pub async fn enable(&self, id: Uuid) -> Result<LogSource, LogSourceRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET enabled = true
            WHERE id = $1
            RETURNING id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        Ok(row_to_log_source(&row))
    }

    /// Disable a log source
    pub async fn disable(&self, id: Uuid) -> Result<LogSource, LogSourceRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET enabled = false
            WHERE id = $1
            RETURNING id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        Ok(row_to_log_source(&row))
    }

    /// Set validation status in a single atomic CTE.
    ///
    /// NAN-6239: no-ops via `IS DISTINCT FROM` when `(validated, validation_error)`
    /// are already equal to the stored values so re-validating an already-validated
    /// source never fires `log_sources_updated_at` (and only costs one DB
    /// round-trip). Never modifies `deployed_at` or `pipeline_updated_at`.
    pub async fn set_validation_status(
        &self,
        id: Uuid,
        validated: bool,
        error: Option<&str>,
    ) -> Result<(), LogSourceRepositoryError> {
        let exists: bool = sqlx::query_scalar(SET_VALIDATION_STATUS_SQL)
            .bind(id)
            .bind(validated)
            .bind(error)
            .fetch_one(&self.pool)
            .await?;

        if !exists {
            return Err(LogSourceRepositoryError::NotFound(id.to_string()));
        }

        Ok(())
    }

    /// Mark as deployed
    pub async fn mark_deployed(&self, id: Uuid) -> Result<(), LogSourceRepositoryError> {
        let result = sqlx::query(
            "UPDATE log_sources SET deployed = true, deployed_at = NOW(), \
             first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END) \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(LogSourceRepositoryError::NotFound(id.to_string()));
        }

        Ok(())
    }

    /// Mark every ENABLED source that isn't yet deployed as deployed. NAN-1275:
    /// a Vector deploy regenerates the whole config from ALL enabled sources, so
    /// they go live together — not just the one that triggered the deploy. Only
    /// flips `deployed = false` rows (leaves already-deployed sources'
    /// `deployed_at` untouched so the "edited since deploy" drift indicator is
    /// preserved). Returns the number of sources flipped.
    pub async fn mark_enabled_deployed(&self) -> Result<u64, LogSourceRepositoryError> {
        let result = sqlx::query(
            "UPDATE log_sources SET deployed = true, deployed_at = NOW(), \
             first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END) \
             WHERE enabled = true AND deployed = false",
        )
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// NAN-1920: flip a draft feed to active. Only touches rows currently in
    /// 'draft' (idempotent for already-active feeds), so re-deploying an active
    /// source is a no-op here. Called from the deploy success path so a feed
    /// onboarded via the AddFeed wizard leaves the Draft state once it's live.
    /// Returns the number of rows flipped (0 when the feed was already active).
    ///
    /// NAN-5264: also re-stamps `deployed_at`. The `updated_at` trigger fires on
    /// this UPDATE, a statement after `mark_deployed`, so a wizard feed read as
    /// "edited since deploy" (a draft) the moment its first deploy succeeded.
    /// It only runs on the deploy success path, so the deploy time is true.
    pub async fn mark_lifecycle_active(&self, id: Uuid) -> Result<u64, LogSourceRepositoryError> {
        let result = sqlx::query(MARK_LIFECYCLE_ACTIVE_SQL)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Mark as undeployed
    pub async fn mark_undeployed(&self, id: Uuid) -> Result<(), LogSourceRepositoryError> {
        let result = sqlx::query(
            "UPDATE log_sources SET deployed = false, deployed_at = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(LogSourceRepositoryError::NotFound(id.to_string()));
        }

        Ok(())
    }

    /// Returns `true` when `id` is currently deployed, carries `deployed_at` /
    /// `first_deployed_at`, or has any successful `deploy` / `undeploy` entry in
    /// `log_source_deployments` (`NAN-6240` / B9 pre-migration-399 guard).
    pub async fn has_ever_been_deployed(&self, id: Uuid) -> Result<bool, LogSourceRepositoryError> {
        let ever_deployed: Option<bool> = sqlx::query_scalar(HAS_EVER_BEEN_DEPLOYED_SQL)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        ever_deployed.ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))
    }

    /// Returns the set of `log_sources.id` values that have EVER gone live (either
    /// currently deployed, carrying `deployed_at` / `first_deployed_at`, or having
    /// a successful `deploy` / `undeploy` history row in `log_source_deployments`),
    /// loaded once per auto-heal cycle (`NAN-6240` / B9).
    pub async fn list_ever_deployed_source_ids(
        &self,
    ) -> Result<HashSet<Uuid>, LogSourceRepositoryError> {
        let ids: Vec<Uuid> = sqlx::query_scalar(LIST_EVER_DEPLOYED_SOURCE_IDS_SQL)
            .fetch_all(&self.pool)
            .await?;
        Ok(ids.into_iter().collect())
    }

    /// Directly activate a log source in PostgreSQL after an external parser
    /// engine (`ocsf-forge` / `nanostore`) hot-swaps a verified parser live,
    /// without invoking legacy Vector staging or reload.
    ///
    /// Atomically activates the `log_sources` row AND records a new active
    /// `log_source_versions` entry (`change_reason = "forged via ocsf-forge"`)
    /// so `log_source_versions` remains the single source of truth for parser
    /// history and rollback (NAN-6107 / B9).
    pub async fn activate_forged(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.activate_forged_with_actor(id, parser_vrl, None).await
    }

    /// Like [`Self::activate_forged`], additionally stamping `created_by` on
    /// the newly inserted active `log_source_versions` snapshot.
    pub async fn activate_forged_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.activate_forged_with_actor_and_attestation_and_route_key(
            id, parser_vrl, created_by, None, None,
        )
        .await
    }

    /// Like [`Self::activate_forged_with_actor`], additionally stamping a
    /// pre-computed OCSF validation receipt atomically inside the SAME
    /// `UPDATE log_sources` statement / transaction (`NAN-6239`).
    pub async fn activate_forged_with_actor_and_attestation(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        attestation: Option<&ForgedOcsfAttestation<'_>>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.activate_forged_with_actor_and_attestation_and_route_key(
            id,
            parser_vrl,
            created_by,
            attestation,
            None,
        )
        .await
    }

    /// Like [`Self::activate_forged_with_actor_and_attestation`], additionally
    /// backfilling `match_values` with `[backfill_route_key]` when activating a
    /// `routed` source whose `match_values` is NULL or empty (`NAN-6240`).
    pub async fn activate_forged_with_actor_and_attestation_and_route_key(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        attestation: Option<&ForgedOcsfAttestation<'_>>,
        backfill_route_key: Option<&str>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.commit_forged_source_version_tx(
            ACTIVATE_FORGED_LOG_SOURCE_SQL,
            id,
            parser_vrl,
            created_by,
            attestation,
            Some(backfill_route_key),
        )
        .await
    }

    /// Update an ALREADY active and enabled non-enrichment `log_sources` row
    /// when an operator explicitly targets it (`log_source_id`) in Parser Forge
    /// (`NAN-6201`), atomically persisting the promoted `parser_vrl`, marking it
    /// validated/deployed, and inserting a new active `log_source_versions` row.
    ///
    /// Strictly guarded on `lifecycle_status = 'active' AND enabled = true` so
    /// intentionally disabled sources can NEVER be silently re-enabled (B9).
    pub async fn publish_forged_active_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.publish_forged_active_with_actor_and_attestation(id, parser_vrl, created_by, None)
            .await
    }

    /// Like [`Self::publish_forged_active_with_actor`], additionally stamping a
    /// pre-computed OCSF validation receipt atomically inside the SAME
    /// `UPDATE log_sources` statement / transaction (`NAN-6239`).
    pub async fn publish_forged_active_with_actor_and_attestation(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        attestation: Option<&ForgedOcsfAttestation<'_>>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        self.commit_forged_source_version_tx(
            PUBLISH_FORGED_ACTIVE_LOG_SOURCE_SQL,
            id,
            parser_vrl,
            created_by,
            attestation,
            None,
        )
        .await
    }

    async fn commit_forged_source_version_tx(
        &self,
        update_sql: &'static str,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
        attestation: Option<&ForgedOcsfAttestation<'_>>,
        bind_route_key: Option<Option<&str>>,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        let mut tx = self.pool.begin().await?;

        let mut query = sqlx::query(update_sql)
            .bind(id)
            .bind(parser_vrl)
            .bind(attestation.map(|a| a.schema_version))
            .bind(attestation.map(|a| a.parser_sha256))
            .bind(attestation.map(|a| a.sample_sha256))
            .bind(attestation.map(|a| a.sample_count))
            .bind(attestation.map(|a| a.expected_extension_enabled))
            .bind(attestation.and_then(|a| a.expected_extension_vrl));
        if let Some(route_key) = bind_route_key {
            query = query.bind(route_key);
        }
        let row = query
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        let log_source = row_to_log_source(&row);

        sqlx::query(DEACTIVATE_LOG_SOURCE_VERSIONS_SQL)
            .bind(log_source.id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(INSERT_FORGED_LOG_SOURCE_VERSION_SQL)
            .bind(log_source.id)
            .bind(&log_source.parser_vrl)
            .bind(&log_source.output_fields)
            .bind(created_by)
            .bind(FORGED_VERSION_CHANGE_REASON)
            .bind(log_source.extension_vrl.as_deref())
            .bind(log_source.extension_enabled)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        Ok(log_source)
    }
}

/// See [`LogSourceRepository::set_ocsf_validation_attestation`]. Never modifies
/// `deployed_at` (preserving `active_parser_published_at` / NAN-6222); pending
/// deploy detection reads `pipeline_updated_at` (migration 451, NAN-6239).
const SET_OCSF_VALIDATION_ATTESTATION_SQL: &str = "UPDATE log_sources SET \
     ocsf_validation_schema_version = $2, \
     ocsf_validation_parser_sha256 = $3, \
     ocsf_validation_sample_sha256 = $4, \
     ocsf_validation_sample_count = $5, \
     ocsf_validated_at = NOW() \
     WHERE id = $1 AND ($6::timestamptz IS NULL OR updated_at = $6) \
     RETURNING updated_at";

/// See [`LogSourceRepository::set_validation_status`]. Single atomic CTE that
/// skips no-op writes via `IS DISTINCT FROM` (leaving `updated_at`,
/// `deployed_at`, and `pipeline_updated_at` untouched) and reports whether the
/// target row exists (`NAN-6239`).
const SET_VALIDATION_STATUS_SQL: &str = "WITH upd AS ( \
     UPDATE log_sources SET \
         validated = $2, \
         validation_error = $3 \
     WHERE id = $1 \
       AND (validated IS DISTINCT FROM $2 OR validation_error IS DISTINCT FROM $3) \
     RETURNING id \
     ) \
     SELECT EXISTS(SELECT 1 FROM upd) OR EXISTS(SELECT 1 FROM log_sources WHERE id = $1)";

/// Canonical `log_source_versions.change_reason` recorded when a parser is
/// promoted via `ocsf-forge` (NAN-6107 / B9).
pub const FORGED_VERSION_CHANGE_REASON: &str = "forged via ocsf-forge";

const DEACTIVATE_LOG_SOURCE_VERSIONS_SQL: &str =
    "UPDATE log_source_versions SET is_active = false \
     WHERE log_source_id = $1 AND is_active = true";

const INSERT_FORGED_LOG_SOURCE_VERSION_SQL: &str =
    "INSERT INTO log_source_versions ( \
         log_source_id, version_number, parser_vrl, output_fields, \
         is_active, created_by, change_reason, reverted_from_version, \
         extension_vrl, extension_enabled \
     ) \
     VALUES ( \
         $1, \
         (SELECT COALESCE(MAX(version_number), 0) + 1 \
          FROM log_source_versions WHERE log_source_id = $1), \
         $2, \
         $3, \
         true, \
         $4, \
         $5, \
         NULL, \
         $6, \
         $7 \
     )";

/// See [`LogSourceRepository::mark_lifecycle_active`]. `deployed_at` and the
/// trigger-set `updated_at` both take this statement's `NOW()`.
const MARK_LIFECYCLE_ACTIVE_SQL: &str = "UPDATE log_sources SET lifecycle_status = 'active', \
     deployed_at = NOW(), first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END) \
     WHERE id = $1 AND lifecycle_status = 'draft'";

/// SQL: whether the `log_sources` row `ls` was ever deployed. Guards pre-migration-399
/// rows whose `first_deployed_at` is NULL after an operator undeploy cleared
/// `deployed = false, deployed_at = NULL` (`NAN-6240` / B9).
macro_rules! ever_deployed_sql {
    () => {
        "(ls.deployed OR ls.deployed_at IS NOT NULL OR ls.first_deployed_at IS NOT NULL OR EXISTS ( \
             SELECT 1 FROM log_source_deployments d \
             WHERE d.log_source_id = ls.id \
               AND d.action IN ('deploy', 'undeploy') \
               AND d.status = 'success' \
         ))"
    };
}

/// SQL: whether the `log_sources` row `ls` may receive pushed events. The one
/// rule for OTLP, HEC, HTTP and the pushed token list: an enabled source may,
/// and so may a source that was never deployed (connect first, build the parser
/// later; NAN-4912/NAN-4922). A source that was switched off or undeployed may not.
macro_rules! may_receive_sql {
    () => {
        concat!(
            "(ls.enabled OR NOT ",
            $crate::log_sources::repository::ever_deployed_sql!(),
            ")"
        )
    };
}
pub(crate) use {ever_deployed_sql, may_receive_sql};

/// See [`LogSourceRepository::has_ever_been_deployed`].
const HAS_EVER_BEEN_DEPLOYED_SQL: &str =
    concat!("SELECT ", ever_deployed_sql!(), " FROM log_sources ls WHERE ls.id = $1");

/// See [`LogSourceRepository::list_ever_deployed_source_ids`]. Single bounded scan
/// per auto-heal cycle combining live/stamped sources with successful `deploy` /
/// `undeploy` history in `log_source_deployments` (`NAN-6240` / B9).
const LIST_EVER_DEPLOYED_SOURCE_IDS_SQL: &str = "SELECT id FROM log_sources \
 WHERE deployed = true OR deployed_at IS NOT NULL OR first_deployed_at IS NOT NULL \
 UNION \
 SELECT DISTINCT log_source_id FROM log_source_deployments \
 WHERE action IN ('deploy', 'undeploy') AND status = 'success'";

/// See [`LogSourceRepository::activate_forged_with_actor_and_attestation_and_route_key`].
/// Single-statement atomic activation strictly guarded on
/// `lifecycle_status = 'draft'` OR a never-deployed legacy row
/// (`lifecycle_status = 'active' AND enabled = false AND deployed = false
/// AND deployed_at IS NULL AND first_deployed_at IS NULL` AND no successful
/// `deploy`/`undeploy` row in `log_source_deployments`, `NAN-6240`) so
/// already-active or previously-deployed operator-paused/undeployed log sources
/// (including pre-migration-399 rows) can never be hijacked or silently
/// re-enabled (B9). Stamps `deployed_at`, `updated_at`, `pipeline_updated_at`,
/// (when supplied and extension state still matches the locked row) the OCSF
/// validation receipt (`NAN-6239`), and backfills `match_values` on `routed`
/// sources when empty (`$9::text`, `NAN-6240`) at the exact same transaction
/// `NOW()`, while preserving immutable `first_deployed_at` (NAN-5785) and
/// persisting non-empty compiled VRL/parser code into `parser_vrl`.
const ACTIVATE_FORGED_LOG_SOURCE_SQL: &str = "UPDATE log_sources SET \
     lifecycle_status = 'active', \
     deployed = true, \
     enabled = true, \
     deployed_at = NOW(), \
     first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END), \
     validated = true, \
     validation_error = NULL, \
     parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL THEN $2::text ELSE parser_vrl END, \
     ocsf_validation_schema_version = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $3::text \
         ELSE ocsf_validation_schema_version \
     END, \
     ocsf_validation_parser_sha256 = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $4::text \
         ELSE ocsf_validation_parser_sha256 \
     END, \
     ocsf_validation_sample_sha256 = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $5::text \
         ELSE ocsf_validation_sample_sha256 \
     END, \
     ocsf_validation_sample_count = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $6::integer \
         ELSE ocsf_validation_sample_count \
     END, \
     ocsf_validated_at = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN NOW() \
         ELSE ocsf_validated_at \
     END, \
     match_values = CASE \
         WHEN source_type = 'routed' \
          AND COALESCE(array_length(match_values, 1), 0) = 0 \
          AND NULLIF(BTRIM($9::text), '') IS NOT NULL \
         THEN ARRAY[BTRIM($9::text)] \
         ELSE match_values \
     END \
     WHERE id = $1 \
       AND (lifecycle_status = 'draft' \
            OR (lifecycle_status = 'active' AND enabled = false AND deployed = false \
                AND deployed_at IS NULL AND first_deployed_at IS NULL \
                AND NOT EXISTS ( \
                    SELECT 1 FROM log_source_deployments d \
                    WHERE d.log_source_id = log_sources.id \
                      AND d.action IN ('deploy', 'undeploy') \
                      AND d.status = 'success' \
                ))) \
       AND COALESCE(kind, 'log') <> 'enrichment' \
     RETURNING id, name, description, namespace, timezone, source_type, \
         parser_vrl, output_fields, category, vendor, product, icon, color, \
         match_field, match_pattern, match_values, \
         validated, validation_error, deployed, deployed_at, first_deployed_at, enabled, \
         auto_heal_enabled, \
         lifecycle_status, \
         stale_alert_enabled, stale_threshold_minutes, \
         sampling_ratio, sampling_exclude_condition, \
         extension_vrl, extension_enabled, \
         kind, enrich_kind, enrich_source, target_table, normalize_vrl, \
         source_parser_repository_id, source_parser_path, source_parser_linked, \
         dispatch_source_config_id, \
         created_at, updated_at, pipeline_updated_at";

/// See [`LogSourceRepository::publish_forged_active_with_actor_and_attestation`].
/// Atomically updates an explicitly targeted, already-active, enabled log source
/// in PostgreSQL without touching `enabled` or `lifecycle_status` (so
/// intentionally disabled sources can NEVER be re-enabled even under a
/// concurrent race, `NAN-6201` / B9), and stamps the OCSF validation receipt
/// inside the same statement / transaction (`NAN-6239`).
const PUBLISH_FORGED_ACTIVE_LOG_SOURCE_SQL: &str = "UPDATE log_sources SET \
     deployed = true, \
     deployed_at = NOW(), \
     first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END), \
     validated = true, \
     validation_error = NULL, \
     parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL THEN $2::text ELSE parser_vrl END, \
     ocsf_validation_schema_version = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $3::text \
         ELSE ocsf_validation_schema_version \
     END, \
     ocsf_validation_parser_sha256 = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $4::text \
         ELSE ocsf_validation_parser_sha256 \
     END, \
     ocsf_validation_sample_sha256 = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $5::text \
         ELSE ocsf_validation_sample_sha256 \
     END, \
     ocsf_validation_sample_count = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN $6::integer \
         ELSE ocsf_validation_sample_count \
     END, \
     ocsf_validated_at = CASE \
         WHEN $3::text IS NOT NULL \
          AND COALESCE(kind, 'log') = 'log' \
          AND NULLIF(BTRIM($2::text), '') IS NOT NULL \
          AND NOT (extension_enabled AND NULLIF(BTRIM(COALESCE(extension_vrl, '')), '') IS NOT NULL) \
          AND extension_enabled = $7 \
          AND extension_vrl IS NOT DISTINCT FROM $8::text \
         THEN NOW() \
         ELSE ocsf_validated_at \
     END \
     WHERE id = $1 AND lifecycle_status = 'active' AND enabled = true AND COALESCE(kind, 'log') <> 'enrichment' \
     RETURNING id, name, description, namespace, timezone, source_type, \
         parser_vrl, output_fields, category, vendor, product, icon, color, \
         match_field, match_pattern, match_values, \
         validated, validation_error, deployed, deployed_at, first_deployed_at, enabled, \
         auto_heal_enabled, \
         lifecycle_status, \
         stale_alert_enabled, stale_threshold_minutes, \
         sampling_ratio, sampling_exclude_condition, \
         extension_vrl, extension_enabled, \
         kind, enrich_kind, enrich_source, target_table, normalize_vrl, \
         source_parser_repository_id, source_parser_path, source_parser_linked, \
         dispatch_source_config_id, \
         created_at, updated_at, pipeline_updated_at";

#[cfg(test)]
mod lifecycle_sql_tests {
    #[test]
    fn activating_a_wizard_feed_restamps_the_deploy_time() {
        let sql = super::MARK_LIFECYCLE_ACTIVE_SQL;
        assert!(sql.contains("deployed_at = NOW()"), "{sql}");
        assert!(sql.contains("lifecycle_status = 'draft'"), "only drafts flip: {sql}");
        assert!(sql.contains("first_deployed_at = COALESCE(first_deployed_at,"), "{sql}");
    }

    #[test]
    fn activating_a_forged_source_flips_all_live_flags_and_stamps_attestation_atomically() {
        let sql = super::ACTIVATE_FORGED_LOG_SOURCE_SQL;
        assert!(sql.contains("lifecycle_status = 'active'"), "{sql}");
        assert!(sql.contains("deployed = true"), "{sql}");
        assert!(sql.contains("enabled = true"), "{sql}");
        assert!(sql.contains("deployed_at = NOW()"), "{sql}");
        assert!(sql.contains("validated = true"), "{sql}");
        assert!(sql.contains("validation_error = NULL"), "{sql}");
        assert!(sql.contains("first_deployed_at = COALESCE(first_deployed_at,"), "{sql}");
        assert!(sql.contains("parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL"), "{sql}");
        assert!(sql.contains("ocsf_validation_schema_version = CASE"), "{sql}");
        assert!(sql.contains("ocsf_validation_parser_sha256 = CASE"), "{sql}");
        assert!(sql.contains("ocsf_validation_sample_sha256 = CASE"), "{sql}");
        assert!(sql.contains("ocsf_validation_sample_count = CASE"), "{sql}");
        assert!(sql.contains("ocsf_validated_at = CASE"), "{sql}");
        assert!(sql.contains("extension_enabled = $7"), "must guard extension TOCTOU: {sql}");
        assert!(sql.contains("pipeline_updated_at"), "must return pipeline_updated_at: {sql}");
        assert!(sql.contains("lifecycle_status = 'draft'"), "must allow draft activation: {sql}");
        let (set_clause, where_clause) = sql.split_once("WHERE ").expect("WHERE clause");
        assert!(
            set_clause.contains("match_values = CASE")
                && set_clause.contains("WHEN source_type = 'routed'")
                && set_clause.contains("COALESCE(array_length(match_values, 1), 0) = 0")
                && set_clause.contains("THEN ARRAY[BTRIM($9::text)]"),
            "must backfill match_values on routed sources when NULL/empty: {set_clause}"
        );
        assert!(
            where_clause.contains("lifecycle_status = 'active' AND enabled = false AND deployed = false")
                && where_clause.contains("deployed_at IS NULL AND first_deployed_at IS NULL")
                && where_clause.contains("NOT EXISTS (")
                && where_clause.contains("FROM log_source_deployments d")
                && where_clause.contains("d.action IN ('deploy', 'undeploy')")
                && where_clause.contains("d.status = 'success'"),
            "legacy never-deployed activation must check deployed/deployed_at/first_deployed_at AND log_source_deployments history (B9): {where_clause}"
        );
        assert!(sql.contains("COALESCE(kind, 'log') <> 'enrichment'"), "{sql}");
    }

    #[test]
    fn ever_deployed_history_queries_cover_pre_399_undeployed_rows() {
        let single = super::HAS_EVER_BEEN_DEPLOYED_SQL;
        assert!(single.contains("FROM log_source_deployments d"), "{single}");
        assert!(single.contains("d.action IN ('deploy', 'undeploy')"), "{single}");
        assert!(single.contains("d.status = 'success'"), "{single}");

        let bulk = super::LIST_EVER_DEPLOYED_SOURCE_IDS_SQL;
        assert!(bulk.contains("FROM log_source_deployments"), "{bulk}");
        assert!(bulk.contains("action IN ('deploy', 'undeploy')"), "{bulk}");
        assert!(bulk.contains("status = 'success'"), "{bulk}");
    }

    #[test]
    fn activating_a_forged_source_inserts_active_log_source_version() {
        assert_eq!(super::FORGED_VERSION_CHANGE_REASON, "forged via ocsf-forge");
        let deactivate = super::DEACTIVATE_LOG_SOURCE_VERSIONS_SQL;
        assert!(deactivate.contains("UPDATE log_source_versions SET is_active = false"), "{deactivate}");
        assert!(deactivate.contains("WHERE log_source_id = $1"), "{deactivate}");

        let insert = super::INSERT_FORGED_LOG_SOURCE_VERSION_SQL;
        assert!(insert.contains("INSERT INTO log_source_versions"), "{insert}");
        assert!(insert.contains("COALESCE(MAX(version_number), 0) + 1"), "{insert}");
        assert!(insert.contains("parser_vrl"), "{insert}");
        assert!(insert.contains("created_by"), "{insert}");
        assert!(insert.contains("change_reason"), "{insert}");
        assert!(insert.contains("is_active"), "{insert}");
    }

    #[test]
    fn publishing_a_forged_active_source_never_reenables_disabled_rows_and_stamps_attestation_atomically() {
        let sql = super::PUBLISH_FORGED_ACTIVE_LOG_SOURCE_SQL;
        let (set_clause, where_clause) = sql.split_once("WHERE ").expect("WHERE clause");
        assert!(
            !set_clause.contains("enabled = true"),
            "SET clause must never flip enabled=true: {set_clause}"
        );
        assert!(set_clause.contains("deployed = true"), "{set_clause}");
        assert!(set_clause.contains("deployed_at = NOW()"), "{set_clause}");
        assert!(set_clause.contains("validated = true"), "{set_clause}");
        assert!(set_clause.contains("validation_error = NULL"), "{set_clause}");
        assert!(
            set_clause.contains("parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL"),
            "{set_clause}"
        );
        assert!(set_clause.contains("ocsf_validated_at = CASE"), "{set_clause}");
        assert!(where_clause.contains("lifecycle_status = 'active'"), "{where_clause}");
        assert!(where_clause.contains("enabled = true"), "{where_clause}");
        assert!(where_clause.contains("COALESCE(kind, 'log') <> 'enrichment'"), "{where_clause}");
        assert!(where_clause.contains("pipeline_updated_at"), "{where_clause}");
    }

    #[test]
    fn ocsf_attestation_never_mutates_deployed_at_or_first_deployed_at() {
        let sql = super::SET_OCSF_VALIDATION_ATTESTATION_SQL;
        let (set_clause, where_clause) = sql.split_once("WHERE ").expect("WHERE clause");
        assert!(
            !set_clause.contains("deployed_at"),
            "standalone OCSF attestation must NEVER mutate deployed_at (active_parser_published_at): {set_clause}"
        );
        assert!(
            !set_clause.contains("first_deployed_at"),
            "OCSF attestation must never modify immutable first_deployed_at: {set_clause}"
        );
        assert!(
            where_clause.contains("($6::timestamptz IS NULL OR updated_at = $6)"),
            "CAS guard must stay intact: {where_clause}"
        );
        assert!(sql.contains("RETURNING updated_at"), "{sql}");
    }

    #[test]
    fn validation_status_uses_single_cte_skips_noops_and_never_mutates_deployed_at() {
        let sql = super::SET_VALIDATION_STATUS_SQL;
        assert!(sql.starts_with("WITH upd AS ("), "must collapse into single CTE: {sql}");
        assert!(
            !sql.contains("deployed_at"),
            "validation status must NEVER mutate deployed_at (active_parser_published_at): {sql}"
        );
        assert!(
            !sql.contains("first_deployed_at"),
            "validation status must never modify immutable first_deployed_at: {sql}"
        );
        assert!(
            sql.contains("validated IS DISTINCT FROM $2 OR validation_error IS DISTINCT FROM $3"),
            "no-op re-validation must skip the UPDATE: {sql}"
        );
    }
}
