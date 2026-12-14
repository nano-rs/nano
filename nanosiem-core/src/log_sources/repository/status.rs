// SPDX-License-Identifier: AGPL-3.0-or-later

//! Status operations for log sources (enable, disable, validation, deploy markers)

use uuid::Uuid;

use super::helpers::row_to_log_source;
use super::{LogSourceRepository, LogSourceRepositoryError};
use crate::log_sources::types::LogSource;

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
        let updated_at: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "UPDATE log_sources SET \
                ocsf_validation_schema_version = $2, \
                ocsf_validation_parser_sha256 = $3, \
                ocsf_validation_sample_sha256 = $4, \
                ocsf_validation_sample_count = $5, \
                ocsf_validated_at = NOW() \
             WHERE id = $1 AND ($6::timestamptz IS NULL OR updated_at = $6) \
             RETURNING updated_at",
        )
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
                validated, validation_error, deployed, deployed_at, enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at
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
                validated, validation_error, deployed, deployed_at, enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        Ok(row_to_log_source(&row))
    }

    /// Set validation status
    pub async fn set_validation_status(
        &self,
        id: Uuid,
        validated: bool,
        error: Option<&str>,
    ) -> Result<(), LogSourceRepositoryError> {
        let result = sqlx::query(
            "UPDATE log_sources SET validated = $2, validation_error = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(validated)
        .bind(error)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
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
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(ACTIVATE_FORGED_LOG_SOURCE_SQL)
            .bind(id)
            .bind(parser_vrl)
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

/// See [`LogSourceRepository::activate_forged`]. Single-statement atomic activation
/// strictly guarded on `lifecycle_status = 'draft'` (so already-active or intentionally
/// disabled log sources can never be hijacked or silently re-enabled), ensuring
/// `deployed_at` and the `log_sources_updated_at` trigger stamp the same `NOW()`,
/// `first_deployed_at` preserves its immutable first-live anchor (NAN-5785), and
/// non-empty compiled VRL/parser code is persisted into `parser_vrl`.
const ACTIVATE_FORGED_LOG_SOURCE_SQL: &str = "UPDATE log_sources SET \
     lifecycle_status = 'active', \
     deployed = true, \
     enabled = true, \
     deployed_at = NOW(), \
     first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END), \
     validated = true, \
     validation_error = NULL, \
     parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL THEN $2::text ELSE parser_vrl END \
     WHERE id = $1 AND lifecycle_status = 'draft' AND COALESCE(kind, 'log') <> 'enrichment' \
     RETURNING id, name, description, namespace, timezone, source_type, \
         parser_vrl, output_fields, category, vendor, product, icon, color, \
         match_field, match_pattern, match_values, \
         validated, validation_error, deployed, deployed_at, enabled, \
         lifecycle_status, \
         stale_alert_enabled, stale_threshold_minutes, \
         sampling_ratio, sampling_exclude_condition, \
         extension_vrl, extension_enabled, \
         kind, enrich_kind, enrich_source, target_table, normalize_vrl, \
         source_parser_repository_id, source_parser_path, source_parser_linked, \
         dispatch_source_config_id, \
         created_at, updated_at";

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
    fn activating_a_forged_source_flips_all_live_flags_atomically() {
        let sql = super::ACTIVATE_FORGED_LOG_SOURCE_SQL;
        assert!(sql.contains("lifecycle_status = 'active'"), "{sql}");
        assert!(sql.contains("deployed = true"), "{sql}");
        assert!(sql.contains("enabled = true"), "{sql}");
        assert!(sql.contains("deployed_at = NOW()"), "{sql}");
        assert!(sql.contains("validated = true"), "{sql}");
        assert!(sql.contains("validation_error = NULL"), "{sql}");
        assert!(sql.contains("first_deployed_at = COALESCE(first_deployed_at,"), "{sql}");
        assert!(sql.contains("parser_vrl = CASE WHEN NULLIF(BTRIM($2::text), '') IS NOT NULL"), "{sql}");
        assert!(sql.contains("lifecycle_status = 'draft'"), "must not hijack active/disabled sources: {sql}");
        assert!(sql.contains("COALESCE(kind, 'log') <> 'enrichment'"), "{sql}");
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
}
