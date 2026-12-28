// SPDX-License-Identifier: AGPL-3.0-or-later

//! CRUD operations for log sources (list, find, create, update, delete)

use uuid::Uuid;

use super::super::types::{ListParams, LogSource, NewLogSource, UpdateLogSource};
use super::helpers::{deployed_reset_flags, row_to_log_source};
use super::{LogSourceRepository, LogSourceRepositoryError};

impl LogSourceRepository {
    /// `(id, name)` for every log source, for the NAN-2311 generated-identity
    /// check. Deliberately unpaginated and identity-only: a capped `list` would
    /// silently stop enforcing past the page boundary, and dragging VRL blobs
    /// through a name comparison on every save is wasteful.
    pub async fn list_identities(&self) -> Result<Vec<(Uuid, String)>, LogSourceRepositoryError> {
        Ok(
            sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM log_sources ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// List all log sources with optional filtering
    pub async fn list(
        &self,
        params: &ListParams,
    ) -> Result<Vec<LogSource>, LogSourceRepositoryError> {
        let mut query = String::from(
            r#"
            SELECT
                id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            FROM log_sources
            WHERE 1=1
            "#,
        );

        let mut bind_idx = 1;
        let mut binds: Vec<String> = Vec::new();

        if let Some(ref category) = params.category {
            query.push_str(&format!(" AND category = ${}", bind_idx));
            binds.push(category.clone());
            bind_idx += 1;
        }

        if let Some(ref source_type) = params.source_type {
            query.push_str(&format!(" AND source_type = ${}", bind_idx));
            binds.push(source_type.clone());
            bind_idx += 1;
        }

        if let Some(ref vendor) = params.vendor {
            query.push_str(&format!(" AND vendor = ${}", bind_idx));
            binds.push(vendor.clone());
            bind_idx += 1;
        }

        if let Some(enabled) = params.enabled {
            query.push_str(&format!(" AND enabled = ${}", bind_idx));
            binds.push(enabled.to_string());
            bind_idx += 1;
        }

        if let Some(deployed) = params.deployed {
            query.push_str(&format!(" AND deployed = ${}", bind_idx));
            binds.push(deployed.to_string());
            bind_idx += 1;
        }

        if let Some(ref search) = params.search {
            query.push_str(&format!(
                " AND (name ILIKE ${} OR vendor ILIKE ${} OR product ILIKE ${})",
                bind_idx,
                bind_idx + 1,
                bind_idx + 2
            ));
            let search_pattern = format!("%{}%", search);
            binds.push(search_pattern.clone());
            binds.push(search_pattern.clone());
            binds.push(search_pattern);
            bind_idx += 3;
        }

        query.push_str(" ORDER BY name ASC");

        if let Some(limit) = params.limit {
            query.push_str(&format!(" LIMIT ${}", bind_idx));
            binds.push(limit.to_string());
            bind_idx += 1;
        }

        if let Some(offset) = params.offset {
            query.push_str(&format!(" OFFSET ${}", bind_idx));
            binds.push(offset.to_string());
        }

        // For now, use simple query without dynamic binds for simplicity
        // In production, you'd want proper parameterized queries.
        //
        // NAN-1084: LEFT JOIN source_configurations so the list view can render
        // the real transport (kafka / gcp_pubsub / aws_s3 / ...) for parsers
        // imported through the NAN-928 "DISPATCH FROM" flow. Legacy parser-owned
        // sources have no dispatch_source_config_id and the joined column is
        // NULL; the UI then falls back to `source_type`.
        let rows = sqlx::query(
            r#"
            SELECT
                ls.id, ls.name, ls.description, ls.namespace, ls.timezone, ls.source_type,
                ls.parser_vrl, ls.output_fields, ls.category, ls.vendor, ls.product, ls.icon, ls.color,
                ls.match_field, ls.match_pattern, ls.match_values,
                ls.validated, ls.validation_error, ls.deployed, ls.deployed_at, ls.first_deployed_at, ls.enabled,
                ls.auto_heal_enabled,
                ls.lifecycle_status,
                ls.stale_alert_enabled, ls.stale_threshold_minutes,
                ls.sampling_ratio, ls.sampling_exclude_condition,
                ls.extension_vrl, ls.extension_enabled,
                ls.kind, ls.enrich_kind, ls.enrich_source, ls.target_table, ls.normalize_vrl,
                ls.source_parser_repository_id, ls.source_parser_path, ls.source_parser_linked,
                ls.dispatch_source_config_id,
                sc.config_type AS dispatch_source_config_type,
                ls.created_at, ls.updated_at, ls.pipeline_updated_at
            FROM log_sources ls
            LEFT JOIN source_configurations sc ON sc.id = ls.dispatch_source_config_id
            ORDER BY ls.name ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_log_source).collect())
    }

    /// List enabled log sources only
    pub async fn list_enabled(&self) -> Result<Vec<LogSource>, LogSourceRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT
                id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            FROM log_sources
            WHERE enabled = true
            ORDER BY name ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_log_source).collect())
    }

    /// List deployed log sources only
    pub async fn list_deployed(&self) -> Result<Vec<LogSource>, LogSourceRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT
                id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            FROM log_sources
            WHERE deployed = true
            ORDER BY name ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_log_source).collect())
    }

    /// Get a log source by ID
    pub async fn find_by_id(&self, id: Uuid) -> Result<LogSource, LogSourceRepositoryError> {
        // NAN-1084: JOIN source_configurations so the detail page can render the
        // real transport label for parsers wired through NAN-928 dispatch.
        let row = sqlx::query(
            r#"
            SELECT
                ls.id, ls.name, ls.description, ls.namespace, ls.timezone, ls.source_type,
                ls.parser_vrl, ls.output_fields, ls.category, ls.vendor, ls.product, ls.icon, ls.color,
                ls.match_field, ls.match_pattern, ls.match_values,
                ls.validated, ls.validation_error, ls.deployed, ls.deployed_at, ls.first_deployed_at, ls.enabled,
                ls.auto_heal_enabled,
                ls.lifecycle_status,
                ls.stale_alert_enabled, ls.stale_threshold_minutes,
                ls.sampling_ratio, ls.sampling_exclude_condition,
                ls.extension_vrl, ls.extension_enabled,
                ls.kind, ls.enrich_kind, ls.enrich_source, ls.target_table, ls.normalize_vrl,
                ls.source_parser_repository_id, ls.source_parser_path, ls.source_parser_linked,
                ls.dispatch_source_config_id,
                sc.config_type AS dispatch_source_config_type,
                ls.created_at, ls.updated_at, ls.pipeline_updated_at
            FROM log_sources ls
            LEFT JOIN source_configurations sc ON sc.id = ls.dispatch_source_config_id
            WHERE ls.id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        Ok(row_to_log_source(&row))
    }

    /// Get a log source by name
    pub async fn find_by_name(&self, name: &str) -> Result<LogSource, LogSourceRepositoryError> {
        let row = sqlx::query(
            r#"
            SELECT
                id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            FROM log_sources
            WHERE name = $1
            "#,
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(name.to_string()))?;

        Ok(row_to_log_source(&row))
    }

    /// Create a new log source
    pub async fn create(&self, new: &NewLogSource) -> Result<LogSource, LogSourceRepositoryError> {
        // Check for duplicate name
        let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_sources WHERE name = $1")
            .bind(&new.name)
            .fetch_one(&self.pool)
            .await?;

        if existing > 0 {
            return Err(LogSourceRepositoryError::DuplicateName(new.name.clone()));
        }

        let row = sqlx::query(
            r#"
            INSERT INTO log_sources (
                name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values, dispatch_source_config_id,
                lifecycle_status, stale_threshold_minutes, auto_heal_enabled
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                COALESCE($17, 'active'), $18, COALESCE($19, true))
            RETURNING id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            "#,
        )
        .bind(&new.name)
        .bind(&new.description)
        .bind(&new.namespace)
        .bind(&new.timezone)
        .bind(&new.source_type)
        .bind(&new.parser_vrl)
        .bind(&new.output_fields)
        .bind(&new.category)
        .bind(&new.vendor)
        .bind(&new.product)
        .bind(&new.icon)
        .bind(&new.color)
        .bind(&new.match_field)
        .bind(&new.match_pattern)
        .bind(&new.match_values)
        .bind(&new.dispatch_source_config_id)
        // NAN-1920: None → COALESCE defaults to 'active' in the VALUES clause.
        .bind(&new.lifecycle_status)
        // NAN-3659: sparse audit streams (Workspace, Okta, M365, SaaS audit)
        // start with an hours-long staleness threshold instead of 15 minutes.
        .bind(crate::log_sources::cadence::initial_stale_threshold_minutes(
            &new.source_type,
            new.match_values.as_deref(),
        ))
        .bind(new.auto_heal_enabled)
        .fetch_one(&self.pool)
        .await?;

        Ok(row_to_log_source(&row))
    }

    /// Update a log source
    /// NAN-2256: atomically add one value to `match_values`, if absent.
    /// Returns whether it was added.
    ///
    /// Deliberately NOT expressed as a read-modify-write through [`Self::update`],
    /// whose `match_values = COALESCE($n, match_values)` replaces the whole
    /// array. Collector streams sharing one log source are provisioned from two
    /// HTTP handlers, and two instances can share a log source, so two callers
    /// can interleave: both read `[x]`, one writes `[x, a]`, the other writes
    /// `[x, b]`, and the first addition is lost. The symptom would be a stream
    /// quietly collecting unparsed until the next reconcile happened to re-add
    /// it — the same silent-and-eventually-self-healing shape that made the
    /// underlying bug hard to see in the first place.
    ///
    /// `array_append` guarded by a `NOT (… = ANY(…))` predicate does the whole
    /// thing in one statement, so concurrent callers serialize on the row and
    /// neither loses a value. Idempotent: a value already present affects zero
    /// rows and reports `false`.
    /// NAN-2268: atomically union `values` into `match_values`, appending only
    /// the ones not already present. Returns how many were added.
    ///
    /// The sibling of [`Self::add_match_value`], for the caller that has a whole
    /// list rather than one value — `apply_upstream_update`. That path used to
    /// read the array, merge in Rust, and write the result back through
    /// [`Self::update`], whose SQL assigns the array wholesale. Interleaved with
    /// a concurrent `add_match_value` from collector provisioning, the stale
    /// merged array overwrote the append and the stream silently stopped
    /// routing — precisely the narrowing NAN-2249 set out to make impossible,
    /// reached by a different door.
    ///
    /// Doing the union in one statement removes the read-modify-write entirely,
    /// so there is no window to lose a write in. It also fixes the ordering
    /// weakness in the Rust merge: appending to the EXISTING array leaves
    /// `match_values[0]` untouched by construction, where the old code rebuilt
    /// the list from `resolved` first and could move the primary if the stored
    /// one failed the current `source_type` allow-list. Routing rules point at
    /// the primary, so that position is load-bearing.
    ///
    /// `WITH ORDINALITY` + `ORDER BY ord` so the appended tail is deterministic
    /// rather than whatever order the aggregate happens to see. Caller should
    /// dedupe `values` itself; this dedupes only against what is already stored.
    pub async fn union_match_values(
        &self,
        id: Uuid,
        values: &[String],
    ) -> Result<u64, LogSourceRepositoryError> {
        if values.is_empty() {
            return Ok(0);
        }
        let result = sqlx::query(
            r#"
            UPDATE log_sources
            SET match_values = COALESCE(match_values, ARRAY[]::TEXT[]) || (
                    SELECT COALESCE(array_agg(t.v ORDER BY t.ord), ARRAY[]::TEXT[])
                    FROM unnest($2::TEXT[]) WITH ORDINALITY AS t(v, ord)
                    WHERE NOT (t.v = ANY(COALESCE(log_sources.match_values, ARRAY[]::TEXT[])))
                ),
                updated_at = NOW()
            WHERE id = $1
              AND EXISTS (
                    SELECT 1 FROM unnest($2::TEXT[]) AS n(v)
                    WHERE NOT (n.v = ANY(COALESCE(log_sources.match_values, ARRAY[]::TEXT[])))
                )
            "#,
        )
        .bind(id)
        .bind(values)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    pub async fn add_match_value(
        &self,
        id: Uuid,
        value: &str,
    ) -> Result<bool, LogSourceRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE log_sources
            SET match_values = array_append(COALESCE(match_values, ARRAY[]::TEXT[]), $2),
                updated_at = NOW()
            WHERE id = $1
              AND NOT ($2 = ANY(COALESCE(match_values, ARRAY[]::TEXT[])))
            "#,
        )
        .bind(id)
        .bind(value)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    pub async fn update(
        &self,
        id: Uuid,
        update: &UpdateLogSource,
    ) -> Result<LogSource, LogSourceRepositoryError> {
        // Check if exists
        self.find_by_id(id).await?;

        // Check for duplicate name if name is being changed
        if let Some(ref name) = update.name {
            let existing: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM log_sources WHERE name = $1 AND id != $2")
                    .bind(name)
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await?;

            if existing > 0 {
                return Err(LogSourceRepositoryError::DuplicateName(name.clone()));
            }
        }

        // Reset deployed status if deployment-affecting fields are being changed
        // This ensures the UI shows "Deploy" instead of "Undeploy" after config changes
        let flags = deployed_reset_flags(update);
        let config_changed = flags.config_changed;

        let row = sqlx::query(UPDATE_LOG_SOURCE_SQL)
            .bind(id)
            .bind(&update.name)
            .bind(&update.description)
            .bind(&update.namespace)
            .bind(&update.timezone)
            .bind(&update.source_type)
            .bind(&update.parser_vrl)
            .bind(&update.output_fields)
            .bind(&update.category)
            .bind(&update.vendor)
            .bind(&update.product)
            .bind(&update.icon)
            .bind(&update.color)
            .bind(&update.match_field)
            .bind(&update.match_pattern)
            .bind(&update.match_values)
            .bind(&update.enabled)
            .bind(config_changed)
            .bind(&update.stale_alert_enabled)
            .bind(&update.stale_threshold_minutes)
            .bind(&update.sampling_ratio)
            .bind(&update.sampling_exclude_condition)
            .bind(&update.extension_vrl)
            .bind(&update.extension_enabled)
            .bind(&update.dispatch_source_config_id)
            .bind(&update.normalize_vrl)
            .bind(update.expected_updated_at)
            .bind(flags.draft_changed)
            .bind(flags.output_fields_changed)
            .bind(update.auto_heal_enabled)
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(row) => Ok(row_to_log_source(&row)),
            None => {
                // The atomic UPDATE can miss because the row was deleted after
                // the initial existence check or because expected_updated_at
                // is stale. This probe only classifies the error; it cannot
                // weaken the compare-and-swap that guarded the write.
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

    /// NAN-5678: delete several log sources in one statement (atomic: all of
    /// them or none). Returns the ids that existed and were deleted; an id
    /// missing from the result was already gone.
    pub async fn delete_many(&self, ids: &[Uuid]) -> Result<Vec<Uuid>, LogSourceRepositoryError> {
        let deleted: Vec<Uuid> = sqlx::query_scalar("DELETE FROM log_sources WHERE id = ANY($1) RETURNING id")
            .bind(ids)
            .fetch_all(&self.pool)
            .await?;
        Ok(deleted)
    }

    /// Delete a log source
    pub async fn delete(&self, id: Uuid) -> Result<(), LogSourceRepositoryError> {
        let result = sqlx::query("DELETE FROM log_sources WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(LogSourceRepositoryError::NotFound(id.to_string()));
        }

        Ok(())
    }
}

/// See [`LogSourceRepository::update`].
///
/// NAN-6239: `deployed_at` is NEVER modified here — PostgreSQL's
/// `log_sources_pipeline_updated_at` trigger (migration 451) compares every
/// pipeline column with `IS DISTINCT FROM` and advances `pipeline_updated_at`
/// only when a pipeline-deployed column actually changes, so metadata-only
/// updates (`auto_heal_enabled`, `stale_alert_*`, `description`, `icon`,
/// `color`) and no-op full-object re-sends leave both `deployed_at` and
/// `pipeline_updated_at` untouched.
pub(crate) const UPDATE_LOG_SOURCE_SQL: &str = r#"
            UPDATE log_sources SET
                name = COALESCE($2, name),
                description = COALESCE($3, description),
                namespace = COALESCE($4, namespace),
                timezone = COALESCE($5, timezone),
                source_type = COALESCE($6, source_type),
                parser_vrl = COALESCE($7, parser_vrl),
                output_fields = COALESCE($8, output_fields),
                category = COALESCE($9, category),
                vendor = COALESCE($10, vendor),
                product = COALESCE($11, product),
                icon = COALESCE($12, icon),
                color = COALESCE($13, color),
                match_field = COALESCE($14, match_field),
                match_pattern = COALESCE($15, match_pattern),
                match_values = COALESCE($16, match_values),
                enabled = COALESCE($17, enabled),
                -- NAN-5321: VRL / output_fields / extension edits are the
                -- editor's working draft. Once a version is published, Vector
                -- runs the ACTIVE version (EFFECTIVE_DEPLOYED_PARSERS_SQL), so
                -- saving a draft does not undeploy anything; only a source
                -- that has never been published deploys its working copy.
                -- NAN-5839: the timezone renders straight from log_sources
                -- (the `_source_tz` step), so a CHANGED value needs a deploy;
                -- re-sending the stored value does not undeploy.
                deployed = CASE
                    WHEN $18 THEN false
                    WHEN $5::text IS NOT NULL AND $5 IS DISTINCT FROM timezone THEN false
                    WHEN $28 AND NOT EXISTS (
                        SELECT 1 FROM log_source_versions lsv
                        WHERE lsv.log_source_id = log_sources.id
                          AND lsv.is_active = TRUE
                          AND (NOT $29 OR lsv.output_fields IS NOT NULL)
                    ) THEN false
                    ELSE deployed
                END,
                stale_alert_enabled = COALESCE($19, stale_alert_enabled),
                stale_threshold_minutes = COALESCE($20, stale_threshold_minutes),
                sampling_ratio = COALESCE($21, sampling_ratio),
                sampling_exclude_condition = COALESCE($22, sampling_exclude_condition),
                extension_vrl = CASE
                    WHEN $23::text IS NULL THEN extension_vrl
                    WHEN $23 = '' THEN NULL
                    ELSE $23
                END,
                extension_enabled = COALESCE($24, extension_enabled),
                dispatch_source_config_id = COALESCE($25, dispatch_source_config_id),
                -- NAN-1151: let upstream-update/apply refresh an enrichment
                -- parser's mapping VRL (enrichment parsers carry normalize_vrl,
                -- not parser_vrl).
                normalize_vrl = COALESCE($26, normalize_vrl),
                -- NAN-6208: per-source Etch autonomous auto-heal toggle (true = Auto, false = Manual).
                auto_heal_enabled = COALESCE($30, auto_heal_enabled)
                -- NAN-1920: lifecycle_status is deliberately NOT set here — it is
                -- server-controlled (create + deploy path only), never via this
                -- generic update, so a client can't pre-flip a draft to bypass
                -- the tier cap.
            WHERE id = $1
              AND ($27::timestamptz IS NULL OR updated_at = $27)
            RETURNING id, name, description, namespace, timezone, source_type,
                parser_vrl, output_fields, category, vendor, product, icon, color,
                match_field, match_pattern, match_values,
                validated, validation_error, deployed, deployed_at, first_deployed_at, enabled,
                auto_heal_enabled,
                lifecycle_status,
                stale_alert_enabled, stale_threshold_minutes,
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                source_parser_repository_id, source_parser_path, source_parser_linked,
                dispatch_source_config_id,
                created_at, updated_at, pipeline_updated_at
            "#;
