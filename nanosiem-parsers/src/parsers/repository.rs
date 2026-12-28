// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser repository for database operations
//!
//! NOTE: As of migration 051, this repository queries the `log_sources` table
//! instead of the deprecated `parsers` table. The `parsers` table was dropped
//! to eliminate data sync issues between the two tables.

use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use super::types::{NewParser, Parser, ParserDeployment, UpdateParser};

#[derive(Error, Debug)]
pub enum ParserRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Parser not found: {0}")]
    NotFound(Uuid),
    #[error("Parser with name '{0}' already exists")]
    DuplicateName(String),
    /// NAN-2305: the name is unique as a string but its generated Vector
    /// identifier is taken (migration 283's unique index).
    #[error("{0}")]
    GeneratedNameConflict(String),
}

/// NAN-2305: translate the generated-identity unique violation into an error
/// the operator can act on.
///
/// Reachable two ways past `ParserService::ensure_generated_identity_free`: a
/// write racing another write, and a name whose ASCII-normalized form collides
/// while the Unicode-aware Rust check saw none (`Café` vs `Cafe` — see
/// migration 283). Without this the caller gets an opaque 500 for something a
/// rename fixes.
fn map_name_unique_violation(err: sqlx::Error, name: &str) -> ParserRepositoryError {
    if let sqlx::Error::Database(db_err) = &err {
        // PG SQLSTATE 23505 = unique_violation.
        if db_err.code().as_deref() == Some("23505")
            && db_err.constraint() == Some("log_sources_generated_vector_identity")
        {
            return ParserRepositoryError::GeneratedNameConflict(format!(
                "the name '{name}' generates a Vector config filename and router route that \
                 another log source already uses. Generated identifiers lowercase the name and \
                 replace every non-alphanumeric character with '_'. Choose a name that differs \
                 by more than case, spacing or punctuation."
            ));
        }
    }
    ParserRepositoryError::from(err)
}

/// The ONE canonical projection of "what is actually deployed" for every log
/// source. Shared by the direct-deploy path (`LogSourceService`) and by the
/// publication renderer (`ParserService::render_to_vector_config`), so the two
/// can no longer disagree about what a parser IS. NAN-2304.
///
/// Two properties this query owes its callers:
///
/// 1. **The active version, never the editor's working draft.**
///    `log_sources.parser_vrl` / `extension_*` are the working copy the parser
///    editor writes on every save. Publication used to read them directly, so
///    an unvalidated draft nobody chose to deploy shipped straight to Vector:
///    those columns are `source_revision` trigger inputs (migration 229) and
///    the publication reconciler runs every 5s. The active
///    `log_source_versions` row is the published artefact; the working copy is
///    only the fallback for sources that have never been published.
/// 2. **Every deployment-affecting column.** `ParserRepository::list` omitted
///    `sampling_*` and `extension_*`, and `row_to_parser` defaults absent
///    columns OFF — so publishing silently deleted a sampling or extension
///    transform that a direct deploy had emitted.
///
/// `LEFT JOIN LATERAL … LIMIT 1` rather than a plain join on `is_active`: the
/// partial index on `log_source_versions` is not unique, so a plain join would
/// multiply one log source into duplicate parsers — which the NAN-2247
/// source_type collision guard would then refuse to deploy — if two rows were
/// ever active at once. The lateral yields at most one row by construction.
///
/// Disabled sources are included deliberately: `deploy_parsers` needs them in
/// the slice to prune their generated files and legacy credential files, and
/// every downstream consumer filters on `enabled` itself.
const EFFECTIVE_DEPLOYED_PARSERS_SQL: &str = r#"
SELECT
    ls.id, ls.name, ls.description, ls.source_type,
    CASE WHEN active.present THEN active.parser_vrl ELSE ls.parser_vrl END
        AS parser_vrl,
    COALESCE(active.output_fields, ls.output_fields) AS output_fields,
    CASE WHEN active.present THEN active.extension_vrl ELSE ls.extension_vrl END
        AS extension_vrl,
    CASE WHEN active.present THEN active.extension_enabled ELSE ls.extension_enabled END
        AS extension_enabled,
    ls.dispatch_source_config_id, ls.enabled, ls.validated, ls.validation_error,
    ls.namespace, ls.timezone, ls.match_values, ls.category, ls.vendor, ls.product,
    ls.kind, ls.enrich_kind, ls.enrich_source, ls.target_table, ls.normalize_vrl,
    ls.sampling_ratio, ls.sampling_exclude_condition,
    EXISTS (
        SELECT 1 FROM log_source_activation_holds h WHERE h.log_source_id = ls.id
    ) AS activation_parked,
    ls.created_at, ls.updated_at
FROM log_sources ls
LEFT JOIN LATERAL (
    SELECT
        TRUE AS present,
        lsv.parser_vrl,
        lsv.output_fields,
        lsv.extension_vrl,
        lsv.extension_enabled
    FROM log_source_versions lsv
    WHERE lsv.log_source_id = ls.id AND lsv.is_active = TRUE
    ORDER BY lsv.version_number DESC, lsv.id DESC
    LIMIT 1
) active ON TRUE
ORDER BY ls.name
"#;

/// Load the effective deployed parser set — see [`EFFECTIVE_DEPLOYED_PARSERS_SQL`].
///
/// Free function (not a method) for the same reason as
/// [`resolve_parser_dispatch_routes`]: `LogSourceService` and `ParserService`
/// both need it and neither owns the other's repository. NAN-2304.
pub async fn list_effective_deployed_parsers(pool: &PgPool) -> Result<Vec<Parser>, sqlx::Error> {
    let rows = sqlx::query(EFFECTIVE_DEPLOYED_PARSERS_SQL)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(row_to_parser).collect())
}

pub struct ParserRepository {
    pool: PgPool,
}

impl ParserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// See [`list_effective_deployed_parsers`]. NAN-2304.
    pub async fn list_effective_deployed(&self) -> Result<Vec<Parser>, ParserRepositoryError> {
        Ok(list_effective_deployed_parsers(&self.pool).await?)
    }

    pub async fn list(&self) -> Result<Vec<Parser>, ParserRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                -- NAN-2304: these are deployment-affecting. Omitting them made
                -- `row_to_parser` silently default sampling OFF and the
                -- extension overlay absent for every consumer of this row.
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                created_at, updated_at
            FROM log_sources
            ORDER BY name
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_parser).collect())
    }

    pub async fn list_enabled(&self) -> Result<Vec<Parser>, ParserRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                -- NAN-2304: these are deployment-affecting. Omitting them made
                -- `row_to_parser` silently default sampling OFF and the
                -- extension overlay absent for every consumer of this row.
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                created_at, updated_at
            FROM log_sources
            WHERE enabled = true
            ORDER BY name
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_parser).collect())
    }

    pub async fn find_by_id(&self, id: Uuid) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            SELECT
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                -- NAN-2304: these are deployment-affecting. Omitting them made
                -- `row_to_parser` silently default sampling OFF and the
                -- extension overlay absent for every consumer of this row.
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                created_at, updated_at
            FROM log_sources
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }

    /// NAN-2305: `(id, name)` for every log source, and nothing else.
    ///
    /// The generated-identity guard runs on every create and rename and only
    /// needs names. `list` selects `parser_vrl` and `normalize_vrl` for every
    /// row, so reusing it would drag megabytes of VRL through a name
    /// comparison on each save.
    pub async fn list_identities(&self) -> Result<Vec<(Uuid, String)>, ParserRepositoryError> {
        Ok(
            sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM log_sources ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            SELECT
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                -- NAN-2304: these are deployment-affecting. Omitting them made
                -- `row_to_parser` silently default sampling OFF and the
                -- extension overlay absent for every consumer of this row.
                sampling_ratio, sampling_exclude_condition,
                extension_vrl, extension_enabled,
                created_at, updated_at
            FROM log_sources
            WHERE name = $1
            "#,
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| ParserRepositoryError::NotFound(Uuid::nil()))?;

        Ok(row_to_parser(&row))
    }

    pub async fn create(&self, parser: &NewParser) -> Result<Parser, ParserRepositoryError> {
        // Check for duplicate name
        let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_sources WHERE name = $1")
            .bind(&parser.name)
            .fetch_one(&self.pool)
            .await?;

        if existing > 0 {
            return Err(ParserRepositoryError::DuplicateName(parser.name.clone()));
        }

        let row = sqlx::query(
            r#"
            INSERT INTO log_sources (
                name, description, source_type, parser_vrl, output_fields,
                dispatch_source_config_id
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(&parser.name)
        .bind(&parser.description)
        .bind(&parser.source_type)
        .bind(&parser.parser_vrl)
        .bind(&parser.output_fields)
        .bind(parser.dispatch_source_config_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_name_unique_violation(e, &parser.name))?;

        Ok(row_to_parser(&row))
    }

    pub async fn update(
        &self,
        id: Uuid,
        update: &UpdateParser,
    ) -> Result<Parser, ParserRepositoryError> {
        // First check if parser exists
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
                return Err(ParserRepositoryError::DuplicateName(name.clone()));
            }
        }

        let row = sqlx::query(
            r#"
            UPDATE log_sources SET
                name = COALESCE($2, name),
                description = COALESCE($3, description),
                source_type = COALESCE($4, source_type),
                parser_vrl = COALESCE($5, parser_vrl),
                output_fields = COALESCE($6, output_fields),
                dispatch_source_config_id = COALESCE($7, dispatch_source_config_id),
                enabled = COALESCE($8, enabled),
                validated = false,
                validation_error = NULL
            WHERE id = $1
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(&update.name)
        .bind(&update.description)
        .bind(&update.source_type)
        .bind(&update.parser_vrl)
        .bind(&update.output_fields)
        .bind(update.dispatch_source_config_id)
        .bind(update.enabled)
        .fetch_one(&self.pool)
        .await
        // Only a rename can trip the generated-identity index, so an update
        // that leaves `name` alone maps straight through — quoting an empty
        // name back at the caller would be worse than the raw error.
        .map_err(|e| match update.name.as_deref() {
            Some(name) => map_name_unique_violation(e, name),
            None => ParserRepositoryError::from(e),
        })?;

        Ok(row_to_parser(&row))
    }

    pub async fn delete(&self, id: Uuid) -> Result<(), ParserRepositoryError> {
        let result = sqlx::query("DELETE FROM log_sources WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(ParserRepositoryError::NotFound(id));
        }

        Ok(())
    }

    pub async fn set_validation_status(
        &self,
        id: Uuid,
        validated: bool,
        error: Option<&str>,
    ) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            WITH upd AS (
                UPDATE log_sources SET
                    validated = $2,
                    validation_error = $3
                WHERE id = $1
                  AND (validated IS DISTINCT FROM $2 OR validation_error IS DISTINCT FROM $3)
                RETURNING
                    id, name, description, source_type,
                    parser_vrl, output_fields,
                    dispatch_source_config_id, enabled, validated, validation_error,
                    namespace, timezone, match_values, category, vendor, product,
                    kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                    created_at, updated_at
            )
            SELECT * FROM upd
            UNION ALL
            SELECT
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            FROM log_sources
            WHERE id = $1
              AND NOT EXISTS (SELECT 1 FROM upd)
            "#,
        )
        .bind(id)
        .bind(validated)
        .bind(error)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }

    pub async fn enable(&self, id: Uuid) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET enabled = true
            WHERE id = $1
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }

    pub async fn disable(&self, id: Uuid) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET enabled = false
            WHERE id = $1
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }

    /// Record a deployment action in the log_source_deployments table
    pub async fn record_deployment(
        &self,
        parser_id: Uuid,
        action: &str,
        status: &str,
        error_message: Option<&str>,
        config_snapshot: Option<&str>,
    ) -> Result<ParserDeployment, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            INSERT INTO log_source_deployments (log_source_id, action, status, error_message, config_snapshot)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, log_source_id, action, status, error_message, config_snapshot, deployed_at
            "#
        )
        .bind(parser_id)
        .bind(action)
        .bind(status)
        .bind(error_message)
        .bind(config_snapshot)
        .fetch_one(&self.pool)
        .await?;

        Ok(ParserDeployment {
            id: row.get("id"),
            parser_id: row.get("log_source_id"),
            action: row.get("action"),
            status: row.get("status"),
            error_message: row.get("error_message"),
            config_snapshot: row.get("config_snapshot"),
            deployed_at: row.get("deployed_at"),
        })
    }

    /// Get deployment history for a parser
    pub async fn get_deployment_history(
        &self,
        parser_id: Uuid,
        limit: i64,
    ) -> Result<Vec<ParserDeployment>, ParserRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT id, log_source_id, action, status, error_message, config_snapshot, deployed_at
            FROM log_source_deployments
            WHERE log_source_id = $1
            ORDER BY deployed_at DESC
            LIMIT $2
            "#,
        )
        .bind(parser_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .map(|row| ParserDeployment {
                id: row.get("id"),
                parser_id: row.get("log_source_id"),
                action: row.get("action"),
                status: row.get("status"),
                error_message: row.get("error_message"),
                config_snapshot: row.get("config_snapshot"),
                deployed_at: row.get("deployed_at"),
            })
            .collect())
    }

    /// Mark a parser as deployed (enabled and validated)
    pub async fn mark_deployed(&self, id: Uuid) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET
                enabled = true,
                validated = true,
                validation_error = NULL,
                deployed = true,
                deployed_at = NOW(),
                -- NAN-5785: stamped once, never rewritten.
                first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END)
            WHERE id = $1
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }

    /// Mark a parser deployment as failed
    pub async fn mark_deployment_failed(
        &self,
        id: Uuid,
        error: &str,
    ) -> Result<Parser, ParserRepositoryError> {
        let row = sqlx::query(
            r#"
            UPDATE log_sources SET
                enabled = false,
                validated = false,
                validation_error = $2,
                deployed = false
            WHERE id = $1
            RETURNING
                id, name, description, source_type,
                parser_vrl, output_fields,
                dispatch_source_config_id, enabled, validated, validation_error,
                namespace, timezone, match_values, category, vendor, product,
                kind, enrich_kind, enrich_source, target_table, normalize_vrl,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(error)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ParserRepositoryError::NotFound(id))?;

        Ok(row_to_parser(&row))
    }
}

/// NAN-928 / NAN-930: stamp `dispatch_route_name` on every parser that
/// carries a `dispatch_source_config_id`. The Vector config generator
/// reads `dispatch_route_name` to emit a filter on the source-config's route.
///
/// Free function (not a method) so both `ParserService::deploy_to_vector`
/// (parser-only path that the API startup hook fires) and
/// `LogSourceService::deploy*` (log-source publish path) can share the
/// resolution — without this dedup, the two paths drifted: parser-deploy
/// produced a parser-owned Kafka source while log-source-deploy produced the
/// correct dispatched filter. NAN-930 follow-up.
///
/// NAN-5789: one fetch parser that cannot be routed (no
/// `dispatch_source_config_id`, or one naming a deleted source configuration)
/// never fails the resolve. It used to: one unfinished kafka draft refused
/// every render on the install, and the next unrelated log-source delete
/// answered `500 DATABASE_ERROR`. Such a parser keeps
/// `dispatch_route_name = None`, so the renderer leaves it out of the Vector
/// tree (`VectorConfigManager::without_unroutable_parsers`), never as a
/// parser-owned source and never as a filter on a missing route. Callers
/// report what was left out with [`crate::parsers::unrouted::report`], so a
/// skipped source always carries a visible reason (and a live one raises a
/// health event).
///
/// `safe_name` is computed in Rust (matches `source_configs::service::
/// safe_name`) so it stays Unicode-correct against `[^A-Za-z0-9]` regex
/// semantics (see RouteClaim doc).
pub async fn resolve_parser_dispatch_routes(
    pool: &sqlx::PgPool,
    parsers: &mut [Parser],
) -> Result<(), sqlx::Error> {
    let name_by_id = dispatch_config_names(pool, parsers).await?;
    if let Err(detail) = apply_resolved_dispatch_routes(parsers, &name_by_id) {
        tracing::warn!(%detail, "rendering without the fetch parsers that have no usable source configuration");
    }
    Ok(())
}

/// Whether a log source of this `source_type` reads through a source
/// configuration (kafka, S3/SQS, FDR, Pub/Sub, Event Hubs) rather than a push
/// lane. Any accepted spelling: classified through the one alias table,
/// [`crate::log_sources::ingest_transport::canonical`] (NAN-5789).
pub fn is_fetch_source_type(source_type: &str) -> bool {
    crate::log_sources::ingest_transport::is_fetch(source_type)
}

async fn dispatch_config_names(
    pool: &sqlx::PgPool,
    parsers: &[Parser],
) -> Result<std::collections::HashMap<Uuid, String>, sqlx::Error> {
    use std::collections::HashMap;
    let ids: Vec<Uuid> = parsers
        .iter()
        .filter_map(|p| p.dispatch_source_config_id)
        .collect();
    let mut unique = ids;
    unique.sort();
    unique.dedup();

    let name_by_id: HashMap<Uuid, String> = if unique.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as("SELECT id, name FROM source_configurations WHERE id = ANY($1)")
            .bind(&unique)
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect()
    };
    Ok(name_by_id)
}

/// Pure helper for `resolve_parser_dispatch_routes`'s in-memory phase.
///
/// Stamps `dispatch_route_name` on EVERY parser whose
/// `dispatch_source_config_id` resolves, and returns `Err` summarizing the
/// fetch parsers that are unbound or orphaned (those keep no route).
///
/// Pre-NAN-949 the orphan case logged a warn and fell through to the
/// legacy parser-owned-source branch — for Kafka that emits a source
/// pointing at `localhost:9092` with default topics, silently re-
/// introducing the NAN-928 footgun. An unrouted parser now has no route at
/// all, and the renderer leaves it out (NAN-5789: rather than failing the
/// whole render).
///
/// Split out so the orphan detection is unit-testable without a live
/// PG pool.
pub(crate) fn apply_resolved_dispatch_routes(
    parsers: &mut [Parser],
    name_by_id: &std::collections::HashMap<Uuid, String>,
) -> Result<(), String> {
    let mut invalid: Vec<String> = Vec::new();
    for parser in parsers.iter_mut() {
        if let Some(id) = parser.dispatch_source_config_id {
            if let Some(sc_name) = name_by_id.get(&id) {
                let safe: String = sc_name
                    .chars()
                    .map(|c| if c.is_alphanumeric() { c } else { '_' })
                    .collect::<String>()
                    .to_lowercase();
                parser.dispatch_route_name = Some(format!("{}_route", safe));
            } else {
                tracing::warn!(
                    parser = %parser.name,
                    dispatch_source_config_id = %id,
                    "dispatch source config not found; leaving the parser out of the render (never a fall-through to a default source)",
                );
                invalid.push(format!(
                    "{} ({id}: source-configuration no longer exists)",
                    parser.name
                ));
            }
        } else if parser.kind != "enrichment" && is_fetch_source_type(&parser.source_type) {
            tracing::warn!(
                parser = %parser.name,
                source_type = %parser.source_type,
                "fetch parser has no dispatch source configuration; leaving it out of the render",
            );
            invalid.push(format!(
                "{} (missing dispatch_source_config_id for {})",
                parser.name, parser.source_type
            ));
        }
    }
    if invalid.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{} parser(s) have no usable source-configuration dispatch: {}; \
         create or restore the source-configuration and bind dispatch_source_config_id",
        invalid.len(),
        invalid.join(", "),
    ))
}

/// Convert a database row to a Parser struct
fn row_to_parser(row: &sqlx::postgres::PgRow) -> Parser {
    Parser {
        id: row.get("id"),
        name: row.get("name"),
        description: row.get("description"),
        source_type: row.get("source_type"),
        parser_vrl: row.get("parser_vrl"),
        output_fields: row.get("output_fields"),
        feed_id: None, // log_sources doesn't have feed_id
        // NAN-928: try_get so existing parsers built from log_source rows
        // that pre-date migration 189 still load cleanly with None.
        dispatch_source_config_id: row.try_get("dispatch_source_config_id").unwrap_or(None),
        // Resolved at deploy time by the service layer.
        dispatch_route_name: None,
        namespace: row
            .try_get("namespace")
            .unwrap_or_else(|_| "default".to_string()),
        enabled: row.get("enabled"),
        validated: row.get("validated"),
        validation_error: row.get("validation_error"),
        timezone: row
            .try_get("timezone")
            .unwrap_or_else(|_| "UTC".to_string()),
        match_values: row.try_get("match_values").ok(),
        sampling_ratio: row.try_get("sampling_ratio").unwrap_or(None),
        sampling_exclude_condition: row.try_get("sampling_exclude_condition").unwrap_or(None),
        extension_vrl: row.try_get("extension_vrl").unwrap_or(None),
        extension_enabled: row.try_get("extension_enabled").unwrap_or(false),
        category: row.get("category"),
        vendor: row.get("vendor"),
        product: row.get("product"),
        // NAN-1149: try_get so rows predating migration 198 still load as logs.
        kind: row.try_get("kind").unwrap_or_else(|_| "log".to_string()),
        enrich_kind: row.try_get("enrich_kind").unwrap_or(None),
        enrich_source: row.try_get("enrich_source").unwrap_or(None),
        target_table: row.try_get("target_table").unwrap_or(None),
        normalize_vrl: row.try_get("normalize_vrl").unwrap_or(None),
        // NAN-5132: only the effective-deployed query selects it.
        activation_parked: row.try_get("activation_parked").unwrap_or(false),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::HashMap;

    fn parser_with_dispatch(name: &str, dispatch_id: Option<Uuid>) -> Parser {
        Parser {
            activation_parked: false,
            id: Uuid::new_v4(),
            name: name.to_string(),
            description: None,
            source_type: "kafka".to_string(),
            parser_vrl: String::new(),
            output_fields: None,
            feed_id: None,
            dispatch_source_config_id: dispatch_id,
            dispatch_route_name: None,
            namespace: "default".to_string(),
            enabled: true,
            validated: true,
            validation_error: None,
            timezone: "UTC".to_string(),
            match_values: None,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    // ----------------------------------------------------------------------
    // NAN-949: orphan-dispatch detection in apply_resolved_dispatch_routes.
    // Pure helper takes the resolved name_by_id map + parser slice and
    // stamps dispatch_route_name, returning Err for any orphan parser.
    // ----------------------------------------------------------------------

    #[test]
    fn apply_resolved_dispatch_routes_stamps_route_for_resolved_parser() {
        let sc_id = Uuid::new_v4();
        let mut parsers = vec![parser_with_dispatch("ds_auth", Some(sc_id))];
        let mut map = HashMap::new();
        map.insert(sc_id, "Prod Kafka".to_string());

        apply_resolved_dispatch_routes(&mut parsers, &map).expect("happy path must succeed");
        assert_eq!(
            parsers[0].dispatch_route_name.as_deref(),
            Some("prod_kafka_route"),
            "resolved parser must get safe_name(config.name) + _route",
        );
    }

    #[test]
    fn apply_resolved_dispatch_routes_returns_err_for_orphan_parser() {
        // Parser references a dispatch_source_config_id that's not in the
        // name_by_id map — this is the silent-failure mode NAN-928 set out
        // to eliminate (Kafka source falls back to localhost:9092). NAN-949
        // refuses to deploy rather than emitting the broken source.
        let orphan_id = Uuid::new_v4();
        let mut parsers = vec![parser_with_dispatch("ds_auth", Some(orphan_id))];
        let map: HashMap<Uuid, String> = HashMap::new();

        let err = apply_resolved_dispatch_routes(&mut parsers, &map)
            .expect_err("orphan must surface as Err");
        assert!(
            err.contains("ds_auth"),
            "error must name the orphan parser: {err}"
        );
        assert!(
            err.contains(&orphan_id.to_string()),
            "error must include the id: {err}"
        );
        assert!(
            err.contains("no longer exists"),
            "error must describe the failure mode: {err}"
        );
        // dispatch_route_name must NOT have been stamped — otherwise the
        // generator would happily emit a filter against a nonexistent route.
        assert!(
            parsers[0].dispatch_route_name.is_none(),
            "orphan parser's dispatch_route_name must remain None, got: {:?}",
            parsers[0].dispatch_route_name
        );
    }

    #[test]
    fn apply_resolved_dispatch_routes_ignores_routed_parsers_without_dispatch_id() {
        // Routed parsers consume the shared source_router and do not require a
        // source-configuration dispatch binding.
        let mut parsers = vec![parser_with_dispatch("plain_routed", None)];
        parsers[0].source_type = "routed".to_string();
        let map: HashMap<Uuid, String> = HashMap::new();

        apply_resolved_dispatch_routes(&mut parsers, &map)
            .expect("no-dispatch parsers must pass through");
        assert!(parsers[0].dispatch_route_name.is_none());
    }

    #[test]
    fn apply_resolved_dispatch_routes_rejects_fetch_parser_without_dispatch_id() {
        let mut parsers = vec![parser_with_dispatch("legacy_kafka", None)];
        let map: HashMap<Uuid, String> = HashMap::new();

        let err = apply_resolved_dispatch_routes(&mut parsers, &map)
            .expect_err("fetch parser must use a source-configuration");
        assert!(
            err.contains("legacy_kafka"),
            "error must name the parser: {err}"
        );
        assert!(
            err.contains("missing dispatch_source_config_id"),
            "error must name the required modern binding: {err}"
        );
    }

    #[test]
    fn apply_resolved_dispatch_routes_reports_all_orphans_not_just_first() {
        // Operators get one error listing every broken parser, not a
        // whack-a-mole sequence of one-at-a-time failures.
        let mut parsers = vec![
            parser_with_dispatch("good_one", Some(Uuid::new_v4())),
            parser_with_dispatch("orphan_a", Some(Uuid::new_v4())),
            parser_with_dispatch("orphan_b", Some(Uuid::new_v4())),
        ];
        let mut map = HashMap::new();
        map.insert(
            parsers[0].dispatch_source_config_id.unwrap(),
            "Good".to_string(),
        );

        let err = apply_resolved_dispatch_routes(&mut parsers, &map)
            .expect_err("two orphans must surface as Err");
        assert!(err.contains("orphan_a"), "error must list orphan_a: {err}");
        assert!(err.contains("orphan_b"), "error must list orphan_b: {err}");
        assert!(err.contains("2 parser(s)"), "error must count: {err}");
        // The good parser STILL got its route stamped before we hit the
        // first orphan — that's fine; the caller fails the deploy on Err
        // and the route stamp on `good_one` is in-memory only.
        assert_eq!(
            parsers[0].dispatch_route_name.as_deref(),
            Some("good_route"),
        );
    }

    #[test]
    fn every_fetch_alias_is_a_fetch_source_type() {
        for st in ["kafka", "aws_s3", "aws_sqs", "sqs", "crowdstrike_fdr", "fdr", "s3", "gcp_pubsub", "pubsub", "azure_event_hubs", "event_hubs", "eventhubs", "KAFKA", " Aws_S3 "] {
            assert!(is_fetch_source_type(st), "{st}");
        }
        for st in ["routed", "vector", "splunk_hec", "otlp", ""] {
            assert!(!is_fetch_source_type(st), "{st}");
        }
    }

    #[test]
    fn apply_resolved_dispatch_routes_handles_empty_parsers_slice() {
        let mut parsers: Vec<Parser> = vec![];
        let map: HashMap<Uuid, String> = HashMap::new();
        apply_resolved_dispatch_routes(&mut parsers, &map).expect("empty input is OK");
    }
}
