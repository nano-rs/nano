// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parsers & `nano/etch` Git Adapter (Pull + Push PR for Auto-Heal Repairs, NAN-6442).
//!
//! Pull invariants:
//! - Parses `parsers/` YAML via `nanosiem_core::parser_repository::parse_parser_yaml`
//!   and `etch/` recipes via `ocsf_forge::cegis::parse_parser_yaml`.
//! - Validates VRL syntax, safety, and Vector env-interpolation hygiene via
//!   `nanosiem_core::vector_env::reject_vrl_interpolation` and
//!   `VrlValidator::new().validate_vrl_bounded(...)`.
//! - Persists custom `parsers/` into the real `log_sources` table (`source_type = 'routed'`,
//!   `match_values = TEXT[]`, `enabled = FALSE`, `deployed = FALSE`), enforcing the
//!   data-source tier cap (`data_source_cap`) on new rows, refusing to overwrite
//!   first-party `parser_repositories` / `parser_imports` rows or `kind != 'log'` rows,
//!   and NEVER re-enabling an operator-disabled log source or clobbering transport config.
//! - Never re-enables a `forged_parsers` row that an operator set to `disabled`.
//!
//! Push invariants:
//! - `nano/etch` drift repairs open or append to the single rolling `nano/sync/etch` PR.
//! - Breaking `etch_impact` changes ALWAYS attach `SafetyBoundaryKind::BreakingEtchImpact`
//!   so PR review is required even when `sync_mode == auto`.

use nanosiem_core::git_integration::{
    ChangeEligibility, GitArtifactDomain, GitFileChange, GitIntegration, GitPrPushRequest,
    GitSyncTrigger, SafetyBoundaryKind,
};
use nanosiem_core::log_sources::cadence::initial_stale_threshold_minutes;
use nanosiem_core::log_sources::data_source_cap;
use nanosiem_core::log_telemetry::repository::is_safe_source_type;
use nanosiem_core::parser_repository::parse_parser_yaml;
use nanosiem_parsers::parsers::VrlValidator;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::collections::HashSet;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsersEtchSyncStats {
    pub parsers_applied: usize,
    pub etch_recipes_applied: usize,
    pub skipped_disabled: usize,
    pub rejected: usize,
    pub errors: Vec<String>,
    /// True iff an already-active `forged_parsers` row was updated (signals
    /// caller to reconcile ingest pipelines).
    pub active_etch_updated: bool,
}

/// Validated custom VRL log parser ready for `log_sources` persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGitParser {
    pub name: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    /// Safe `source_type` routing aliases stored in `log_sources.match_values`.
    /// (`log_sources.source_type` itself is the ingestion transport method, `'routed'`.)
    pub match_values: Vec<String>,
    pub parser_vrl: String,
}

/// Validated `nano/etch` recipe ready for `forged_parsers` persistence.
#[derive(Debug, Clone)]
pub struct ValidatedGitEtchRecipe {
    pub name: String,
    pub yaml_body: String,
    pub ir_json: Option<Value>,
    pub source_hint: Option<String>,
}

/// Validate a custom `parsers/<slug>/parser.yaml` file (YAML + metadata bounds +
/// `match_values` allow-list + Vector env-interpolation check + VRL compilation/safety).
pub async fn validate_git_parser_file(
    path: &str,
    content: &str,
) -> Result<ValidatedGitParser, String> {
    let parsed = parse_parser_yaml(content)
        .map_err(|e| format!("{path}: invalid parser.yaml: {e}"))?;

    if let Some(ref kind) = parsed.kind {
        if !kind.trim().eq_ignore_ascii_case("log") {
            return Err(format!(
                "{path}: unsupported parser kind '{kind}'; only standard log parsers (kind: log) are supported via Git pull sync"
            ));
        }
    }

    let name = parsed.name.trim().to_string();
    if name.is_empty() || name.len() > 255 {
        return Err(format!(
            "{path}: parser name must be 1..=255 characters"
        ));
    }

    let vrl = parsed
        .parser_vrl
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{path}: parser.yaml is missing non-empty parser_vrl"))?;

    // Parity with ParserRepositoryService::repository_vrl_verdict: forbid Vector
    // `${ENV_VAR}` interpolation in customer Git parser VRL.
    nanosiem_core::vector_env::reject_vrl_interpolation("parser_vrl", vrl)
        .map_err(|e| format!("{path}: {e}"))?;

    let validator = VrlValidator::new();
    let verdict = validator
        .validate_vrl_bounded(vrl)
        .await
        .map_err(|e| format!("{path}: VRL validation error: {e}"))?;
    if !verdict.valid {
        return Err(format!(
            "{path}: VRL failed compilation/safety: {}",
            verdict.error.unwrap_or_else(|| "unknown VRL error".to_string())
        ));
    }

    let mut match_values = Vec::new();
    let mut seen = HashSet::new();
    if let Some(ref raw_values) = parsed.match_values {
        for raw in raw_values {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_safe_source_type(trimmed) {
                return Err(format!(
                    "{path}: unsafe match_values entry '{trimmed}' (must be ASCII alphanumeric plus '_' or '-')"
                ));
            }
            if seen.insert(trimmed.to_string()) {
                match_values.push(trimmed.to_string());
            }
        }
    }
    if match_values.is_empty() {
        if !is_safe_source_type(&name) {
            return Err(format!(
                "{path}: parser.yaml has no match_values and name '{name}' is not a valid source_type identifier (specify explicit match_values)"
            ));
        }
        match_values.push(name.clone());
    }

    let trim_bounded = |field: &str, value: Option<String>, max_len: usize| -> Result<Option<String>, String> {
        match value.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(s) if s.len() > max_len => Err(format!(
                "{path}: parser {field} exceeds maximum length of {max_len} characters"
            )),
            other => Ok(other),
        }
    };

    let description = parsed
        .description
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let category = trim_bounded("category", parsed.category, 100)?;
    let vendor = trim_bounded("vendor", parsed.vendor, 255)?;
    let product = trim_bounded("product", parsed.product, 255)?;

    Ok(ValidatedGitParser {
        name,
        description,
        category,
        vendor,
        product,
        match_values,
        parser_vrl: vrl.to_string(),
    })
}

/// Snapshot of an existing `log_sources` row locked inside a Git sync transaction.
#[derive(Debug, sqlx::FromRow)]
struct ExistingLogSourceRow {
    id: uuid::Uuid,
    kind: String,
    parser_vrl: String,
    description: Option<String>,
    category: Option<String>,
    vendor: Option<String>,
    product: Option<String>,
    match_values: Option<Vec<String>>,
    is_first_party: bool,
}

/// Determine whether a validated Git parser carries any non-no-op changes relative
/// to an existing `log_sources` row.
fn log_source_has_changes(
    existing: &ExistingLogSourceRow,
    validated: &ValidatedGitParser,
) -> (bool, bool) {
    let fields_changed = existing.parser_vrl != validated.parser_vrl
        || (validated.description.is_some() && existing.description != validated.description)
        || (validated.category.is_some() && existing.category != validated.category)
        || (validated.vendor.is_some() && existing.vendor != validated.vendor)
        || (validated.product.is_some() && existing.product != validated.product);

    let existing_values = existing.match_values.as_deref().unwrap_or(&[]);
    let match_values_changed = validated
        .match_values
        .iter()
        .any(|mv| !existing_values.iter().any(|cur| cur == mv));

    (fields_changed, match_values_changed)
}

/// Validate a declarative `etch/<slug>/recipe.yaml` (or `parser.yaml`) file using
/// bounded YAML parsing (`yaml_budget`), `ocsf-forge`, and `VrlValidator`.
///
/// Rejects raw-VRL-only recipes that omit a declarative `ir:` section so unattended
/// Git sync cannot bypass the IR-required gate.
pub async fn validate_git_etch_recipe(
    path: &str,
    content: &str,
) -> Result<ValidatedGitEtchRecipe, String> {
    // Enforce YAML anchor/depth/alias budget BEFORE passing to ocsf-forge.
    let _: serde_yaml::Value = nanosiem_core::yaml_budget::from_str(content)
        .map_err(|e| format!("{path}: nano/etch YAML failed budget/syntax check: {e}"))?;

    let parsed = ocsf_forge::cegis::parse_parser_yaml(content)
        .map_err(|e| format!("{path}: invalid nano/etch recipe YAML: {e:#}"))?;

    let Some(ref ir) = parsed.ir else {
        return Err(format!(
            "{path}: nano/etch recipe from Git must declare 'ir:' (raw-VRL-only recipes are forbidden from unattended Git sync)"
        ));
    };

    if !parsed.parser_vrl.trim().is_empty() {
        let validator = VrlValidator::new();
        let verdict = validator
            .validate_vrl_bounded(&parsed.parser_vrl)
            .await
            .map_err(|e| format!("{path}: etch VRL validation error: {e}"))?;
        if !verdict.valid {
            return Err(format!(
                "{path}: etch VRL failed compilation/safety: {}",
                verdict.error.unwrap_or_else(|| "unknown VRL error".to_string())
            ));
        }
    }

    let ir_json = Some(
        serde_json::to_value(ir)
            .map_err(|e| format!("{path}: failed to serialize declarative IR: {e}"))?,
    );
    let source_hint = parsed.source_type.clone();

    Ok(ValidatedGitEtchRecipe {
        name: parsed.name,
        yaml_body: content.to_string(),
        ir_json,
        source_hint,
    })
}

/// Apply validated `parsers/` (into `log_sources`) and `etch/` (into `forged_parsers`)
/// files into Postgres without clobbering disabled or first-party parsers.
///
/// - Custom `parsers/` land in `log_sources` with `source_type = 'routed'`,
///   `enabled = FALSE`, `deployed = FALSE`, and `validated = TRUE`. Updates to
///   existing customer-owned `log_sources` NEVER re-enable an operator-disabled
///   row, NEVER touch ingestion transport fields (`source_type`,
///   `dispatch_source_config_id`), and atomically union `match_values` without
///   narrowing existing aliases.
/// - New `etch/` recipes land `disabled` with an immutable `forged_parser_revisions`
///   snapshot until explicitly enabled/promoted; updates to existing `active`
///   recipes bump revision, append to `forged_parser_revisions`, and signal
///   pipeline reconciliation.
pub async fn apply_git_parsers_and_etch(
    pool: &PgPool,
    tenant_id: &str,
    parser_files: &[(String, String)],
    etch_files: &[(String, String)],
) -> ParsersEtchSyncStats {
    let mut stats = ParsersEtchSyncStats::default();

    // Read tier data-source cap ONCE before opening any transaction (NAN-2202 / NAN-6448).
    let ds_cap = if parser_files.is_empty() {
        None
    } else {
        Some(data_source_cap(pool).await)
    };

    for (path, content) in parser_files {
        let validated = match validate_git_parser_file(path, content).await {
            Ok(v) => v,
            Err(err) => {
                stats.rejected += 1;
                stats.errors.push(err);
                continue;
            }
        };

        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: log_sources tx begin failed: {e}"));
                continue;
            }
        };

        // Lock existing log_sources row inside transaction and check first-party ownership.
        let existing: Option<ExistingLogSourceRow> = match sqlx::query_as(
            "SELECT \
                ls.id, \
                ls.kind, \
                ls.parser_vrl, \
                ls.description, \
                ls.category, \
                ls.vendor, \
                ls.product, \
                ls.match_values, \
                (ls.source_parser_repository_id IS NOT NULL \
                 OR EXISTS (SELECT 1 FROM parser_imports pi WHERE pi.log_source_id = ls.id)) AS is_first_party \
             FROM log_sources ls \
             WHERE ls.name = $1 \
             FOR UPDATE",
        )
        .bind(&validated.name)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: log_sources lookup failed: {e}"));
                continue;
            }
        };

        match existing {
            Some(row) => {
                if row.is_first_party {
                    let _ = tx.rollback().await;
                    stats.rejected += 1;
                    stats.errors.push(format!(
                        "{path}: log source '{}' is managed by a first-party parser repository and cannot be overwritten from customer Git",
                        validated.name
                    ));
                    continue;
                }
                if row.kind != "log" {
                    let _ = tx.rollback().await;
                    stats.rejected += 1;
                    stats.errors.push(format!(
                        "{path}: log source '{}' has kind '{}' and cannot be overwritten as a standard log parser",
                        validated.name, row.kind
                    ));
                    continue;
                }

                let (fields_changed, match_values_changed) =
                    log_source_has_changes(&row, &validated);
                if !fields_changed && !match_values_changed {
                    let _ = tx.rollback().await;
                    continue;
                }

                if fields_changed {
                    // NEVER touch `enabled`, `source_type`, `dispatch_source_config_id`,
                    // `kind`, or `lifecycle_status`. Mirror UPDATE_LOG_SOURCE_SQL (NAN-5321):
                    // clear `deployed` only when `parser_vrl` changed and no active
                    // `log_source_versions` snapshot is published.
                    if let Err(e) = sqlx::query(
                        "UPDATE log_sources SET \
                            description = COALESCE($2, description), \
                            category = COALESCE($3, category), \
                            vendor = COALESCE($4, vendor), \
                            product = COALESCE($5, product), \
                            parser_vrl = $6, \
                            validated = TRUE, \
                            validation_error = NULL, \
                            deployed = CASE \
                                WHEN parser_vrl IS DISTINCT FROM $6 \
                                     AND NOT EXISTS ( \
                                         SELECT 1 FROM log_source_versions lsv \
                                         WHERE lsv.log_source_id = log_sources.id \
                                           AND lsv.is_active = TRUE \
                                     ) THEN FALSE \
                                ELSE deployed \
                            END, \
                            updated_at = NOW() \
                         WHERE id = $1",
                    )
                    .bind(row.id)
                    .bind(&validated.description)
                    .bind(&validated.category)
                    .bind(&validated.vendor)
                    .bind(&validated.product)
                    .bind(&validated.parser_vrl)
                    .execute(&mut *tx)
                    .await
                    {
                        stats.rejected += 1;
                        stats
                            .errors
                            .push(format!("{path}: log_sources update failed: {e}"));
                        continue;
                    }
                }

                if match_values_changed {
                    // NAN-2268: atomically union match_values without dropping existing primary aliases.
                    if let Err(e) = sqlx::query(
                        "UPDATE log_sources \
                         SET match_values = COALESCE(match_values, ARRAY[]::TEXT[]) || ( \
                                 SELECT COALESCE(array_agg(t.v ORDER BY t.ord), ARRAY[]::TEXT[]) \
                                 FROM unnest($2::TEXT[]) WITH ORDINALITY AS t(v, ord) \
                                 WHERE NOT (t.v = ANY(COALESCE(log_sources.match_values, ARRAY[]::TEXT[]))) \
                             ), \
                             updated_at = NOW() \
                         WHERE id = $1 \
                           AND EXISTS ( \
                                 SELECT 1 FROM unnest($2::TEXT[]) AS n(v) \
                                 WHERE NOT (n.v = ANY(COALESCE(log_sources.match_values, ARRAY[]::TEXT[]))) \
                             )",
                    )
                    .bind(row.id)
                    .bind(&validated.match_values)
                    .execute(&mut *tx)
                    .await
                    {
                        stats.rejected += 1;
                        stats.errors.push(format!(
                            "{path}: log_sources match_values union failed: {e}"
                        ));
                        continue;
                    }
                }
            }
            None => {
                // Enforce tier data-source limit inside the transaction before inserting (fail closed).
                match ds_cap.as_ref() {
                    Some(Ok(cap)) => {
                        if let Err(err) = cap.enforce(&mut *tx).await {
                            let _ = tx.rollback().await;
                            stats.rejected += 1;
                            stats.errors.push(format!(
                                "{path}: data source limit blocked creating '{}': {err}",
                                validated.name
                            ));
                            continue;
                        }
                    }
                    Some(Err(err)) => {
                        let _ = tx.rollback().await;
                        stats.rejected += 1;
                        stats.errors.push(format!(
                            "{path}: failed to load data source tier cap before creating '{}': {err}",
                            validated.name
                        ));
                        continue;
                    }
                    None => unreachable!("ds_cap loaded whenever parser_files is non-empty"),
                }

                let stale_threshold_minutes = initial_stale_threshold_minutes(
                    "routed",
                    Some(&validated.match_values),
                );
                if let Err(e) = sqlx::query(
                    "INSERT INTO log_sources ( \
                        name, description, namespace, timezone, source_type, \
                        parser_vrl, category, vendor, product, \
                        match_field, match_values, \
                        validated, validation_error, deployed, enabled, \
                        lifecycle_status, kind, stale_threshold_minutes \
                     ) \
                     VALUES ( \
                        $1, $2, 'default', 'UTC', 'routed', \
                        $3, $4, $5, $6, \
                        'source_type', $7, \
                        TRUE, NULL, FALSE, FALSE, \
                        'active', 'log', $8 \
                     )",
                )
                .bind(&validated.name)
                .bind(&validated.description)
                .bind(&validated.parser_vrl)
                .bind(&validated.category)
                .bind(&validated.vendor)
                .bind(&validated.product)
                .bind(&validated.match_values)
                .bind(stale_threshold_minutes)
                .execute(&mut *tx)
                .await
                {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{path}: log_sources insert failed: {e}"));
                    continue;
                }
            }
        }

        match tx.commit().await {
            Ok(()) => stats.parsers_applied += 1,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: log_sources commit failed: {e}"));
            }
        }
    }

    for (path, content) in etch_files {
        let validated = match validate_git_etch_recipe(path, content).await {
            Ok(v) => v,
            Err(err) => {
                stats.rejected += 1;
                stats.errors.push(err);
                continue;
            }
        };

        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: etch tx begin failed: {e}"));
                continue;
            }
        };

        // Lock existing forged parser row inside transaction and propagate DB errors.
        let existing: Option<(String, i32, String)> = match sqlx::query_as(
            "SELECT status, current_revision, yaml_body \
             FROM forged_parsers \
             WHERE tenant_id = $1 AND name = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(&validated.name)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{path}: forged_parsers lookup failed: {e}"));
                continue;
            }
        };

        // Respect operator-disabled forged parsers: NEVER re-enable or clobber from Git.
        if let Some((ref status, _, _)) = existing {
            if status == "disabled" {
                let _ = tx.rollback().await;
                stats.skipped_disabled += 1;
                continue;
            }
        }

        // Skip no-op updates if YAML body is already identical.
        if let Some((_, _, ref old_yaml)) = existing {
            if old_yaml == &validated.yaml_body {
                let _ = tx.rollback().await;
                continue;
            }
        }

        // Compute monotonic next revision from `forged_parser_revisions` + `current_revision`.
        let max_hist_rev: i32 = match sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) FROM forged_parser_revisions \
             WHERE tenant_id = $1 AND parser_name = $2",
        )
        .bind(tenant_id)
        .bind(&validated.name)
        .fetch_one(&mut *tx)
        .await
        {
            Ok(r) => r,
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{path}: forged_parser_revisions lookup failed: {e}"
                ));
                continue;
            }
        };
        let current_rev = existing.as_ref().map(|(_, rev, _)| *rev).unwrap_or(0);
        let next_rev = max_hist_rev.max(current_rev) + 1;

        let was_active = existing
            .as_ref()
            .is_some_and(|(status, _, _)| status == "active");

        // New `etch/` recipes land `disabled` until an admin promotes/enables them;
        // updates to an already-active recipe update its revision in place.
        let write_res = if existing.is_some() {
            sqlx::query(
                "UPDATE forged_parsers SET \
                    current_revision = $3, \
                    yaml_body = $4, \
                    ir_json = $5, \
                    source_hint = COALESCE($6, source_hint), \
                    updated_by = 'git_sync', \
                    updated_at = NOW() \
                 WHERE tenant_id = $1 AND name = $2 AND status != 'disabled'",
            )
            .bind(tenant_id)
            .bind(&validated.name)
            .bind(next_rev)
            .bind(&validated.yaml_body)
            .bind(&validated.ir_json)
            .bind(&validated.source_hint)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "INSERT INTO forged_parsers \
                    (tenant_id, name, current_revision, status, yaml_body, ir_json, source_hint, updated_by) \
                 VALUES ($1, $2, $3, 'disabled', $4, $5, $6, 'git_sync')",
            )
            .bind(tenant_id)
            .bind(&validated.name)
            .bind(next_rev)
            .bind(&validated.yaml_body)
            .bind(&validated.ir_json)
            .bind(&validated.source_hint)
            .execute(&mut *tx)
            .await
        };

        if let Err(e) = write_res {
            stats.rejected += 1;
            stats
                .errors
                .push(format!("{path}: etch recipe upsert failed: {e}"));
            continue;
        }

        let change_reason = if was_active {
            format!("Git pull sync updated active recipe ({path})")
        } else {
            format!("Git pull sync staged new recipe as disabled ({path})")
        };

        let rev_res = sqlx::query(
            "INSERT INTO forged_parser_revisions \
                (tenant_id, parser_name, revision, yaml_body, ir_json, change_reason, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, 'git_sync')",
        )
        .bind(tenant_id)
        .bind(&validated.name)
        .bind(next_rev)
        .bind(&validated.yaml_body)
        .bind(&validated.ir_json)
        .bind(&change_reason)
        .execute(&mut *tx)
        .await;

        match rev_res {
            Ok(_) => match tx.commit().await {
                Ok(()) => {
                    stats.etch_recipes_applied += 1;
                    if was_active {
                        stats.active_etch_updated = true;
                    }
                }
                Err(e) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{path}: etch recipe commit failed: {e}"));
                }
            },
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{path}: forged_parser_revisions insert failed: {e}"
                ));
            }
        }
    }

    stats
}

/// Build a `GitPrPushRequest` for a `nano/etch` Auto-Heal repair.
///
/// When `breaking_impact_count > 0`, attaches [`SafetyBoundaryKind::BreakingEtchImpact`]
/// so the repair ALWAYS requires human PR review even when `sync_mode == auto`.
pub fn build_etch_repair_pr_request(
    integration: &GitIntegration,
    parser_slug: &str,
    repaired_yaml: &str,
    impacted_extra_files: Vec<GitFileChange>,
    breaking_impact_count: usize,
    summary_reason: &str,
) -> GitPrPushRequest {
    let etch_dir = integration.manifest_path_overrides.etch_dir();
    let recipe_path = format!("{etch_dir}/{}/recipe.yaml", super::rules_adapter::slugify(parser_slug));

    let mut files = Vec::with_capacity(1 + impacted_extra_files.len());
    files.push(GitFileChange {
        path: recipe_path.clone(),
        content: repaired_yaml.to_string(),
    });
    files.extend(impacted_extra_files);

    let mut safety_boundaries = Vec::new();
    if breaking_impact_count > 0 {
        safety_boundaries.push(SafetyBoundaryKind::BreakingEtchImpact);
    }

    GitPrPushRequest {
        domain: GitArtifactDomain::Etch,
        trigger: GitSyncTrigger::Etch,
        eligibility: ChangeEligibility::Eligible { safety_boundaries },
        files,
        commit_message: format!("fix(etch): repair parser '{parser_slug}'"),
        change_summary_line: format!(
            "Repaired `nano/etch` parser `{parser_slug}` (`{recipe_path}`, breaking_impact={breaking_impact_count}): {}",
            summary_reason.trim()
        ),
        pr_title_override: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_existing() -> ExistingLogSourceRow {
        ExistingLogSourceRow {
            id: uuid::Uuid::nil(),
            kind: "log".to_string(),
            parser_vrl: ".class_uid = 3002".to_string(),
            description: Some("Existing desc".to_string()),
            category: Some("identity".to_string()),
            vendor: Some("Okta".to_string()),
            product: Some("SSO".to_string()),
            match_values: Some(vec!["okta".to_string(), "okta_legacy".to_string()]),
            is_first_party: false,
        }
    }

    fn sample_validated() -> ValidatedGitParser {
        ValidatedGitParser {
            name: "okta_custom".to_string(),
            description: Some("Existing desc".to_string()),
            category: Some("identity".to_string()),
            vendor: Some("Okta".to_string()),
            product: Some("SSO".to_string()),
            match_values: vec!["okta".to_string()],
            parser_vrl: ".class_uid = 3002".to_string(),
        }
    }

    #[test]
    fn log_source_has_changes_skips_noop_and_never_narrows_match_values() {
        let existing = sample_existing();
        // Omitting `okta_legacy` from Git must NOT trigger an update (union-never-narrow).
        let validated = sample_validated();
        assert_eq!(log_source_has_changes(&existing, &validated), (false, false));

        // Adding a brand-new alias flags only match_values_changed.
        let mut with_new_alias = sample_validated();
        with_new_alias.match_values.push("okta_system".to_string());
        assert_eq!(
            log_source_has_changes(&existing, &with_new_alias),
            (false, true)
        );

        // Changing parser_vrl flags fields_changed.
        let mut with_new_vrl = sample_validated();
        with_new_vrl.parser_vrl = ".class_uid = 3002\n.severity_id = 1".to_string();
        assert_eq!(
            log_source_has_changes(&existing, &with_new_vrl),
            (true, false)
        );
    }

    #[test]
    fn parsers_adapter_sql_targets_log_sources_and_never_nonexistent_parsers_table() {
        let src = include_str!("parsers_etch_adapter.rs");
        // Split out this test block so we inspect only production code above `#[cfg(test)]`.
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains("FROM parsers")
                && !prod.contains("UPDATE parsers")
                && !prod.contains("INTO parsers"),
            "parsers_etch_adapter must target `log_sources`, never the removed `parsers` table"
        );
        assert!(prod.contains("FROM log_sources"));
        assert!(prod.contains("UPDATE log_sources"));
        assert!(prod.contains("INSERT INTO log_sources"));
        assert!(
            !prod.contains("enabled = TRUE") && !prod.contains("enabled = true"),
            "Git pull sync must NEVER enable a log_sources row"
        );
    }
}
