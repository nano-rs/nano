// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL persistence and notification fan-out for `nano/etch` parser
//! change proposals (`etch_parser_change_proposals`, `etch_parser_impact_items`).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use nanosiem_core::db::repository::NotificationRepository;
use nanosiem_core::health::repository::HealthNotification;
use nanosiem_core::health::HealthRepository;
use nanosiem_core::models::{NewNotification, NotificationType};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgRow, PgPool, Row};
use uuid::Uuid;

use super::types::{
    DraftImpactItem, EtchChangeProposal, EtchFieldDiff, EtchImpactItem, EtchValidationReport,
};
use crate::error::ApiError;

/// Parameters for inserting a new parser change proposal together with its
/// downstream impact items in one transaction.
#[derive(Debug, Clone)]
pub struct NewChangeProposal {
    pub tenant_id: String,
    pub parser_name: String,
    pub source_type: String,
    pub trigger_kind: String,
    pub status: String,
    pub prior_revision: Option<i32>,
    pub promoted_revision: Option<i32>,
    pub prior_yaml: Option<String>,
    pub candidate_yaml: String,
    pub candidate_fingerprints: Vec<String>,
    pub source_hint: Option<String>,
    pub is_builtin_override: bool,
    pub change_reason: String,
    pub field_diff: EtchFieldDiff,
    pub breaking_count: i32,
    pub beneficial_count: i32,
    pub pivt_summary: Option<String>,
    pub created_by: Option<Uuid>,
}

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("42P01")
}

fn proposal_from_row(row: &PgRow) -> EtchChangeProposal {
    let field_diff_json: Value = row
        .try_get("field_diff_json")
        .unwrap_or_else(|_| Value::Object(Default::default()));
    let field_diff: EtchFieldDiff = serde_json::from_value(field_diff_json).unwrap_or_default();

    let fp_json: Value = row
        .try_get("candidate_fingerprints")
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let candidate_fingerprints: Vec<String> = serde_json::from_value(fp_json).unwrap_or_default();

    EtchChangeProposal {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        parser_name: row.get("parser_name"),
        source_type: row.get("source_type"),
        trigger_kind: row.get("trigger_kind"),
        status: row.get("status"),
        prior_revision: row.get("prior_revision"),
        promoted_revision: row.get("promoted_revision"),
        change_reason: row.get("change_reason"),
        field_diff,
        breaking_count: row.get("breaking_count"),
        beneficial_count: row.get("beneficial_count"),
        pivt_summary: row.get("pivt_summary"),
        reviewed_by: row.get("reviewed_by"),
        reviewed_at: row.get("reviewed_at"),
        promoted_at: row.get("promoted_at"),
        rolled_back_at: row.get("rolled_back_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        prior_yaml: row.get("prior_yaml"),
        candidate_yaml: row.get("candidate_yaml"),
        candidate_fingerprints,
        source_hint: row.get("source_hint"),
        is_builtin_override: row.get("is_builtin_override"),
        created_by: row.get("created_by"),
    }
}

fn impact_item_from_row(row: &PgRow) -> EtchImpactItem {
    let affected_json: Value = row
        .try_get("affected_fields")
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let affected_fields: Vec<String> = serde_json::from_value(affected_json).unwrap_or_default();

    let validation_report_json: Option<Value> = row.get("validation_report_json");
    let validation_report: Option<EtchValidationReport> = validation_report_json
        .and_then(|v| serde_json::from_value(v).ok());

    EtchImpactItem {
        id: row.get("id"),
        proposal_id: row.get("proposal_id"),
        object_type: row.get("object_type"),
        object_id: row.get("object_id"),
        sub_object_id: row.get("sub_object_id"),
        object_name: row.get("object_name"),
        owner_id: row.get("owner_id"),
        impact_severity: row.get("impact_severity"),
        affected_fields,
        original_query: row.get("original_query"),
        proposed_query: row.get("proposed_query"),
        rewrite_source: row.get("rewrite_source"),
        rewrite_rationale: row.get("rewrite_rationale"),
        validation_status: row.get("validation_status"),
        validation_report,
        apply_status: row.get("apply_status"),
        applied_at: row.get("applied_at"),
        apply_error: row.get("apply_error"),
        tenant_id: row.get("tenant_id"),
        original_meta_json: row.get("original_meta_json"),
        proposed_meta_json: row.get("proposed_meta_json"),
    }
}

/// Persist a new parser change proposal and all of its downstream impact items atomically.
pub async fn insert_proposal_with_items(
    pool: &PgPool,
    new_proposal: &NewChangeProposal,
    draft_items: &[DraftImpactItem],
) -> Result<(EtchChangeProposal, Vec<EtchImpactItem>), ApiError> {
    let field_diff_json = serde_json::to_value(&new_proposal.field_diff)
        .map_err(|e| ApiError::InternalError(format!("failed serializing field_diff: {e}")))?;
    let fp_json = serde_json::to_value(&new_proposal.candidate_fingerprints)
        .map_err(|e| ApiError::InternalError(format!("failed serializing fingerprints: {e}")))?;

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let proposal_row = sqlx::query(
        r#"
        INSERT INTO etch_parser_change_proposals (
            tenant_id,
            parser_name,
            source_type,
            trigger_kind,
            status,
            prior_revision,
            promoted_revision,
            prior_yaml,
            candidate_yaml,
            candidate_fingerprints,
            source_hint,
            is_builtin_override,
            change_reason,
            field_diff_json,
            breaking_count,
            beneficial_count,
            pivt_summary,
            created_by,
            promoted_at
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
            CASE WHEN $5 IN ('promoted_auto', 'promoted_after_review', 'promoted_pivt_auto')
                 THEN NOW() ELSE NULL END
        )
        RETURNING *
        "#,
    )
    .bind(&new_proposal.tenant_id)
    .bind(&new_proposal.parser_name)
    .bind(&new_proposal.source_type)
    .bind(&new_proposal.trigger_kind)
    .bind(&new_proposal.status)
    .bind(new_proposal.prior_revision)
    .bind(new_proposal.promoted_revision)
    .bind(&new_proposal.prior_yaml)
    .bind(&new_proposal.candidate_yaml)
    .bind(&fp_json)
    .bind(&new_proposal.source_hint)
    .bind(new_proposal.is_builtin_override)
    .bind(&new_proposal.change_reason)
    .bind(&field_diff_json)
    .bind(new_proposal.breaking_count)
    .bind(new_proposal.beneficial_count)
    .bind(&new_proposal.pivt_summary)
    .bind(new_proposal.created_by)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let proposal = proposal_from_row(&proposal_row);
    let mut persisted_items = Vec::with_capacity(draft_items.len());

    for draft in draft_items {
        let affected_json = serde_json::to_value(&draft.affected_fields)
            .unwrap_or_else(|_| Value::Array(Vec::new()));
        let default_validation = if draft.impact_severity == "breaking" {
            "unvalidated"
        } else {
            "skipped"
        };
        let default_apply = if draft.impact_severity == "breaking" {
            "pending"
        } else {
            "skipped"
        };

        let item_row = sqlx::query(
            r#"
            INSERT INTO etch_parser_impact_items (
                proposal_id,
                tenant_id,
                object_type,
                object_id,
                sub_object_id,
                object_name,
                owner_id,
                impact_severity,
                affected_fields,
                original_query,
                original_meta_json,
                validation_status,
                apply_status
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING *
            "#,
        )
        .bind(proposal.id)
        .bind(&proposal.tenant_id)
        .bind(&draft.object_type)
        .bind(draft.object_id)
        .bind(&draft.sub_object_id)
        .bind(&draft.object_name)
        .bind(draft.owner_id)
        .bind(&draft.impact_severity)
        .bind(&affected_json)
        .bind(&draft.original_query)
        .bind(&draft.original_meta_json)
        .bind(default_validation)
        .bind(default_apply)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

        persisted_items.push(impact_item_from_row(&item_row));
    }

    tx.commit()
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    Ok((proposal, persisted_items))
}

/// List proposals for `tenant_id` with optional status/parser filters and pagination.
/// Returns `(proposals, total_matching, pending_review_count)`.
pub async fn list_proposals(
    pool: &PgPool,
    tenant_id: &str,
    status: Option<&str>,
    parser_name: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<EtchChangeProposal>, i64, i64), ApiError> {
    list_proposals_excluding_sources(pool, tenant_id, status, parser_name, &[], limit, offset).await
}

/// List proposals for `tenant_id`, filtering out any denied source/parser slugs
/// directly in SQL BEFORE pagination and counts so source-restricted viewers
/// never suffer pre-filter page truncation (`P3`) or denied-source leaks.
pub async fn list_proposals_excluding_sources(
    pool: &PgPool,
    tenant_id: &str,
    status: Option<&str>,
    parser_name: Option<&str>,
    denied_terms: &[String],
    limit: i64,
    offset: i64,
) -> Result<(Vec<EtchChangeProposal>, i64, i64), ApiError> {
    let clamped_limit = limit.clamp(1, 200);
    let clamped_offset = offset.max(0);

    let total_res = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT COUNT(*)
        FROM etch_parser_change_proposals
        WHERE tenant_id = $1
          AND ($2::text IS NULL OR status = $2)
          AND ($3::text IS NULL OR parser_name = $3)
          AND (
              cardinality($4::text[]) = 0
              OR NOT (
                  LOWER(parser_name) = ANY($4)
                  OR LOWER(REGEXP_REPLACE(parser_name, '_ocsf$', '', 'i')) = ANY($4)
                  OR LOWER(source_type) = ANY($4)
                  OR LOWER(REGEXP_REPLACE(source_type, '_ocsf$', '', 'i')) = ANY($4)
                  OR LOWER(parser_name) = 'unknown'
                  OR LOWER(parser_name) LIKE 'source\_type\_%' ESCAPE '\'
                  OR LOWER(source_type) = 'unknown'
                  OR LOWER(source_type) LIKE 'source\_type\_%' ESCAPE '\'
              )
          )
        "#,
    )
    .bind(tenant_id)
    .bind(status)
    .bind(parser_name)
    .bind(denied_terms)
    .fetch_one(pool)
    .await;

    let total = match total_res {
        Ok(cnt) => cnt,
        Err(e) if is_pg_undefined_table(&e) => return Ok((Vec::new(), 0, 0)),
        Err(e) => return Err(ApiError::DatabaseError(e.to_string())),
    };

    let rows = sqlx::query(
        r#"
        SELECT *
        FROM etch_parser_change_proposals
        WHERE tenant_id = $1
          AND ($2::text IS NULL OR status = $2)
          AND ($3::text IS NULL OR parser_name = $3)
          AND (
              cardinality($4::text[]) = 0
              OR NOT (
                  LOWER(parser_name) = ANY($4)
                  OR LOWER(REGEXP_REPLACE(parser_name, '_ocsf$', '', 'i')) = ANY($4)
                  OR LOWER(source_type) = ANY($4)
                  OR LOWER(REGEXP_REPLACE(source_type, '_ocsf$', '', 'i')) = ANY($4)
                  OR LOWER(parser_name) = 'unknown'
                  OR LOWER(parser_name) LIKE 'source\_type\_%' ESCAPE '\'
                  OR LOWER(source_type) = 'unknown'
                  OR LOWER(source_type) LIKE 'source\_type\_%' ESCAPE '\'
              )
          )
        ORDER BY created_at DESC
        LIMIT $5 OFFSET $6
        "#,
    )
    .bind(tenant_id)
    .bind(status)
    .bind(parser_name)
    .bind(denied_terms)
    .bind(clamped_limit)
    .bind(clamped_offset)
    .fetch_all(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let proposals: Vec<EtchChangeProposal> = rows.iter().map(proposal_from_row).collect();
    let pending_review_count =
        count_pending_review_excluding_sources(pool, tenant_id, denied_terms).await?;
    Ok((proposals, total, pending_review_count))
}

/// Load a single proposal (scoped strictly by `tenant_id`) and all of its impact items.
pub async fn get_proposal_with_items(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
) -> Result<Option<(EtchChangeProposal, Vec<EtchImpactItem>)>, ApiError> {
    let row_opt = sqlx::query(
        r#"
        SELECT *
        FROM etch_parser_change_proposals
        WHERE id = $1 AND tenant_id = $2
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let Some(row) = row_opt else {
        return Ok(None);
    };
    let proposal = proposal_from_row(&row);

    let item_rows = sqlx::query(
        r#"
        SELECT *
        FROM etch_parser_impact_items
        WHERE proposal_id = $1 AND tenant_id = $2
        ORDER BY
            CASE impact_severity
                WHEN 'breaking' THEN 0
                WHEN 'beneficial' THEN 1
                ELSE 2
            END ASC,
            object_type ASC,
            object_name ASC
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let items = item_rows.iter().map(impact_item_from_row).collect();
    Ok(Some((proposal, items)))
}

async fn proposal_cas_miss_error(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    target_desc: &str,
) -> ApiError {
    let cur: Option<String> = sqlx::query_scalar(
        "SELECT status FROM etch_parser_change_proposals WHERE id = $1 AND tenant_id = $2",
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    match cur {
        Some(status) => ApiError::Conflict(format!(
            "proposal {proposal_id} is in status `{status}` and cannot {target_desc}"
        )),
        None => ApiError::NotFound(format!("proposal {proposal_id} not found")),
    }
}

/// Atomically compare-and-swap a proposal's lifecycle status (`P1-3`),
/// refusing with `409 Conflict` when another request or background task already
/// transitioned the row out of `expected_statuses`.
#[allow(clippy::too_many_arguments)]
pub async fn cas_update_proposal_status(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    expected_statuses: &[&str],
    new_status: &str,
    promoted_revision: Option<i32>,
    clear_promoted_revision: bool,
    reviewed_by: Option<Uuid>,
    pivt_summary: Option<&str>,
    change_reason_override: Option<&str>,
    mark_reviewed: bool,
    mark_promoted: bool,
    mark_rolled_back: bool,
) -> Result<EtchChangeProposal, ApiError> {
    let expected_vec: Vec<String> = expected_statuses.iter().map(|s| (*s).to_string()).collect();
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET
            status = $4,
            promoted_revision = CASE
                WHEN $6 THEN NULL
                ELSE COALESCE($5, promoted_revision)
            END,
            reviewed_by = COALESCE($7, reviewed_by),
            pivt_summary = COALESCE($8, pivt_summary),
            change_reason = COALESCE($9, change_reason),
            reviewed_at = CASE WHEN $10 THEN NOW() ELSE reviewed_at END,
            promoted_at = CASE WHEN $11 THEN NOW() ELSE promoted_at END,
            rolled_back_at = CASE WHEN $12 THEN NOW() ELSE rolled_back_at END,
            updated_at = NOW()
        WHERE id = $1
          AND tenant_id = $2
          AND status = ANY($3)
        RETURNING *
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(&expected_vec)
    .bind(new_status)
    .bind(promoted_revision)
    .bind(clear_promoted_revision)
    .bind(reviewed_by)
    .bind(pivt_summary)
    .bind(change_reason_override)
    .bind(mark_reviewed)
    .bind(mark_promoted)
    .bind(mark_rolled_back)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(proposal_from_row(&r)),
        None => Err(proposal_cas_miss_error(
            pool,
            tenant_id,
            proposal_id,
            &format!("transition to `{new_status}`"),
        )
        .await),
    }
}

/// Stale age threshold (seconds) after which an interrupted `auto_migrating`,
/// `promoting`, or `rolling_back` proposal may be reaped or claimed for rollback
/// retry without hijacking an active in-flight operation (`P1-7`, `R2-P1-4`).
pub const STALE_IN_FLIGHT_PROPOSAL_SECS: i64 = 600;

/// Atomically claim a rollbackable proposal into `rolling_back` (`P1-3`, `R2-P1-4`),
/// returning `(prior_status, claimed_proposal)`.
///
/// Permits rollback of:
/// - `promoted_after_review`, `promoted_pivt_auto`, `promoted_auto`, `rollback_failed`
/// - Stale (`updated_at < NOW() - stale_secs`) `auto_migrating` / `promoting` rows
///   where `promoted_revision IS NOT NULL` (never hijacking a live approve!)
/// - Stale (`updated_at < NOW() - stale_secs`) `rolling_back` rows so crashed
///   rollbacks always have an operator & reaper exit (`R2-P1-4`).
pub async fn cas_claim_proposal_for_rollback(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    stale_secs: i64,
) -> Result<(String, EtchChangeProposal), ApiError> {
    let row = sqlx::query(
        r#"
        WITH prior AS (
            SELECT id, status
            FROM etch_parser_change_proposals
            WHERE id = $1
              AND tenant_id = $2
              AND (
                  status IN ('promoted_after_review', 'promoted_pivt_auto', 'promoted_auto', 'rollback_failed')
                  OR (
                      status IN ('auto_migrating', 'promoting')
                      AND promoted_revision IS NOT NULL
                      AND updated_at < NOW() - make_interval(secs => $3::DOUBLE PRECISION)
                  )
                  OR (
                      status = 'rolling_back'
                      AND updated_at < NOW() - make_interval(secs => $3::DOUBLE PRECISION)
                  )
              )
            FOR UPDATE
        )
        UPDATE etch_parser_change_proposals p
        SET status = 'rolling_back',
            updated_at = NOW()
        FROM prior
        WHERE p.id = prior.id
        RETURNING p.*, prior.status AS prior_status
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(stale_secs.max(1) as f64)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => {
            let prior_status: String = r.get("prior_status");
            Ok((prior_status, proposal_from_row(&r)))
        }
        None => Err(proposal_cas_miss_error(pool, tenant_id, proposal_id, "be rolled back").await),
    }
}

/// Update ONLY `pivt_summary` while verifying the proposal is STILL `pending_review`
/// without overwriting `status` (`P1-3`).
pub async fn update_proposal_summary_if_pending(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    pivt_summary: &str,
) -> Result<EtchChangeProposal, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET pivt_summary = $3,
            updated_at = NOW()
        WHERE id = $1
          AND tenant_id = $2
          AND status = 'pending_review'
        RETURNING *
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(pivt_summary)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(proposal_from_row(&r)),
        None => Err(proposal_cas_miss_error(
            pool,
            tenant_id,
            proposal_id,
            "update migration summary (not pending_review)",
        )
        .await),
    }
}

/// Persist rewritten query, metadata, rationale, and 4-gate validation report on an impact item.
///
/// Sets `proposed_meta_json = $5` UNCONDITIONALLY (clearing stale `required_fields` when
/// omitted, `P2`) and verifies the parent proposal is in `expected_proposal_statuses` and the
/// item has not already been applied (`P1-3`).
#[allow(clippy::too_many_arguments)]
pub async fn update_impact_item_migration(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    item_id: Uuid,
    expected_proposal_statuses: &[&str],
    proposed_query: Option<&str>,
    proposed_meta_json: Option<&Value>,
    rewrite_source: Option<&str>,
    rewrite_rationale: Option<&str>,
    validation_status: &str,
    validation_report: Option<&EtchValidationReport>,
) -> Result<EtchImpactItem, ApiError> {
    update_impact_item_migration_with_snapshot(
        pool,
        tenant_id,
        proposal_id,
        item_id,
        expected_proposal_statuses,
        None,
        proposed_query,
        proposed_meta_json,
        rewrite_source,
        rewrite_rationale,
        validation_status,
        validation_report,
    )
    .await
}

/// Persist rewritten query/validation AND optionally refresh `(original_query, original_meta_json)`
/// from a live artifact snapshot (used when resolving `modified_since` items on `PUT /items/{id}`
/// or `POST /migrate`, `R2-P1-3`), resetting `apply_status` from `failed` / `modified_since` back
/// to `pending`.
#[allow(clippy::too_many_arguments)]
pub async fn update_impact_item_migration_with_snapshot(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    item_id: Uuid,
    expected_proposal_statuses: &[&str],
    refreshed_original: Option<(&str, Option<&Value>)>,
    proposed_query: Option<&str>,
    proposed_meta_json: Option<&Value>,
    rewrite_source: Option<&str>,
    rewrite_rationale: Option<&str>,
    validation_status: &str,
    validation_report: Option<&EtchValidationReport>,
) -> Result<EtchImpactItem, ApiError> {
    let report_json = validation_report
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| ApiError::InternalError(format!("failed serializing validation report: {e}")))?;
    let expected_prop: Vec<String> = expected_proposal_statuses
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let refreshed_orig_query: Option<&str> = refreshed_original.map(|(q, _)| q);
    let refreshed_orig_meta: Option<&Value> = refreshed_original.and_then(|(_, m)| m);

    let row = sqlx::query(
        r#"
        UPDATE etch_parser_impact_items i
        SET
            original_query = COALESCE($11, i.original_query),
            original_meta_json = CASE
                WHEN $11 IS NOT NULL THEN $12
                ELSE i.original_meta_json
            END,
            proposed_query = $4,
            proposed_meta_json = $5,
            rewrite_source = $6,
            rewrite_rationale = $7,
            validation_status = $8,
            validation_report_json = $9,
            apply_status = CASE
                WHEN i.apply_status IN ('failed', 'modified_since') THEN 'pending'
                ELSE i.apply_status
            END,
            apply_error = CASE
                WHEN i.apply_status IN ('failed', 'modified_since') THEN NULL
                ELSE i.apply_error
            END,
            updated_at = NOW()
        WHERE i.id = $1
          AND i.proposal_id = $2
          AND i.tenant_id = $3
          AND i.apply_status IN ('pending', 'failed', 'modified_since')
          AND EXISTS (
              SELECT 1
              FROM etch_parser_change_proposals p
              WHERE p.id = i.proposal_id
                AND p.tenant_id = i.tenant_id
                AND p.status = ANY($10)
          )
        RETURNING i.*
        "#,
    )
    .bind(item_id)
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(proposed_query)
    .bind(proposed_meta_json)
    .bind(rewrite_source)
    .bind(rewrite_rationale)
    .bind(validation_status)
    .bind(&report_json)
    .bind(&expected_prop)
    .bind(refreshed_orig_query)
    .bind(refreshed_orig_meta)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(impact_item_from_row(&r)),
        None => {
            let exists: Option<String> = sqlx::query_scalar(
                "SELECT apply_status FROM etch_parser_impact_items WHERE id = $1 AND proposal_id = $2 AND tenant_id = $3",
            )
            .bind(item_id)
            .bind(proposal_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            match exists {
                Some(st) => Err(ApiError::Conflict(format!(
                    "impact item {item_id} (apply_status `{st}`) or its proposal changed concurrently and cannot be updated"
                ))),
                None => Err(ApiError::NotFound(format!("impact item {item_id} not found"))),
            }
        }
    }
}

/// Atomically claim an impact item for forward migration (`pending | failed | modified_since -> applying`)
/// BEFORE mutating any downstream surface, while simultaneously verifying that the parent proposal
/// is STILL in `promoting` or `auto_migrating` (`R2-P1-3`).
pub async fn cas_claim_impact_item_for_apply(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    item_id: Uuid,
) -> Result<EtchImpactItem, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_impact_items i
        SET
            apply_status = 'applying',
            apply_error = NULL,
            updated_at = NOW()
        WHERE i.id = $1
          AND i.proposal_id = $2
          AND i.tenant_id = $3
          AND i.apply_status IN ('pending', 'failed', 'modified_since')
          AND EXISTS (
              SELECT 1
              FROM etch_parser_change_proposals p
              WHERE p.id = i.proposal_id
                AND p.tenant_id = i.tenant_id
                AND p.status IN ('promoting', 'auto_migrating')
          )
        RETURNING i.*
        "#,
    )
    .bind(item_id)
    .bind(proposal_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(impact_item_from_row(&r)),
        None => {
            let prop_status: Option<String> = sqlx::query_scalar(
                "SELECT status FROM etch_parser_change_proposals WHERE id = $1 AND tenant_id = $2",
            )
            .bind(proposal_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let item_status: Option<String> = sqlx::query_scalar(
                "SELECT apply_status FROM etch_parser_impact_items WHERE id = $1 AND proposal_id = $2 AND tenant_id = $3",
            )
            .bind(item_id)
            .bind(proposal_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            match (prop_status, item_status) {
                (Some(ps), Some(is)) => Err(ApiError::Conflict(format!(
                    "cannot claim impact item {item_id} for apply (item apply_status `{is}`, parent proposal status `{ps}`)"
                ))),
                (None, _) => Err(ApiError::NotFound(format!("proposal {proposal_id} not found"))),
                (_, None) => Err(ApiError::NotFound(format!("impact item {item_id} not found"))),
            }
        }
    }
}

/// Atomically compare-and-swap `apply_status`, `applied_at`, and `apply_error`
/// for an impact item (`P1-3`), refusing if `apply_status` is not in
/// `expected_apply_statuses`.
pub async fn cas_update_impact_item_apply_status(
    pool: &PgPool,
    tenant_id: &str,
    item_id: Uuid,
    expected_apply_statuses: &[&str],
    apply_status: &str,
    apply_error: Option<&str>,
    applied_at: Option<DateTime<Utc>>,
) -> Result<EtchImpactItem, ApiError> {
    let expected_vec: Vec<String> = expected_apply_statuses
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_impact_items
        SET
            apply_status = $4,
            apply_error = $5,
            applied_at = COALESCE($6, applied_at),
            updated_at = NOW()
        WHERE id = $1
          AND tenant_id = $2
          AND apply_status = ANY($3)
        RETURNING *
        "#,
    )
    .bind(item_id)
    .bind(tenant_id)
    .bind(&expected_vec)
    .bind(apply_status)
    .bind(apply_error)
    .bind(applied_at)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(impact_item_from_row(&r)),
        None => {
            let exists: Option<String> = sqlx::query_scalar(
                "SELECT apply_status FROM etch_parser_impact_items WHERE id = $1 AND tenant_id = $2",
            )
            .bind(item_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            match exists {
                Some(st) => Err(ApiError::Conflict(format!(
                    "impact item {item_id} is in apply_status `{st}` and cannot transition to `{apply_status}`"
                ))),
                None => Err(ApiError::NotFound(format!("impact item {item_id} not found"))),
            }
        }
    }
}

/// Count proposals currently in `pending_review` status for `tenant_id`.
/// Gracefully returns `0` if migration 429 has not yet been applied (`42P01`).
pub async fn count_pending_review(pool: &PgPool, tenant_id: &str) -> Result<i64, ApiError> {
    count_pending_review_excluding_sources(pool, tenant_id, &[]).await
}

pub async fn count_pending_review_excluding_sources(
    pool: &PgPool,
    tenant_id: &str,
    denied_terms: &[String],
) -> Result<i64, ApiError> {
    match sqlx::query_scalar::<_, i64>(
        r#"
        SELECT COUNT(*)
        FROM etch_parser_change_proposals
        WHERE tenant_id = $1
          AND status = 'pending_review'
          AND (
              cardinality($2::text[]) = 0
              OR NOT (
                  LOWER(parser_name) = ANY($2)
                  OR LOWER(REGEXP_REPLACE(parser_name, '_ocsf$', '', 'i')) = ANY($2)
                  OR LOWER(source_type) = ANY($2)
                  OR LOWER(REGEXP_REPLACE(source_type, '_ocsf$', '', 'i')) = ANY($2)
                  OR LOWER(parser_name) = 'unknown'
                  OR LOWER(parser_name) LIKE 'source\_type\_%' ESCAPE '\'
                  OR LOWER(source_type) = 'unknown'
                  OR LOWER(source_type) LIKE 'source\_type\_%' ESCAPE '\'
              )
          )
        "#,
    )
    .bind(tenant_id)
    .bind(denied_terms)
    .fetch_one(pool)
    .await
    {
        Ok(cnt) => Ok(cnt),
        Err(e) if is_pg_undefined_table(&e) => Ok(0),
        Err(e) => Err(ApiError::DatabaseError(e.to_string())),
    }
}

/// Compute a normalized SHA-256 hex digest of a candidate `parser.yaml` document.
pub(crate) fn candidate_yaml_sha256_hex(yaml: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(yaml.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Window (in days) during which an operator-rejected candidate YAML is not
/// re-proposed automatically by background auto-heal ticks (`P2`).
pub const REJECTED_CANDIDATE_SUPPRESSION_DAYS: i64 = 7;

/// Find an existing `pending_review` proposal OR an operator-rejected proposal
/// from the last [`REJECTED_CANDIDATE_SUPPRESSION_DAYS`] days for
/// `(tenant_id, parser_name)` whose `candidate_yaml` has the exact same SHA-256
/// digest so repeated auto-heal ticks never spam duplicate pending proposals or
/// resurrect recently rejected candidates (`P2`).
pub async fn find_matching_pending_or_recent_rejected_proposal(
    pool: &PgPool,
    tenant_id: &str,
    parser_name: &str,
    candidate_yaml: &str,
) -> Result<Option<EtchChangeProposal>, ApiError> {
    let target_sha = candidate_yaml_sha256_hex(candidate_yaml);
    let rows = match sqlx::query(
        r#"
        SELECT *
        FROM etch_parser_change_proposals
        WHERE tenant_id = $1
          AND parser_name = $2
          AND (
              status = 'pending_review'
              OR (
                  status = 'rejected'
                  AND reviewed_at IS NOT NULL
                  AND reviewed_at >= NOW() - make_interval(days => $3)
              )
          )
        ORDER BY
            CASE WHEN status = 'pending_review' THEN 0 ELSE 1 END ASC,
            created_at DESC
        LIMIT 25
        "#,
    )
    .bind(tenant_id)
    .bind(parser_name)
    .bind(REJECTED_CANDIDATE_SUPPRESSION_DAYS as i32)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) if is_pg_undefined_table(&e) => return Ok(None),
        Err(e) => return Err(ApiError::DatabaseError(e.to_string())),
    };

    for row in rows {
        let proposal = proposal_from_row(&row);
        if candidate_yaml_sha256_hex(&proposal.candidate_yaml) == target_sha {
            return Ok(Some(proposal));
        }
    }
    Ok(None)
}

/// List stale in-flight (`auto_migrating` / `promoting` / `rolling_back`)
/// proposals older than `stale_secs` seconds for startup / cycle-start reaping
/// (`P1-7`, `R2-P1-4`).
pub async fn list_stale_in_flight_proposals(
    pool: &PgPool,
    stale_secs: i64,
) -> Result<Vec<EtchChangeProposal>, ApiError> {
    let rows = match sqlx::query(
        r#"
        SELECT *
        FROM etch_parser_change_proposals
        WHERE status IN ('auto_migrating', 'promoting', 'rolling_back')
          AND updated_at < NOW() - make_interval(secs => $1::DOUBLE PRECISION)
        ORDER BY updated_at ASC
        LIMIT 50
        "#,
    )
    .bind(stale_secs.max(1) as f64)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) if is_pg_undefined_table(&e) => return Ok(Vec::new()),
        Err(e) => return Err(ApiError::DatabaseError(e.to_string())),
    };

    Ok(rows.iter().map(proposal_from_row).collect())
}

/// Record a discovered `promoted_revision` on a stale `auto_migrating` /
/// `promoting` row whose `promoted_revision` was `NULL` because a timeout
/// occurred inside promote before `promoted_revision` could be persisted
/// (`R2-P2`). Intentionally preserves `updated_at` so the stale row stays
/// immediately eligible for rollback claim.
pub async fn cas_record_discovered_promotion_on_stale_proposal(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    promoted_revision: i32,
    stale_secs: i64,
) -> Result<EtchChangeProposal, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET promoted_revision = $3
        WHERE id = $1
          AND tenant_id = $2
          AND status IN ('auto_migrating', 'promoting')
          AND promoted_revision IS NULL
          AND updated_at < NOW() - make_interval(secs => $4::DOUBLE PRECISION)
        RETURNING *
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(promoted_revision)
    .bind(stale_secs.max(1) as f64)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(proposal_from_row(&r)),
        None => Err(proposal_cas_miss_error(
            pool,
            tenant_id,
            proposal_id,
            "record discovered promoted_revision on stale proposal",
        )
        .await),
    }
}

/// Atomically reap a stale, genuinely unpromoted (`promoted_revision IS NULL`)
/// `auto_migrating` / `promoting` proposal back to `pending_review`.
pub async fn cas_reap_stale_unpromoted_proposal(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    stale_secs: i64,
    pivt_summary: &str,
) -> Result<EtchChangeProposal, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET status = 'pending_review',
            pivt_summary = $3,
            updated_at = NOW()
        WHERE id = $1
          AND tenant_id = $2
          AND status IN ('auto_migrating', 'promoting')
          AND promoted_revision IS NULL
          AND updated_at < NOW() - make_interval(secs => $4::DOUBLE PRECISION)
        RETURNING *
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(pivt_summary)
    .bind(stale_secs.max(1) as f64)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(proposal_from_row(&r)),
        None => Err(proposal_cas_miss_error(
            pool,
            tenant_id,
            proposal_id,
            "reap stale unpromoted proposal to pending_review",
        )
        .await),
    }
}

/// Atomically reap a stale `rolling_back` proposal older than `stale_secs`
/// into retryable `rollback_failed` (`R2-P1-4`) so operators can cleanly retry
/// `POST /rollback` without racing an active rollback retry.
pub async fn cas_reap_stale_rolling_back_proposal(
    pool: &PgPool,
    tenant_id: &str,
    proposal_id: Uuid,
    stale_secs: i64,
    pivt_summary: &str,
) -> Result<EtchChangeProposal, ApiError> {
    let row = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET status = 'rollback_failed',
            pivt_summary = $3,
            updated_at = NOW()
        WHERE id = $1
          AND tenant_id = $2
          AND status = 'rolling_back'
          AND updated_at < NOW() - make_interval(secs => $4::DOUBLE PRECISION)
        RETURNING *
        "#,
    )
    .bind(proposal_id)
    .bind(tenant_id)
    .bind(pivt_summary)
    .bind(stale_secs.max(1) as f64)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    match row {
        Some(r) => Ok(proposal_from_row(&r)),
        None => Err(proposal_cas_miss_error(
            pool,
            tenant_id,
            proposal_id,
            "reap stale rolling_back proposal to rollback_failed",
        )
        .await),
    }
}

/// Mark older `pending_review` proposals for the same `(tenant_id, parser_name)` as `superseded`.
pub async fn supersede_older_pending_for_parser(
    pool: &PgPool,
    tenant_id: &str,
    parser_name: &str,
    exclude_proposal_id: Uuid,
) -> Result<u64, ApiError> {
    let res = sqlx::query(
        r#"
        UPDATE etch_parser_change_proposals
        SET status = 'superseded',
            updated_at = NOW()
        WHERE tenant_id = $1
          AND parser_name = $2
          AND status = 'pending_review'
          AND id <> $3
        "#,
    )
    .bind(tenant_id)
    .bind(parser_name)
    .bind(exclude_proposal_id)
    .execute(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    Ok(res.rows_affected())
}

/// Build the deep-link target for an Etch proposal notification (`NAN-6185`).
///
/// Clean/beneficial auto-promotions have no breaking review items, so link directly
/// to the promoted parser's immutable Revisions drawer; all review/impact/rollback
/// proposals link directly to the proposal drawer on Settings → nano/etch.
pub fn proposal_notification_link(proposal: &EtchChangeProposal, kind: &str) -> String {
    if matches!(
        kind,
        "proposal_auto_promoted_clean" | "proposal_auto_promoted_beneficial"
    ) {
        crate::handlers::parsers_forge::forge_revisions_link(
            &proposal.parser_name,
            proposal.promoted_revision.map(i64::from),
        )
    } else {
        format!("/settings/etch?proposal={}", proposal.id)
    }
}

/// Fan out in-app notifications for a parser change proposal event:
/// 1. All active `Admin` users via [`HealthRepository::notify_admins`].
/// 2. Distinct active non-admin content owners referenced in `items` via
///    [`NotificationRepository::create`].
///
/// Best-effort (logs warnings on failure, never aborts proposal persistence or promotion).
pub async fn notify_proposal_event(
    pool: &PgPool,
    proposal: &EtchChangeProposal,
    items: &[EtchImpactItem],
    kind: &str,
    title: String,
    message: String,
) {
    let mut metadata = json!({
        "kind": kind,
        "proposal_id": proposal.id,
        "parser_name": proposal.parser_name,
        "source_type": proposal.source_type,
        "breaking_count": proposal.breaking_count,
        "beneficial_count": proposal.beneficial_count,
        "status": proposal.status,
    });
    if let (Some(rev), Some(obj)) = (proposal.promoted_revision, metadata.as_object_mut()) {
        obj.insert("revision".to_string(), json!(rev));
    }
    let link = Some(proposal_notification_link(proposal, kind));

    let health_repo = HealthRepository::new(pool.clone());
    if let Err(err) = health_repo
        .notify_admins_for_tenant(
            &proposal.tenant_id,
            &HealthNotification {
                notification_type: NotificationType::System,
                title: title.clone(),
                message: Some(message.clone()),
                link: link.clone(),
                metadata: metadata.clone(),
            },
        )
        .await
    {
        tracing::warn!(
            proposal_id = %proposal.id,
            kind,
            error = %err,
            "failed notifying admins for etch parser change proposal"
        );
    }

    let candidate_owners: Vec<Uuid> = items
        .iter()
        .filter_map(|item| item.owner_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if candidate_owners.is_empty() {
        return;
    }

    // Filter to active non-admin users so admins do not receive duplicate notifications.
    let non_admin_owners: Vec<Uuid> = match sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT u.id
        FROM users u
        WHERE u.id = ANY($1)
          AND u.status = 'active'
          AND NOT EXISTS (
              SELECT 1 FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
              WHERE ug.user_id = u.id AND r.name = 'Admin'
          )
        "#,
    )
    .bind(&candidate_owners)
    .fetch_all(pool)
    .await
    {
        Ok(ids) => ids,
        Err(err) => {
            tracing::warn!(
                proposal_id = %proposal.id,
                error = %err,
                "failed resolving non-admin content owners for etch proposal notification"
            );
            return;
        }
    };

    let notif_repo = NotificationRepository::new(pool.clone());
    for owner_id in non_admin_owners {
        if let Err(err) = notif_repo
            .create(&NewNotification {
                user_id: owner_id,
                notification_type: NotificationType::System,
                title: title.clone(),
                message: Some(message.clone()),
                link: link.clone(),
                metadata: metadata.clone(),
            })
            .await
        {
            tracing::warn!(
                proposal_id = %proposal.id,
                owner_id = %owner_id,
                error = %err,
                "failed sending etch proposal notification to content owner"
            );
        }
    }
}
