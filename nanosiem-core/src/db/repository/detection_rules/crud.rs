// SPDX-License-Identifier: AGPL-3.0-or-later

//! Create, read, update, and delete operations for detection rules

use uuid::Uuid;

use crate::models::{
    AlertMode, DetectionMode, DetectionRule, NewDetectionRule, RuleMode, UpdateDetectionRule,
};
use crate::mitre::mapping::{
    canonicalize_mitre_mappings, canonicalize_tactic_ids, canonicalize_technique_ids,
};

use super::types::{DetectionRuleRepository, DetectionRuleRepositoryError};

impl DetectionRuleRepository {
    /// Create a new detection rule
    pub async fn create(
        &self,
        rule: &NewDetectionRule,
    ) -> Result<DetectionRule, DetectionRuleRepositoryError> {
        let mappings = canonicalize_mitre_mappings(
            rule.mitre_tactics.as_deref().unwrap_or_default(),
            rule.mitre_techniques.as_deref().unwrap_or_default(),
        )
        .map_err(|error| DetectionRuleRepositoryError::InvalidMitreMapping(error.to_string()))?;
        let initial_mode = rule.mode.unwrap_or(RuleMode::Staging);
        let result = sqlx::query_as::<_, DetectionRule>(
            r#"
            INSERT INTO detection_rules (name, description, query, severity, mitre_tactics, mitre_techniques, schedule_cron, mode, narrative, reference_url, author, tags, ai_generated, realtime_enabled, risk_score, risk_entity_field, risk_modifiers, detection_mode, lookback_minutes, auto_tuning_enabled, auto_tuning_min_confidence, auto_tuning_critical, ai_triage_hints, folder, case_visibility, alert_mode, case_assigned_group, playbook_selector_mode, playbook_id, dataset, source_path, source_repo_url, alert_cooldown_minutes, paused_from_mode, baseline_version, canary_events)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36)
            RETURNING *
            "#,
        )
        .bind(&rule.name)
        .bind(&rule.description)
        .bind(&rule.query)
        .bind(&rule.severity)
        .bind(&mappings.tactics)
        .bind(&mappings.techniques)
        .bind(&rule.schedule_cron)
        .bind(initial_mode)
        .bind(&rule.narrative)
        .bind(&rule.reference_url)
        .bind(&rule.author)
        .bind(rule.tags.as_ref().unwrap_or(&vec![]))
        .bind(rule.ai_generated.unwrap_or(false))
        .bind(rule.realtime_enabled.unwrap_or(false))
        .bind(&rule.risk_score)
        .bind(&rule.risk_entity_field)
        .bind(sqlx::types::Json(rule.risk_modifiers.as_ref().unwrap_or(&vec![])))
        // detection_mode is NOT NULL with a DB default of 'scheduled'; binding the
        // raw Option would send an explicit NULL (overriding the default) and 500 on
        // a create that omits it. Default it here like alert_mode/realtime_enabled (NAN-1665).
        .bind(rule.detection_mode.unwrap_or(DetectionMode::Scheduled))
        .bind(&rule.lookback_minutes)
        .bind(rule.auto_tuning_enabled.unwrap_or(true))
        .bind(rule.auto_tuning_min_confidence.unwrap_or(0.8))
        .bind(rule.auto_tuning_critical.unwrap_or(false))
        .bind(sqlx::types::Json(rule.ai_triage_hints.clone().unwrap_or_default()))
        .bind(&rule.folder)
        .bind(rule.case_visibility.as_deref().unwrap_or("public"))
        .bind(rule.alert_mode.unwrap_or(AlertMode::Grouped))
        .bind(rule.case_assigned_group)
        .bind(rule.playbook_selector_mode.as_deref().unwrap_or("none"))
        .bind(rule.playbook_id)
        .bind(&rule.dataset)
        // NAN-1764: DaC provenance. NULL for nano-native rules; set by the DaC
        // pipeline on import so tuning PRs can target the real file.
        .bind(&rule.source_path)
        .bind(&rule.source_repo_url)
        // NAN-1805: per-(rule, entity) alert cooldown; NULL/0 = off.
        .bind(&rule.alert_cooldown_minutes)
        // A directly-created paused rule has no observable source mode. Keep
        // the historical resume-to-alerting behavior for that compatibility
        // case while all real pause transitions persist their exact origin.
        .bind((initial_mode == RuleMode::Paused).then_some("alerting"))
        .bind(&rule.baseline_version)
        .bind(sqlx::types::Json(
            rule.canary_events.clone().unwrap_or_default(),
        ))
        .fetch_one(&self.pool)
        .await
        .map_err(map_rule_write_error)?;

        // If case_visibility is 'group', add the group associations (batch insert)
        #[cfg(feature = "enterprise")]
        if rule.case_visibility.as_deref() == Some("group") {
            if let Some(ref group_ids) = rule.case_group_ids {
                if !group_ids.is_empty() {
                    sqlx::query(
                        r#"
                        INSERT INTO detection_rule_case_groups (rule_id, group_id)
                        SELECT $1, unnest($2::uuid[])
                        ON CONFLICT DO NOTHING
                        "#,
                    )
                    .bind(result.id)
                    .bind(group_ids)
                    .execute(&self.pool)
                    .await?;
                }
            }
        }

        Ok(result)
    }

    /// Find a detection rule by ID
    pub async fn find_by_id(
        &self,
        id: Uuid,
    ) -> Result<DetectionRule, DetectionRuleRepositoryError> {
        let result =
            sqlx::query_as::<_, DetectionRule>(r#"SELECT * FROM detection_rules WHERE id = $1"#)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(DetectionRuleRepositoryError::NotFound(id))?;

        Ok(result)
    }

    /// Update a detection rule with optimistic locking
    ///
    /// Uses the rule's current updated_at timestamp to detect concurrent modifications.
    /// If the rule was modified by another request between the read and update,
    /// returns ConcurrentModification error.
    pub async fn update(
        &self,
        id: Uuid,
        update: &UpdateDetectionRule,
    ) -> Result<DetectionRule, DetectionRuleRepositoryError> {
        let canonical_tactics = update
            .mitre_tactics
            .as_deref()
            .map(canonicalize_tactic_ids)
            .transpose()
            .map_err(|error| DetectionRuleRepositoryError::InvalidMitreMapping(error.to_string()))?;
        let canonical_techniques = update
            .mitre_techniques
            .as_deref()
            .map(canonicalize_technique_ids)
            .transpose()
            .map_err(|error| DetectionRuleRepositoryError::InvalidMitreMapping(error.to_string()))?;

        // First fetch the rule to get its current updated_at for optimistic locking
        let existing = self.find_by_id(id).await?;

        // Update with optimistic locking - include updated_at in WHERE clause
        // If another request modified the rule, this will return no rows
        let result = sqlx::query_as::<_, DetectionRule>(
            r#"
            UPDATE detection_rules SET
                name = COALESCE($2, name),
                description = COALESCE($3, description),
                query = COALESCE($4, query),
                severity = COALESCE($5, severity),
                mitre_tactics = COALESCE($6, mitre_tactics),
                mitre_techniques = COALESCE($7, mitre_techniques),
                schedule_cron = COALESCE($8, schedule_cron),
                paused_from_mode = CASE
                    WHEN $9 = 'paused' AND mode IN ('staging', 'live', 'alerting') THEN mode
                    WHEN $9 IS NOT NULL AND $9 <> 'paused' THEN NULL
                    ELSE paused_from_mode
                END,
                mode = COALESCE($9, mode),
                narrative = COALESCE($10, narrative),
                reference_url = COALESCE($11, reference_url),
                author = COALESCE($12, author),
                tags = COALESCE($13, tags),
                ai_generated = COALESCE($14, ai_generated),
                realtime_enabled = COALESCE($15, realtime_enabled),
                detection_mode = COALESCE($16, detection_mode),
                materialized_view_name = COALESCE($17, materialized_view_name),
                risk_score = COALESCE($18, risk_score),
                risk_entity_field = COALESCE($19, risk_entity_field),
                risk_modifiers = COALESCE($20, risk_modifiers),
                archived = COALESCE($21, archived),
                lookback_minutes = COALESCE($22, lookback_minutes),
                auto_tuning_enabled = COALESCE($23, auto_tuning_enabled),
                auto_tuning_min_confidence = COALESCE($24, auto_tuning_min_confidence),
                auto_tuning_critical = COALESCE($25, auto_tuning_critical),
                ai_triage_hints = COALESCE($26, ai_triage_hints),
                folder = COALESCE($27, folder),
                case_visibility = COALESCE($28, case_visibility),
                alert_mode = COALESCE($29, alert_mode),
                case_assigned_group = $30,
                playbook_selector_mode = COALESCE($32, playbook_selector_mode),
                playbook_id = CASE
                    WHEN COALESCE($32, playbook_selector_mode) = 'specific'
                        THEN COALESCE($33, playbook_id)
                    ELSE NULL
                END,
                dataset = COALESCE($34, dataset),
                -- NAN-1764: provenance is set-once at import. COALESCE preserves it
                -- across normal edits (a UI/tuning update never sends it), so only
                -- a deliberate re-import that supplies a new value updates it.
                source_path = COALESCE($35, source_path),
                source_repo_url = COALESCE($36, source_repo_url),
                -- NAN-1805: COALESCE patch semantics — send 0 to disable the
                -- cooldown; None leaves the stored value unchanged.
                alert_cooldown_minutes = COALESCE($37, alert_cooldown_minutes),
                baseline_version = COALESCE($38, baseline_version),
                canary_events = COALESCE($39, canary_events),
                -- NAN-5424: an edited rule starts a fresh failure streak
                -- (the old failures were about the old definition).
                consecutive_failures = 0,
                failing_since = NULL,
                failure_class = NULL,
                catchup_size_failures = 0,
                crash_streak = 0,
                crash_suspect = false,
                updated_at = NOW()
            WHERE id = $1 AND updated_at = $31
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(&update.name)
        .bind(&update.description)
        .bind(&update.query)
        .bind(&update.severity)
        .bind(&canonical_tactics)
        .bind(&canonical_techniques)
        .bind(&update.schedule_cron)
        .bind(&update.mode)
        .bind(&update.narrative)
        .bind(&update.reference_url)
        .bind(&update.author)
        .bind(&update.tags)
        .bind(&update.ai_generated)
        .bind(&update.realtime_enabled)
        .bind(&update.detection_mode)
        .bind(&update.materialized_view_name)
        .bind(&update.risk_score)
        .bind(&update.risk_entity_field)
        .bind(update.risk_modifiers.as_ref().map(|m| sqlx::types::Json(m)))
        .bind(&update.archived)
        .bind(&update.lookback_minutes)
        .bind(&update.auto_tuning_enabled)
        .bind(&update.auto_tuning_min_confidence)
        .bind(&update.auto_tuning_critical)
        .bind(
            update
                .ai_triage_hints
                .as_ref()
                .map(|h| sqlx::types::Json(h)),
        )
        .bind(&update.folder)
        .bind(&update.case_visibility)
        .bind(&update.alert_mode)
        .bind(&update.case_assigned_group)
        .bind(existing.updated_at) // $31: optimistic locking timestamp
        .bind(&update.playbook_selector_mode) // $32
        .bind(&update.playbook_id) // $33
        .bind(&update.dataset) // $34
        .bind(&update.source_path) // $35
        .bind(&update.source_repo_url) // $36
        .bind(&update.alert_cooldown_minutes) // $37
        .bind(&update.baseline_version) // $38
        .bind(
            update
                .canary_events
                .as_ref()
                .map(|c| sqlx::types::Json(c)),
        ) // $39
        .fetch_optional(&self.pool)
        .await
        .map_err(map_rule_write_error)?
        .ok_or(DetectionRuleRepositoryError::ConcurrentModification(id))?;

        // If case_group_ids is provided, update the group associations atomically
        // Uses a CTE to delete and insert in a single atomic operation (race-condition safe)
        #[cfg(feature = "enterprise")]
        if let Some(ref group_ids) = update.case_group_ids {
            let visibility = update
                .case_visibility
                .as_deref()
                .unwrap_or(&result.case_visibility);
            if visibility == "group" && !group_ids.is_empty() {
                // Atomic delete + insert using CTE
                sqlx::query(
                    r#"
                    WITH deleted AS (
                        DELETE FROM detection_rule_case_groups WHERE rule_id = $1
                    )
                    INSERT INTO detection_rule_case_groups (rule_id, group_id)
                    SELECT $1, unnest($2::uuid[])
                    ON CONFLICT DO NOTHING
                    "#,
                )
                .bind(id)
                .bind(group_ids)
                .execute(&self.pool)
                .await?;
            } else {
                // Just clear existing group associations if not group visibility
                sqlx::query(r#"DELETE FROM detection_rule_case_groups WHERE rule_id = $1"#)
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
            }
        }

        Ok(result)
    }

    /// Archive a rule as the user-facing delete (NAN-3816, parity with the
    /// hosted NAN-2722 archive).
    ///
    /// The row stays so `detection_matches`, `alerts`, statistics and versions
    /// keep their rule reference: deleting a rule must never erase the record
    /// of every time it fired. The rule is parked in staging with no schedule,
    /// so neither the scheduler nor the late-replay lane can claim it again.
    ///
    /// The same statement drops the rule's `rule_imports` link (NAN-5672). A
    /// deleted repository rule is then no longer "imported": a repo sync
    /// cannot mark it as having an upstream update, and re-importing it
    /// creates a fresh rule rather than rewriting the archived row. The
    /// catalog entry (`repository_rules`) stays, so it can be re-imported.
    ///
    /// Returns `false` when nothing was archived: the rule is missing, already
    /// archived, or still claimed by a scheduler node.
    pub async fn archive_for_delete(
        &self,
        id: Uuid,
    ) -> Result<bool, DetectionRuleRepositoryError> {
        // A data-modifying CTE always runs to completion, so the unlink and
        // the archive commit together or not at all.
        let archived: i64 = sqlx::query_scalar(
            r#"
            WITH archived AS (
                UPDATE detection_rules
                SET archived = TRUE,
                    mode = 'staging',
                    paused_from_mode = NULL,
                    next_run_at = NULL,
                    -- The view was dropped before the archive; a stale name
                    -- would read as "provisioned" after an unarchive.
                    materialized_view_name = NULL,
                    updated_at = NOW()
                WHERE id = $1
                  AND archived = FALSE
                  AND claimed_by IS NULL
                RETURNING id
            ), unlinked AS (
                DELETE FROM rule_imports
                WHERE detection_rule_id IN (SELECT id FROM archived)
            )
            SELECT COUNT(*) FROM archived
            "#,
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;

        Ok(archived == 1)
    }

    /// Hard-delete a detection rule row.
    ///
    /// Internal cleanup only (rolling back a rule whose create failed half-way).
    /// `DELETE /api/rules/{id}` archives through [`Self::archive_for_delete`];
    /// this cascade erases the rule's match history.
    pub async fn delete(&self, id: Uuid) -> Result<(), DetectionRuleRepositoryError> {
        let result = sqlx::query(r#"DELETE FROM detection_rules WHERE id = $1"#)
            .bind(id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(DetectionRuleRepositoryError::NotFound(id));
        }

        Ok(())
    }
}

fn map_rule_write_error(error: sqlx::Error) -> DetectionRuleRepositoryError {
    if let Some(message) = crate::mitre::mapping::database_mapping_violation(&error) {
        return DetectionRuleRepositoryError::InvalidMitreMapping(message);
    }
    if is_unique_name_per_repo_violation(&error) {
        return DetectionRuleRepositoryError::NameConflict(
            "An active rule from the same repository already has this name (it was \
             re-imported after this one was deleted). Rename or delete that rule first."
                .to_string(),
        );
    }
    DetectionRuleRepositoryError::DatabaseError(error)
}

/// SQLSTATE 23505 on the per-repository name guard (migrations 146, 287).
fn is_unique_name_per_repo_violation(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db) => {
            db.code().as_deref() == Some("23505")
                && db.constraint() == Some("idx_detection_rules_unique_name_per_repo")
        }
        _ => false,
    }
}
