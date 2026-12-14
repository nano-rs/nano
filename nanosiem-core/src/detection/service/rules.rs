// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection Rule CRUD Operations
//!
//! Create, read, update, delete operations for detection rules,
//! including mode-based routing and lifecycle management.

use tracing::{error, info, instrument, warn};
use uuid::Uuid;

use crate::models::{DetectionRule, NewDetectionRule, RuleMode, Severity, UpdateDetectionRule};

use super::DetectionError;
use super::DetectionService;

const RUNTIME_DDL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Cron a scheduled rule gets when it is saved without one (NAN-5826). The
/// scheduler only claims rules with a cron, so a scheduled rule saved with
/// none would silently never run. Matches the documented API default.
pub(crate) const DEFAULT_SCHEDULE_CRON: &str = "*/5 * * * *";

/// The cron a scheduled rule needs when the save leaves it with none
/// (NAN-5826). `effective_mode` and `effective_cron` describe the rule as it
/// will be stored. Returns `None` when nothing has to change: the rule is
/// real-time, or it already has a cron.
pub(crate) fn missing_schedule_cron(
    effective_mode: crate::models::detection_rule::DetectionMode,
    effective_cron: Option<&str>,
) -> Option<String> {
    use crate::models::detection_rule::DetectionMode;
    let has_cron = effective_cron.is_some_and(|c| !c.trim().is_empty());
    (effective_mode == DetectionMode::Scheduled && !has_cron)
        .then(|| DEFAULT_SCHEDULE_CRON.to_string())
}

impl DetectionService {
    // ========================================================================
    // Detection Rule CRUD Operations
    // ========================================================================

    /// Whether a rule targets the derived `risk` dataset (NAN-1805).
    pub(crate) fn is_risk_dataset_rule(rule: &DetectionRule) -> bool {
        crate::query::Dataset::from_selector(rule.dataset.as_deref().unwrap_or("logs"))
            == crate::query::Dataset::Risk
    }

    /// Feedback-loop guard for `dataset=risk` rules (NAN-1805), enforced at
    /// SAVE time (create + update). A detection rule EMITS findings, and
    /// findings are the risk dataset's input — so a risk-dataset rule must not
    /// contribute risk scores or its own firings would feed its own input:
    ///
    /// * `risk_score` must be EXPLICITLY 0 (`None` falls back to a
    ///   severity-derived default at scoring time, which is nonzero);
    /// * `risk_modifiers` must be empty (modifiers add score conditionally);
    /// * the query must not contain `| risk` (query-derived scores bypass the
    ///   rule-level score entirely).
    ///
    /// Execution re-enforces this as belt-and-suspenders: `execute_rule`
    /// refuses `| risk` bodies and `risk_result_for_group` zeroes any residual
    /// score for risk-dataset rules.
    pub(crate) fn validate_risk_dataset_rule(
        dataset: Option<&str>,
        query: &str,
        risk_score: Option<i32>,
        risk_modifiers_empty: bool,
    ) -> Result<(), DetectionError> {
        // NAN-5612: every save path runs this guard, so the signals refusal
        // rides along (see `reject_signals_dataset_rule`).
        Self::reject_signals_dataset_rule(dataset, query)?;
        if crate::query::Dataset::from_selector(dataset.unwrap_or("logs"))
            != crate::query::Dataset::Risk
        {
            return Ok(());
        }
        if risk_score != Some(0) {
            return Err(DetectionError::InvalidQuery(
                "Rules on dataset=risk must set risk_score = 0: a risk rule's findings feed the \
                 risk dataset itself, so any nonzero score would feed the rule's own input \
                 (feedback loop). Set risk_score to 0 — alert priority is carried by the rule's \
                 severity instead."
                    .to_string(),
            ));
        }
        if !risk_modifiers_empty {
            return Err(DetectionError::InvalidQuery(
                "Rules on dataset=risk must not define risk modifiers: modifiers add risk score \
                 conditionally, and a risk rule's findings feed the risk dataset itself \
                 (feedback loop). Remove the risk modifiers."
                    .to_string(),
            ));
        }
        // A parse failure is reported by the caller's validate_query; only a
        // successfully parsed query can be checked for `| risk` here.
        if let Ok(parsed) = crate::query::parse_query(query) {
            if crate::query::contains_risk_command(&parsed) {
                return Err(DetectionError::InvalidQuery(
                    "`| risk` is not allowed in dataset=risk rules: query-derived risk scores \
                     would be emitted as findings, which are the risk dataset's own input \
                     (feedback loop). Remove the `| risk` command."
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// NAN-5612: detection rules may not read the `signals` dataset (detection
    /// matches), neither as the rule's dataset nor through a
    /// `[dataset=signals …]` subsearch. A detection EMITS signals and findings,
    /// which are exactly what `dataset=signals` reads, so a signals rule would
    /// fire on its own output (and on every other rule's), a signal-on-signal
    /// loop with no fixed point. Correlating detections is the risk dataset's
    /// job (`dataset=risk` rules, with their own loop guard). Refused at save
    /// time; execution refuses it again.
    pub(crate) fn reject_signals_dataset_rule(
        dataset: Option<&str>,
        query: &str,
    ) -> Result<(), DetectionError> {
        if crate::search::touches_signals_dataset(dataset, query) {
            return Err(DetectionError::InvalidQuery(
                "Detection rules cannot read dataset=signals: a rule's own matches are signals, \
                 so the rule would fire on its own output (a signal-on-signal loop). To alert on \
                 several detections for one entity, write a dataset=risk rule instead."
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Create a new detection rule with query validation
    /// New rules default to Live mode for bake-in period
    #[instrument(skip(self, rule), fields(rule_name = %rule.name))]
    pub async fn create_rule(
        &self,
        mut rule: NewDetectionRule,
    ) -> Result<DetectionRule, DetectionError> {
        // Validate the query syntax and its fields (NAN-5348)
        self.validate_rule_query(&rule.query, rule.dataset.as_deref())?;

        Self::default_new_rule_cron(&mut rule);

        // Validate cron expression if provided
        if let Some(ref cron) = rule.schedule_cron {
            self.validate_cron(cron)?;
        }

        // NAN-1561: non-logs rules are scheduled-only. `create_rule` is the
        // un-moded create path used by rule import (and other non-MV callers), so
        // it must enforce the same real-time/dataset guard as `create_rule_with_mode`
        // — otherwise `/api/rules/import` could persist a non-logs real-time rule
        // that never gets a materialized view and never runs scheduled.
        {
            use crate::models::detection_rule::DetectionMode;
            let effective_mode = rule.detection_mode.unwrap_or(DetectionMode::Scheduled);
            if effective_mode == DetectionMode::RealTime {
                if let Some(ds) = rule.dataset.as_deref() {
                    if crate::query::Dataset::from_selector(ds) != crate::query::Dataset::Logs {
                        return Err(DetectionError::InvalidRealtimeRule(format!(
                            "dataset '{ds}' is scheduled-only (only logs rules can use real-time materialized views)"
                        )));
                    }
                }
            }
        }

        // NAN-1805: feedback-loop guard for dataset=risk rules (this path is
        // also the rule-import entry point, so it must enforce the guard too).
        Self::validate_risk_dataset_rule(
            rule.dataset.as_deref(),
            &rule.query,
            rule.risk_score,
            rule.risk_modifiers.as_ref().is_none_or(|m| m.is_empty()),
        )?;

        info!(
            "Creating detection rule: {} (mode: {:?})",
            rule.name,
            rule.mode.unwrap_or(RuleMode::Staging)
        );
        let created = self.rule_repo.create(&rule).await?;

        // If rule is in stash, immediately archive it
        if let Some(ref folder) = created.folder {
            if folder == "stash" && !created.archived {
                let update = UpdateDetectionRule {
                    archived: Some(true),
                    ..Default::default()
                };
                let archived = self.rule_repo.update(created.id, &update).await?;
                self.record_created_version(&archived).await;
                return Ok(archived);
            }
        }

        self.record_created_version(&created).await;
        Ok(created)
    }

    /// NAN-5315: write v1 when a rule is created. Without it the created state
    /// was never versioned — the first edit became v1, so that edit could not
    /// be reverted. Best-effort like every other version write
    /// (`create_version_entry` logs and continues on failure).
    async fn record_created_version(&self, rule: &DetectionRule) {
        let reason = crate::tuning::types::VersionChangeReason::InitialCreation.to_string();
        self.create_version_entry(rule, None, &reason, None).await;
    }

    /// NAN-5826: a scheduled rule created without a cron gets
    /// [`DEFAULT_SCHEDULE_CRON`] instead of being stored unrunnable.
    pub(super) fn default_new_rule_cron(rule: &mut NewDetectionRule) {
        use crate::models::detection_rule::DetectionMode;
        let mode = rule.detection_mode.unwrap_or(DetectionMode::Scheduled);
        if let Some(cron) = missing_schedule_cron(mode, rule.schedule_cron.as_deref()) {
            info!(
                "Scheduled rule '{}' saved without a schedule_cron; defaulting to '{}'",
                rule.name, cron
            );
            rule.schedule_cron = Some(cron);
        }
    }

    /// NAN-5826: a blank `schedule_cron` in an update (`""`, whitespace)
    /// means "keep the stored cron". It never clobbers an existing schedule.
    pub(super) fn normalize_blank_update_cron(update: &mut UpdateDetectionRule) {
        if update
            .schedule_cron
            .as_deref()
            .is_some_and(|c| c.trim().is_empty())
        {
            update.schedule_cron = None;
        }
    }

    /// NAN-5826: whether this update gives a stored cron-less rule its first
    /// schedule (a schedule activation): the stored rule has no cron and the
    /// rule as it will be stored is scheduled, so it gets one (the caller's or
    /// [`DEFAULT_SCHEDULE_CRON`]) and starts running in its mode.
    ///
    /// For a Live or Alerting rule this is a promotion: the API gates it on
    /// `detections:promote` ([`Self::update_activation_needs_promote`]).
    pub fn update_activates_schedule(existing: &DetectionRule, update: &UpdateDetectionRule) -> bool {
        use crate::models::detection_rule::DetectionMode;
        let stored_has_cron = existing
            .schedule_cron
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty());
        let mode = update.detection_mode.unwrap_or(existing.detection_mode);
        !existing.archived && !stored_has_cron && mode == DetectionMode::Scheduled
    }

    /// NAN-5826: the activation ([`Self::update_activates_schedule`]) of a rule
    /// that will be Live or Alerting starts it running (and, in Alerting,
    /// alerting) on the spot, so it needs `detections:promote` exactly like a
    /// promotion. A Staging or Paused rule stays inert until promoted.
    pub fn update_activation_needs_promote(
        existing: &DetectionRule,
        update: &UpdateDetectionRule,
    ) -> bool {
        let mode = update.mode.unwrap_or(existing.mode);
        Self::update_activates_schedule(existing, update)
            && matches!(mode, RuleMode::Live | RuleMode::Alerting)
    }

    /// NAN-5826: an update that leaves a scheduled rule with no cron (the
    /// patch omits it, or sends a blank one, and the stored rule has none,
    /// e.g. a real-time rule switched to scheduled) sets
    /// [`DEFAULT_SCHEDULE_CRON`]. A blank cron keeps the stored one. Callers
    /// that act for a user gate the activation first
    /// ([`Self::update_activation_needs_promote`]).
    pub(super) fn default_updated_rule_cron(existing: &DetectionRule, update: &mut UpdateDetectionRule) {
        Self::normalize_blank_update_cron(update);
        let mode = update.detection_mode.unwrap_or(existing.detection_mode);
        let cron = update
            .schedule_cron
            .as_deref()
            .or(existing.schedule_cron.as_deref());
        if let Some(cron) = missing_schedule_cron(mode, cron) {
            info!(
                "Scheduled rule '{}' has no schedule_cron after this update; defaulting to '{}'",
                existing.name, cron
            );
            update.schedule_cron = Some(cron);
        }
    }

    /// Create a new detection rule with mode-based routing
    ///
    /// This method validates the rule based on its detection mode and routes it to the
    /// appropriate execution tier:
    /// - Real-Time: Creates a ClickHouse materialized view for instant detection
    /// - Near Real-Time: Registers with the NRT engine for micro-batch processing
    /// - Scheduled: Uses the existing scheduler for cron-based execution
    ///
    /// Requirements: 2.2, 2.3, 2.4, 5.3
    #[instrument(skip(self, rule, materialized_view_generator), fields(rule_name = %rule.name, detection_mode = ?rule.detection_mode))]
    pub async fn create_rule_with_mode(
        &self,
        mut rule: NewDetectionRule,
        materialized_view_generator: &super::super::materialized_view::MaterializedViewGenerator,
    ) -> Result<DetectionRule, DetectionError> {
        use crate::models::detection_rule::DetectionMode;

        // Validate the query syntax and its fields (NAN-5348)
        self.validate_rule_query(&rule.query, rule.dataset.as_deref())?;

        Self::default_new_rule_cron(&mut rule);

        // Validate cron expression if provided
        if let Some(ref cron) = rule.schedule_cron {
            self.validate_cron(cron)?;
        }

        // Get detection mode (default to Scheduled)
        let detection_mode = rule.detection_mode.unwrap_or(DetectionMode::Scheduled);

        // NAN-1805: feedback-loop guard for dataset=risk rules.
        Self::validate_risk_dataset_rule(
            rule.dataset.as_deref(),
            &rule.query,
            rule.risk_score,
            rule.risk_modifiers.as_ref().is_none_or(|m| m.is_empty()),
        )?;

        info!(
            "Creating detection rule: {} (mode: {:?}, detection_mode: {:?})",
            rule.name,
            rule.mode.unwrap_or(RuleMode::Staging),
            detection_mode
        );

        // Validate rule based on detection mode
        match detection_mode {
            DetectionMode::RealTime => {
                // NAN-1561: spans/metrics rules are scheduled-only. The MV path
                // reads FROM the logs table and assumes UDM/OCSF columns. Reject
                // before persisting so the user sees the error up front (belt-and-
                // suspenders to the generate_view_ddl guard).
                if let Some(ds) = rule.dataset.as_deref() {
                    if crate::query::Dataset::from_selector(ds) != crate::query::Dataset::Logs {
                        return Err(DetectionError::InvalidRealtimeRule(format!(
                            "dataset '{ds}' is scheduled-only (spans/metrics cannot use real-time materialized views)"
                        )));
                    }
                }

                // Real-time rules must be simple filters (no aggregations, no joins)
                // risk_entity_field is optional (auto-detects or defaults to src_ip)
                self.validate_realtime_rule(&rule)?;

                // Create the rule in the database first
                let created_rule = self.rule_repo.create(&rule).await?;

                // Create materialized view
                match materialized_view_generator.create_view(&created_rule).await {
                    Ok(view_name) => {
                        info!(
                            "Created materialized view {} for real-time rule {}",
                            view_name, created_rule.name
                        );

                        // Update the rule with the materialized view name
                        let update = crate::models::UpdateDetectionRule {
                            materialized_view_name: Some(Some(view_name)),
                            ..Default::default()
                        };
                        let rule = self.rule_repo.update(created_rule.id, &update).await?;
                        self.record_created_version(&rule).await;
                        Ok(rule)
                    }
                    Err(e) => {
                        // If materialized view creation fails, delete the rule and return error
                        error!(
                            "Failed to create materialized view for rule {}: {}",
                            created_rule.name, e
                        );
                        // NAN-5215: an ON CLUSTER create can succeed on some
                        // replicas and fail on another. Drop the deterministic
                        // view name too so no replica keeps writing signals for
                        // the rule being rolled back.
                        let view_name = crate::detection::MaterializedViewGenerator::view_name_for_rule_id(
                            created_rule.id,
                        );
                        if let Err(drop_error) = materialized_view_generator.drop_view(&view_name).await {
                            warn!(
                                "Rollback drop of materialized view {} failed: {}",
                                view_name, drop_error
                            );
                        }
                        let _ = self.rule_repo.delete(created_rule.id).await;
                        Err(DetectionError::MaterializedViewError(e.to_string()))
                    }
                }
            }
            DetectionMode::Scheduled => {
                // Scheduled rules — next_run_at is persisted by the API handler
                let created_rule = self.rule_repo.create(&rule).await?;
                self.record_created_version(&created_rule).await;
                Ok(created_rule)
            }
        }
    }

    /// Get a detection rule by ID
    #[instrument(skip(self))]
    pub async fn get_rule(&self, id: Uuid) -> Result<DetectionRule, DetectionError> {
        let rule = self.rule_repo.find_by_id(id).await?;
        Ok(rule)
    }

    /// Get a rule that has not been deleted.
    ///
    /// NAN-5672: `DELETE /api/rules/{id}` archives (NAN-3816), so an archived
    /// row is a deleted rule. Every path that serves, runs or re-activates a
    /// rule by id goes through here and sees `RuleNotFound`, the same as a
    /// hard-deleted row. [`Self::get_rule`] stays for the explicit
    /// archived-aware callers (unarchive, `?include_archived=true`).
    #[instrument(skip(self))]
    pub async fn get_active_rule(&self, id: Uuid) -> Result<DetectionRule, DetectionError> {
        let rule = self.rule_repo.find_by_id(id).await?;
        if rule.archived {
            return Err(DetectionError::RuleNotFound(id));
        }
        Ok(rule)
    }

    /// The archive rules for a generic update (NAN-5672). Returns whether the
    /// update unarchives the rule, normalised to land it in staging.
    ///
    /// - archived rule, update not unarchiving: `RuleNotFound` (deleted);
    /// - unarchive into anything but staging: refused (promote it after);
    /// - archiving an active rule: refused here; the API routes it through
    ///   the delete teardown instead.
    pub(crate) fn check_archive_transition(
        existing: &DetectionRule,
        update: &mut UpdateDetectionRule,
    ) -> Result<bool, DetectionError> {
        if existing.archived {
            if update.archived != Some(false) {
                return Err(DetectionError::RuleNotFound(existing.id));
            }
            if update.mode.is_some_and(|mode| mode != RuleMode::Staging) {
                return Err(DetectionError::InvalidStateTransition(
                    "An archived rule is restored to staging; promote it afterwards.".to_string(),
                ));
            }
            update.mode = Some(RuleMode::Staging);
            return Ok(true);
        }
        if update.archived == Some(true) {
            return Err(DetectionError::InvalidStateTransition(
                "Archive a rule with DELETE /api/rules/{id}, which stops it first.".to_string(),
            ));
        }
        // `archived: false` on an active rule is a no-op.
        update.archived = None;
        Ok(false)
    }


    /// List all detection rules
    #[instrument(skip(self))]
    pub async fn list_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list().await?;
        Ok(rules)
    }

    /// List all detection rules including archived ones
    #[instrument(skip(self))]
    pub async fn list_all_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_all().await?;
        Ok(rules)
    }

    /// List active detection rules (not staging and not paused)
    #[instrument(skip(self))]
    pub async fn list_active_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_active().await?;
        Ok(rules)
    }

    /// List rules in alerting mode (production rules that generate alerts)
    #[instrument(skip(self))]
    pub async fn list_alerting_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_alerting().await?;
        Ok(rules)
    }

    /// List rules in live mode (bake-in rules that don't generate alerts)
    #[instrument(skip(self))]
    pub async fn list_live_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_live().await?;
        Ok(rules)
    }

    /// List rules in staging mode (rules being developed, not executed)
    #[instrument(skip(self))]
    pub async fn list_staging_rules(&self) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_staging().await?;
        Ok(rules)
    }

    /// List rules by severity
    #[instrument(skip(self))]
    pub async fn list_rules_by_severity(
        &self,
        severity: Severity,
    ) -> Result<Vec<DetectionRule>, DetectionError> {
        let rules = self.rule_repo.list_by_severity(severity).await?;
        Ok(rules)
    }

    /// Update a detection rule with query validation
    #[instrument(skip(self, update))]
    pub async fn update_rule(
        &self,
        id: Uuid,
        mut update: UpdateDetectionRule,
    ) -> Result<DetectionRule, DetectionError> {
        // Get the existing rule to check if it's archived
        let existing_rule = self.get_rule(id).await?;
        Self::default_updated_rule_cron(&existing_rule, &mut update);

        // NAN-5672: a deleted (archived) rule takes no edit but the unarchive.
        if existing_rule.archived && update.archived != Some(false) {
            return Err(DetectionError::RuleNotFound(id));
        }

        // Prevent changing mode of archived rules (except to staging)
        if existing_rule.archived {
            if let Some(mode) = update.mode {
                if mode != RuleMode::Staging {
                    return Err(DetectionError::InvalidStateTransition(
                        "Cannot change mode of an archived rule. Unarchive it first.".to_string(),
                    ));
                }
            }
        }

        // Prevent archiving active rules (must be staging or paused first)
        if let Some(true) = update.archived {
            if existing_rule.mode == RuleMode::Live || existing_rule.mode == RuleMode::Alerting {
                return Err(DetectionError::InvalidStateTransition(
                    "Cannot archive a live/alerting rule. Set to staging or paused first."
                        .to_string(),
                ));
            }
        }

        // Validate the query (syntax + fields, NAN-5348) if it's being
        // updated, under the post-patch dataset.
        if let Some(ref query) = update.query {
            let dataset = update.dataset.as_deref().or(existing_rule.dataset.as_deref());
            self.validate_rule_query(query, dataset)?;
        }

        // Validate cron expression if it's being updated
        if let Some(ref cron) = update.schedule_cron {
            self.validate_cron(cron)?;
        }

        // NAN-1805: feedback-loop guard on the EFFECTIVE (post-patch) rule —
        // a patch can introduce the risk dataset, a nonzero score, modifiers,
        // or a `| risk` body onto a rule that was previously compliant.
        Self::validate_risk_dataset_rule(
            update
                .dataset
                .as_deref()
                .or(existing_rule.dataset.as_deref()),
            update.query.as_deref().unwrap_or(&existing_rule.query),
            update.risk_score.or(existing_rule.risk_score),
            update
                .risk_modifiers
                .as_ref()
                .map(|m| m.is_empty())
                .unwrap_or_else(|| existing_rule.risk_modifiers.0.is_empty()),
        )?;

        // Auto-archive rules moved to stash folder
        let update = if let Some(ref folder) = update.folder {
            if folder == "stash" {
                info!("Auto-archiving rule {} - moved to stash folder", id);
                UpdateDetectionRule {
                    mode: Some(RuleMode::Staging),
                    archived: Some(true),
                    ..update
                }
            } else {
                update
            }
        } else {
            update
        };

        info!("Updating detection rule: {}", id);
        let updated = self.rule_repo.update(id, &update).await?;
        Ok(updated)
    }

    /// Update a detection rule with mode-based routing
    ///
    /// This method handles mode transitions and updates the appropriate execution tier:
    /// - Scheduled -> Real-Time: Creates materialized view, unschedules from scheduler
    /// - Real-Time -> Scheduled: Drops materialized view, schedules with scheduler
    /// - Real-Time rule updates: Recreates materialized view with new definition
    ///
    /// Requirements: 4.4
    #[instrument(skip(self, update, materialized_view_generator))]
    pub async fn update_rule_with_mode(
        &self,
        id: Uuid,
        mut update: UpdateDetectionRule,
        materialized_view_generator: &super::super::materialized_view::MaterializedViewGenerator,
        created_by: Option<Uuid>,
    ) -> Result<DetectionRule, DetectionError> {
        use crate::models::detection_rule::DetectionMode;

        let _runtime_lock = self.acquire_rule_runtime_lock(id).await?;

        // Get the existing rule to check for mode changes
        let existing_rule = self.get_rule(id).await?;

        // NAN-5672: an archived rule is a deleted rule. The only edit it takes
        // is the unarchive, which brings it back in staging; anything else is
        // a 404, the same as GET. Archiving goes through the delete teardown
        // (`delete_rule_with_mode`: quiesce, drop the MV, unlink imports), so
        // a plain update must never set the flag. The caller holds the runtime
        // lock that `delete_rule_with_mode` takes, so this check cannot race a
        // concurrent delete.
        let unarchiving = Self::check_archive_transition(&existing_rule, &mut update)?;
        Self::default_updated_rule_cron(&existing_rule, &mut update);

        // Validate the cron the rule will be stored with (after the blank /
        // missing cron was resolved above, like every other save path).
        if let Some(ref cron) = update.schedule_cron {
            self.validate_cron(cron)?;
        }

        // Validate the query (syntax + fields, NAN-5348) if it's being updated,
        // under the post-patch dataset.
        if let Some(ref query) = update.query {
            let dataset = update.dataset.as_deref().or(existing_rule.dataset.as_deref());
            self.validate_rule_query(query, dataset)?;
        }
        let old_mode = existing_rule.detection_mode;
        let new_mode = update.detection_mode.unwrap_or(old_mode);

        info!(
            "Updating detection rule: {} (mode: {:?} → {:?})",
            id, old_mode, new_mode
        );

        // NAN-1561: non-logs rules are scheduled-only. If the resulting
        // (post-patch) rule would run real-time over a non-logs dataset, reject
        // before any MV is created. Effective dataset = patch value, else
        // existing value.
        if new_mode == DetectionMode::RealTime {
            let effective_dataset = update
                .dataset
                .clone()
                .or_else(|| existing_rule.dataset.clone());
            if let Some(ds) = effective_dataset.as_deref() {
                if crate::query::Dataset::from_selector(ds) != crate::query::Dataset::Logs {
                    return Err(DetectionError::InvalidRealtimeRule(format!(
                        "dataset '{ds}' is scheduled-only (only logs rules can use real-time materialized views)"
                    )));
                }
            }
        }

        // NAN-1805: feedback-loop guard on the EFFECTIVE (post-patch) rule.
        Self::validate_risk_dataset_rule(
            update
                .dataset
                .as_deref()
                .or(existing_rule.dataset.as_deref()),
            update.query.as_deref().unwrap_or(&existing_rule.query),
            update.risk_score.or(existing_rule.risk_score),
            update
                .risk_modifiers
                .as_ref()
                .map(|m| m.is_empty())
                .unwrap_or_else(|| existing_rule.risk_modifiers.0.is_empty()),
        )?;

        // If detection mode is changing to real-time, validate the rule
        if new_mode == DetectionMode::RealTime && old_mode != DetectionMode::RealTime {
            // Create a temporary NewDetectionRule for validation
            let validation_rule = crate::models::NewDetectionRule {
                name: update.name.clone().unwrap_or(existing_rule.name.clone()),
                description: update
                    .description
                    .clone()
                    .or(existing_rule.description.clone()),
                query: update.query.clone().unwrap_or(existing_rule.query.clone()),
                severity: update.severity.unwrap_or(existing_rule.severity),
                mitre_tactics: update.mitre_tactics.clone(),
                mitre_techniques: update.mitre_techniques.clone(),
                schedule_cron: update
                    .schedule_cron
                    .clone()
                    .or(existing_rule.schedule_cron.clone()),
                mode: update.mode.or(Some(existing_rule.mode)),
                narrative: update.narrative.clone().or(existing_rule.narrative.clone()),
                reference_url: update
                    .reference_url
                    .clone()
                    .or(existing_rule.reference_url.clone()),
                author: update.author.clone().or(existing_rule.author.clone()),
                tags: update.tags.clone(),
                ai_generated: update.ai_generated.or(Some(existing_rule.ai_generated)),
                realtime_enabled: update
                    .realtime_enabled
                    .or(Some(existing_rule.realtime_enabled)),
                detection_mode: Some(new_mode),
                risk_score: update.risk_score.or(existing_rule.risk_score),
                risk_entity_field: update
                    .risk_entity_field
                    .clone()
                    .or(existing_rule.risk_entity_field.clone()),
                risk_modifiers: update.risk_modifiers.clone(),
                lookback_minutes: update.lookback_minutes.or(existing_rule.lookback_minutes),
                auto_tuning_enabled: update
                    .auto_tuning_enabled
                    .or(Some(existing_rule.auto_tuning_enabled)),
                auto_tuning_min_confidence: update
                    .auto_tuning_min_confidence
                    .or(Some(existing_rule.auto_tuning_min_confidence)),
                auto_tuning_critical: update
                    .auto_tuning_critical
                    .or(Some(existing_rule.auto_tuning_critical)),
                ai_triage_hints: update
                    .ai_triage_hints
                    .clone()
                    .or_else(|| Some(existing_rule.ai_triage_hints.0.clone())),
                folder: update.folder.clone().or(existing_rule.folder.clone()),
                case_visibility: update
                    .case_visibility
                    .clone()
                    .or(Some(existing_rule.case_visibility.clone())),
                case_group_ids: update.case_group_ids.clone(),
                case_assigned_group: update
                    .case_assigned_group
                    .or(existing_rule.case_assigned_group),
                alert_mode: update.alert_mode.or(Some(existing_rule.alert_mode)),
                playbook_selector_mode: update
                    .playbook_selector_mode
                    .clone()
                    .or(Some(existing_rule.playbook_selector_mode.clone())),
                playbook_id: update.playbook_id.or(existing_rule.playbook_id),
                dataset: update.dataset.clone().or(existing_rule.dataset.clone()),
                // Provenance doesn't affect realtime validation; carry it faithfully.
                source_path: existing_rule.source_path.clone(),
                source_repo_url: existing_rule.source_repo_url.clone(),
                alert_cooldown_minutes: update
                    .alert_cooldown_minutes
                    .or(existing_rule.alert_cooldown_minutes),
            };
            self.validate_realtime_rule(&validation_rule)?;
        }

        // Handle mode transitions
        match (old_mode, new_mode) {
            // No mode change - Real-Time
            (DetectionMode::RealTime, DetectionMode::RealTime) => {
                // The MV DDL bakes the query filter, risk_score, risk_entity (from
                // risk_entity_field) and severity — so a change to ANY of them must
                // recreate the view, not just the query. Previously only `query`
                // triggered recreation, so editing e.g. risk_entity_field on a live
                // real-time rule silently left the MV emitting the stale entity (NAN-1665).
                let mv_affecting_change = update.query.is_some()
                    || update.severity.is_some()
                    || update.risk_score.is_some()
                    || update.risk_entity_field.is_some()
                    // Audit D31: the MV bakes `'<name>' AS rule_name` into its
                    // projection, so a rename must recreate it or signals keep the
                    // stale name and new cases are titled with the old one.
                    || update.name.is_some()
                    // NAN-5672: the delete dropped the view; an unarchived
                    // real-time rule needs it back or it silently never fires.
                    || unarchiving;
                if mv_affecting_change {
                    // Update the rule first
                    let updated_rule = self.rule_repo.update(id, &update).await?;

                    // Recreate materialized view
                    match tokio::time::timeout(
                        RUNTIME_DDL_TIMEOUT,
                        materialized_view_generator.recreate_view(&updated_rule),
                    )
                    .await
                    {
                        Ok(Ok(view_name)) => {
                            info!(
                                "Recreated materialized view {} for updated real-time rule {}",
                                view_name, updated_rule.name
                            );
                            // Update the rule with the new view name (should be the same)
                            let view_update = crate::models::UpdateDetectionRule {
                                materialized_view_name: Some(Some(view_name)),
                                ..Default::default()
                            };
                            let final_rule =
                                self.rule_repo.update(updated_rule.id, &view_update).await?;

                            // Create version entry (snapshotting v1 baseline if missing)
                            self.create_version_entry_with_baseline(
                                Some(&existing_rule),
                                &final_rule,
                                created_by,
                                "manual_edit",
                                None,
                            )
                            .await;

                            Ok(final_rule)
                        }
                        Ok(Err(e)) => {
                            self.queue_runtime_reconciliation(updated_rule.id, &e.to_string())
                                .await;
                            error!(
                                "Failed to recreate materialized view for rule {}: {}",
                                updated_rule.name, e
                            );
                            Err(DetectionError::MaterializedViewError(e.to_string()))
                        }
                        Err(_) => {
                            let message = "materialized-view recreation timed out";
                            self.queue_runtime_reconciliation(updated_rule.id, message)
                                .await;
                            Err(DetectionError::MaterializedViewError(message.to_string()))
                        }
                    }
                } else {
                    // No query change, just update
                    let updated_rule = self.rule_repo.update(id, &update).await?;
                    self.create_version_entry_with_baseline(
                        Some(&existing_rule),
                        &updated_rule,
                        created_by,
                        "manual_edit",
                        None,
                    )
                    .await;
                    Ok(updated_rule)
                }
            }

            // No mode change - Scheduled
            (DetectionMode::Scheduled, DetectionMode::Scheduled) => {
                // next_run_at is recomputed by the API handler after this call
                let updated_rule = self.rule_repo.update(id, &update).await?;

                // Create version entry (snapshotting v1 baseline if missing)
                self.create_version_entry_with_baseline(
                    Some(&existing_rule),
                    &updated_rule,
                    created_by,
                    "manual_edit",
                    None,
                )
                .await;

                Ok(updated_rule)
            }

            // Transitioning TO Real-Time
            (DetectionMode::Scheduled, DetectionMode::RealTime) => {
                // next_run_at will be cleared by the API handler (rule is no longer scheduled)

                // Update the rule
                let updated_rule = self.rule_repo.update(id, &update).await?;

                // Create materialized view
                match tokio::time::timeout(
                    RUNTIME_DDL_TIMEOUT,
                    materialized_view_generator.create_view(&updated_rule),
                )
                .await
                {
                    Ok(Ok(view_name)) => {
                        info!(
                            "Created materialized view {} for rule {} (transitioned to real-time)",
                            view_name, updated_rule.name
                        );
                        // Update the rule with the view name
                        let view_update = crate::models::UpdateDetectionRule {
                            materialized_view_name: Some(Some(view_name)),
                            ..Default::default()
                        };
                        let final_rule =
                            self.rule_repo.update(updated_rule.id, &view_update).await?;

                        // Create version entry (snapshotting v1 baseline if missing)
                        self.create_version_entry_with_baseline(
                            Some(&existing_rule),
                            &final_rule,
                            created_by,
                            "mode_change_to_realtime",
                            None,
                        )
                        .await;

                        Ok(final_rule)
                    }
                    Ok(Err(e)) => {
                        self.queue_runtime_reconciliation(updated_rule.id, &e.to_string())
                            .await;
                        error!(
                            "Failed to create materialized view for rule {}: {}",
                            updated_rule.name, e
                        );
                        Err(DetectionError::MaterializedViewError(e.to_string()))
                    }
                    Err(_) => {
                        let message = "materialized-view creation timed out";
                        self.queue_runtime_reconciliation(updated_rule.id, message)
                            .await;
                        Err(DetectionError::MaterializedViewError(message.to_string()))
                    }
                }
            }

            // Transitioning FROM Real-Time
            (DetectionMode::RealTime, DetectionMode::Scheduled) => {
                // Security review 2026-11-08 (NAN-5018): always derive the view
                // name from the rule id. The stored column is client-influenced and
                // must never name a DDL object.
                let view_name =
                    super::super::materialized_view::MaterializedViewGenerator::view_name_for_rule_id(
                        existing_rule.id,
                    );
                // Persist the repair intent before destructive DDL. If DROP succeeds but
                // the following PostgreSQL update fails, the real-time rule remains the
                // source of truth and the worker recreates its missing view.
                self.require_runtime_reconciliation(existing_rule.id)
                    .await?;
                match tokio::time::timeout(
                    RUNTIME_DDL_TIMEOUT,
                    materialized_view_generator.drop_view(&view_name),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        self.queue_runtime_reconciliation(existing_rule.id, &error.to_string())
                            .await;
                        return Err(DetectionError::MaterializedViewError(error.to_string()));
                    }
                    Err(_) => {
                        let message = "materialized-view cleanup timed out";
                        self.queue_runtime_reconciliation(existing_rule.id, message)
                            .await;
                        return Err(DetectionError::MaterializedViewError(message.to_string()));
                    }
                }
                info!(
                    "Dropped materialized view {} for rule {} (transitioned from real-time)",
                    view_name, existing_rule.name
                );

                // Clear materialized_view_name
                let mut update_with_cleared_view = update.clone();
                update_with_cleared_view.materialized_view_name = Some(None);

                // Update the rule (next_run_at will be set by the API handler)
                let updated_rule = self.rule_repo.update(id, &update_with_cleared_view).await?;

                // Create version entry (snapshotting v1 baseline if missing)
                self.create_version_entry_with_baseline(
                    Some(&existing_rule),
                    &updated_rule,
                    created_by,
                    "mode_change_to_scheduled",
                    None,
                )
                .await;

                Ok(updated_rule)
            }
        }
    }

    /// Hard-delete a detection rule row, cascading its match history.
    ///
    /// Internal/test cleanup only. The API delete is
    /// [`Self::delete_rule_with_mode`], which archives (NAN-3816).
    #[instrument(skip(self))]
    pub async fn delete_rule(&self, id: Uuid) -> Result<(), DetectionError> {
        info!("Hard-deleting detection rule: {}", id);
        self.rule_repo.delete(id).await?;
        Ok(())
    }

    /// Delete a detection rule: tear down its execution tier, then ARCHIVE it.
    ///
    /// NAN-3816: a SIEM delete must not erase "every time rule X fired". The
    /// row used to be removed, and `ON DELETE CASCADE` took its
    /// `detection_matches` (and stats/versions) with it while alerts lost
    /// their `rule_id`. Like the hosted delete (NAN-2722), the rule is now
    /// archived: parked in staging with no schedule so it never runs again,
    /// hidden from default lists, and every match/alert keeps its reference.
    ///
    /// - Real-Time (ClickHouse): drops the materialized view first. The
    ///   runtime-sync job enqueued before the DROP stays as a tombstone; the
    ///   reconciler drops (never recreates) views of archived rules.
    /// - Real-Time (lake micro-batch) / Scheduled: archiving clears
    ///   `next_run_at`, so no node claims it again.
    ///
    /// Deleting an already-archived rule is `RuleNotFound` and changes
    /// nothing (same as hosted), so a repeated DELETE is idempotent.
    ///
    /// NAN-5672: an archived rule is deleted everywhere it is served, not
    /// merely parked: `GET /api/rules/{id}` 404s (unless the caller opts in
    /// with `include_archived`), the lifecycle and trigger endpoints refuse
    /// it, and a repository-imported rule loses its `rule_imports` link in
    /// the same statement, so a repo sync never flags it for an update and a
    /// re-import creates a fresh rule instead of rewriting the archived row.
    #[instrument(skip(self, materialized_view_generator))]
    pub async fn delete_rule_with_mode(
        &self,
        id: Uuid,
        materialized_view_generator: &super::super::materialized_view::MaterializedViewGenerator,
    ) -> Result<(), DetectionError> {
        use crate::models::detection_rule::DetectionMode;

        let _runtime_lock = self.acquire_rule_runtime_lock(id).await?;

        let rule = self.get_rule(id).await?;
        if rule.archived {
            return Err(DetectionError::RuleNotFound(id));
        }

        info!(
            "Deleting (archiving) detection rule: {} (mode: {:?})",
            id, rule.detection_mode
        );

        // A claimed rule may still be writing findings and daily statistics.
        // First make the row ineligible for every future scheduler claim, then
        // require the current owner to drain before archiving. The caller
        // receives a retryable conflict rather than a half-archived rule.
        if !self.rule_repo.quiesce_for_delete(id).await? {
            return Err(DetectionError::RuleExecuting(id));
        }

        if rule.detection_mode == DetectionMode::RealTime {
            // Security review 2026-11-08 (NAN-5018): derive, never read the stored name.
            let view_name =
                super::super::materialized_view::MaterializedViewGenerator::view_name_for_rule_id(
                    rule.id,
                );
            // The reconciliation job survives a successful DROP; if archiving
            // then fails, the worker sees a non-archived rule and restores it.
            self.require_runtime_reconciliation(rule.id).await?;
            match tokio::time::timeout(
                RUNTIME_DDL_TIMEOUT,
                materialized_view_generator.drop_view(&view_name),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.queue_runtime_reconciliation(rule.id, &error.to_string())
                        .await;
                    return Err(DetectionError::MaterializedViewError(error.to_string()));
                }
                Err(_) => {
                    let message = "materialized-view cleanup timed out";
                    self.queue_runtime_reconciliation(rule.id, message).await;
                    return Err(DetectionError::MaterializedViewError(message.to_string()));
                }
            }
            info!(
                "Dropped materialized view {} for deleted rule {}",
                view_name, rule.name
            );
        }

        // Quiesce cleared next_run_at and confirmed no claim, so nothing can
        // claim the rule between there and here; zero rows means a concurrent
        // delete archived it first.
        if !self.rule_repo.archive_for_delete(id).await? {
            return Err(DetectionError::RuleNotFound(id));
        }

        info!("Archived deleted detection rule: {}", id);
        Ok(())
    }

    async fn queue_runtime_reconciliation(&self, rule_id: Uuid, cause: &str) {
        if let Err(error) = self.require_runtime_reconciliation(rule_id).await {
            error!(
                rule_id = %rule_id,
                %cause,
                %error,
                "Failed to persist runtime reconciliation after DDL failure"
            );
        }
    }

    async fn require_runtime_reconciliation(&self, rule_id: Uuid) -> Result<(), DetectionError> {
        self.version_manager
            .enqueue_runtime_sync(rule_id, 0)
            .await
            .map_err(|error| {
                DetectionError::RepositoryError(format!(
                    "failed to persist runtime reconciliation: {error}"
                ))
            })
    }

    /// Pause a detection rule and remember the exact active mode to restore.
    #[instrument(skip(self))]
    pub async fn pause_rule(
        &self,
        id: Uuid,
        expected_mode: Option<RuleMode>,
    ) -> Result<(Option<RuleMode>, DetectionRule), DetectionError> {
        let Some(expected_mode) = expected_mode else {
            return self.rule_repo.pause_legacy(id).await.map_err(Into::into);
        };
        if !matches!(expected_mode, RuleMode::Live | RuleMode::Alerting) {
            return Err(DetectionError::InvalidStateTransition(format!(
                "Rule {id} cannot be paused from '{expected_mode}' mode"
            )));
        }
        info!("Pausing detection rule {} from {} mode", id, expected_mode);
        let rule = self.rule_repo.pause(id, expected_mode).await?;
        Ok((Some(expected_mode), rule))
    }

    /// Resume a paused detection rule to its persisted pre-pause mode.
    #[instrument(skip(self))]
    pub async fn resume_rule(
        &self,
        id: Uuid,
        expected_mode: Option<RuleMode>,
    ) -> Result<(Option<RuleMode>, DetectionRule), DetectionError> {
        let Some(expected_mode) = expected_mode else {
            return self.rule_repo.resume_legacy(id).await.map_err(Into::into);
        };
        if expected_mode != RuleMode::Paused {
            return Err(DetectionError::InvalidStateTransition(format!(
                "Rule {id} cannot be resumed from '{expected_mode}' mode"
            )));
        }
        info!("Resuming detection rule: {}", id);
        let rule = self.rule_repo.resume(id, expected_mode).await?;
        Ok((Some(expected_mode), rule))
    }

    /// Promote a rule by one lifecycle step: staging -> live -> alerting.
    ///
    /// Guarded callers provide `expected_mode`, which is enforced by the
    /// repository's conditional update. Legacy callers may omit it; the
    /// repository serializes that compatibility path and suppresses another
    /// unguarded transition inside a short dwell.
    #[instrument(skip(self))]
    pub async fn promote_rule(
        &self,
        id: Uuid,
        expected_mode: Option<RuleMode>,
    ) -> Result<(Option<RuleMode>, DetectionRule), DetectionError> {
        let Some(source_mode) = expected_mode else {
            return self.rule_repo.promote_legacy(id).await.map_err(Into::into);
        };
        info!("Promoting rule {} from source {} mode", id, source_mode);
        let rule = match source_mode {
            RuleMode::Staging => self.rule_repo.promote_to_live(id).await?,
            RuleMode::Live => self.rule_repo.promote_to_alerting(id).await?,
            mode => {
                return Err(DetectionError::InvalidStateTransition(format!(
                    "Rule {id} cannot be promoted from '{mode}' mode"
                )))
            }
        };
        Ok((Some(source_mode), rule))
    }

    /// Demote a rule by one lifecycle step: alerting -> live -> staging.
    ///
    /// See [`Self::promote_rule`] for the guarded and legacy compatibility
    /// semantics shared by both lifecycle directions.
    #[instrument(skip(self))]
    pub async fn demote_rule(
        &self,
        id: Uuid,
        expected_mode: Option<RuleMode>,
    ) -> Result<(Option<RuleMode>, DetectionRule), DetectionError> {
        let Some(source_mode) = expected_mode else {
            return self.rule_repo.demote_legacy(id).await.map_err(Into::into);
        };
        info!("Demoting rule {} from source {} mode", id, source_mode);
        let rule = match source_mode {
            RuleMode::Alerting => self.rule_repo.demote_to_live(id).await?,
            RuleMode::Live => self.rule_repo.demote_to_staging(id).await?,
            mode => {
                return Err(DetectionError::InvalidStateTransition(format!(
                    "Rule {id} cannot be demoted from '{mode}' mode"
                )))
            }
        };
        Ok((Some(source_mode), rule))
    }

    /// Set a rule's mode directly (used by bulk operations)
    #[instrument(skip(self))]
    pub async fn set_mode(&self, id: Uuid, mode: &str) -> Result<DetectionRule, DetectionError> {
        info!("Setting rule {} mode to {}", id, mode);
        let rule = self.rule_repo.set_mode(id, mode).await?;
        Ok(rule)
    }

    /// Update the next_run_at timestamp for a rule (for distributed scheduling).
    ///
    /// Pass None to clear next_run_at (e.g., when disabling or archiving a rule).
    pub async fn update_next_run_at(
        &self,
        rule_id: Uuid,
        next_run_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(), DetectionError> {
        self.rule_repo
            .update_next_run_at(rule_id, next_run_at)
            .await?;
        Ok(())
    }

    /// Sync `next_run_at` for distributed scheduling based on the rule's current state.
    ///
    /// Sets next_run_at if the rule is active (not staging/paused), scheduled, and has a cron.
    /// Clears next_run_at otherwise (paused, staging, real-time, or no cron).
    pub async fn sync_next_run_at(&self, rule: &DetectionRule) {
        use crate::models::detection_rule::{DetectionMode, RuleMode};

        // A deleted (archived) rule never gets a schedule back (NAN-5672).
        let should_schedule = !rule.archived
            && rule.detection_mode == DetectionMode::Scheduled
            && rule.mode != RuleMode::Staging
            && rule.mode != RuleMode::Paused
            && rule.schedule_cron.is_some();

        let next_run = if should_schedule {
            rule.schedule_cron.as_ref().map(|cron| {
                super::super::scheduler::calculate_next_run_phased(
                    cron,
                    chrono::Utc::now(),
                    rule.id,
                    if rule.detection_mode == DetectionMode::RealTime {
                        0
                    } else {
                        super::super::scheduler::configured_phase_cap_secs()
                    },
                )
            })
        } else {
            None
        };

        // Audit D27: a scheduled, runnable rule with NO cron is excluded from
        // both claiming and startup backfill — it silently never runs. Surface it.
        if !rule.archived
            && rule.detection_mode == DetectionMode::Scheduled
            && rule.mode != RuleMode::Staging
            && rule.mode != RuleMode::Paused
            && rule.schedule_cron.is_none()
        {
            // NAN-5826: every save path now defaults the cron, so this only
            // catches rows written before that (or by raw SQL). Defensive warn.
            tracing::warn!(
                rule_id = %rule.id,
                "Scheduled rule '{}' has no schedule_cron, so it will never run; set a cron expression",
                rule.name
            );
        }

        if let Err(e) = self.update_next_run_at(rule.id, next_run).await {
            // Audit D27: a failed sync leaves next_run_at unset → the rule is not
            // claimed until the next restart's backfill. Log at ERROR (was warn)
            // so the silent unscheduling is visible.
            tracing::error!(
                rule_id = %rule.id,
                "Failed to sync next_run_at for rule '{}' — it will not be scheduled until restart: {}",
                rule.name,
                e
            );
        }
    }
}
