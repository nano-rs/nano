// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL-backed onboarding progress storage.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use super::types::{OnboardingProgress, OnboardingStep};

/// Internal row type for sqlx deserialization.
#[derive(sqlx::FromRow)]
struct OnboardingRow {
    user_id: Uuid,
    current_step: String,
    completed_steps: serde_json::Value,
    skipped_steps: serde_json::Value,
    step_data: serde_json::Value,
    dismissed: bool,
    completed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<OnboardingRow> for OnboardingProgress {
    type Error = serde_json::Error;

    fn try_from(row: OnboardingRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: row.user_id,
            current_step: OnboardingStep::from_str(&row.current_step)
                .unwrap_or(OnboardingStep::AiSetup),
            completed_steps: serde_json::from_value(row.completed_steps)?,
            skipped_steps: serde_json::from_value(row.skipped_steps)?,
            step_data: row.step_data,
            dismissed: row.dismissed,
            completed_at: row.completed_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// PostgreSQL-backed repository for onboarding progress.
#[derive(Debug, Clone)]
pub struct OnboardingRepository {
    pool: PgPool,
}

impl OnboardingRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get progress for a user, returns None if no record exists.
    pub async fn get_progress(
        &self,
        user_id: Uuid,
    ) -> Result<Option<OnboardingProgress>, sqlx::Error> {
        let row: Option<OnboardingRow> = sqlx::query_as(
            "SELECT user_id, current_step, completed_steps, skipped_steps,
                    step_data, dismissed, completed_at, created_at, updated_at
             FROM onboarding_progress
             WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => r
                .try_into()
                .map(Some)
                .map_err(|e: serde_json::Error| sqlx::Error::Decode(Box::new(e))),
            None => Ok(None),
        }
    }

    /// Create or update progress (upsert).
    pub async fn upsert_progress(&self, progress: &OnboardingProgress) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO onboarding_progress
                (user_id, current_step, completed_steps, skipped_steps,
                 step_data, dismissed, completed_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
             ON CONFLICT (user_id) DO UPDATE SET
                current_step = EXCLUDED.current_step,
                completed_steps = EXCLUDED.completed_steps,
                skipped_steps = EXCLUDED.skipped_steps,
                step_data = EXCLUDED.step_data,
                dismissed = EXCLUDED.dismissed,
                completed_at = EXCLUDED.completed_at,
                updated_at = NOW()",
        )
        .bind(progress.user_id)
        .bind(progress.current_step.as_str())
        .bind(serde_json::to_value(&progress.completed_steps).unwrap_or_default())
        .bind(serde_json::to_value(&progress.skipped_steps).unwrap_or_default())
        .bind(&progress.step_data)
        .bind(progress.dismissed)
        .bind(progress.completed_at)
        .bind(progress.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ensure the user's progress row exists and lock it exclusively (`FOR UPDATE`)
    /// inside a transaction so concurrent step mutations never clobber one another.
    async fn mutate_progress<F>(
        &self,
        user_id: Uuid,
        mutate: F,
    ) -> Result<OnboardingProgress, sqlx::Error>
    where
        F: FnOnce(&mut OnboardingProgress),
    {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        sqlx::query(
            "INSERT INTO onboarding_progress
                (user_id, current_step, completed_steps, skipped_steps,
                 step_data, dismissed, completed_at, created_at, updated_at)
             VALUES ($1, $2, '[]'::jsonb, '[]'::jsonb, '{}'::jsonb, false, NULL, $3, $3)
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(OnboardingStep::AiSetup.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let row: OnboardingRow = sqlx::query_as(
            "SELECT user_id, current_step, completed_steps, skipped_steps,
                    step_data, dismissed, completed_at, created_at, updated_at
             FROM onboarding_progress
             WHERE user_id = $1
             FOR UPDATE",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        let mut progress: OnboardingProgress = row
            .try_into()
            .map_err(|e: serde_json::Error| sqlx::Error::Decode(Box::new(e)))?;

        mutate(&mut progress);
        progress.updated_at = Utc::now();

        sqlx::query(
            "UPDATE onboarding_progress
             SET current_step = $2,
                 completed_steps = $3,
                 skipped_steps = $4,
                 step_data = $5,
                 dismissed = $6,
                 completed_at = $7,
                 updated_at = $8
             WHERE user_id = $1",
        )
        .bind(progress.user_id)
        .bind(progress.current_step.as_str())
        .bind(serde_json::to_value(&progress.completed_steps).unwrap_or_default())
        .bind(serde_json::to_value(&progress.skipped_steps).unwrap_or_default())
        .bind(&progress.step_data)
        .bind(progress.dismissed)
        .bind(progress.completed_at)
        .bind(progress.updated_at)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(progress)
    }

    /// Update only the user's current step atomically without overwriting
    /// concurrent `completed_steps` / `skipped_steps` updates.
    pub async fn set_current_step(
        &self,
        user_id: Uuid,
        step: OnboardingStep,
    ) -> Result<OnboardingProgress, sqlx::Error> {
        self.mutate_progress(user_id, |progress| {
            progress.current_step = step;
        })
        .await
    }

    /// Mark a step as completed for a user (serialized per user via `FOR UPDATE`).
    pub async fn complete_step(
        &self,
        user_id: Uuid,
        step: OnboardingStep,
        data: Option<serde_json::Value>,
    ) -> Result<OnboardingProgress, sqlx::Error> {
        let now = Utc::now();
        self.mutate_progress(user_id, |progress| {
            apply_complete_step(progress, step, data, now);
        })
        .await
    }

    /// Mark a step as skipped for a user (serialized per user via `FOR UPDATE`).
    pub async fn skip_step(
        &self,
        user_id: Uuid,
        step: OnboardingStep,
    ) -> Result<OnboardingProgress, sqlx::Error> {
        let now = Utc::now();
        self.mutate_progress(user_id, |progress| {
            apply_skip_step(progress, step, now);
        })
        .await
    }

    /// Dismiss the wizard entirely (serialized per user via `FOR UPDATE`).
    pub async fn dismiss(&self, user_id: Uuid) -> Result<OnboardingProgress, sqlx::Error> {
        self.mutate_progress(user_id, |progress| {
            progress.dismissed = true;
        })
        .await
    }

    /// Reset onboarding progress (re-run wizard).
    pub async fn reset(&self, user_id: Uuid) -> Result<OnboardingProgress, sqlx::Error> {
        let progress = new_progress(user_id);
        self.upsert_progress(&progress).await?;
        Ok(progress)
    }
}

fn apply_complete_step(
    progress: &mut OnboardingProgress,
    step: OnboardingStep,
    data: Option<serde_json::Value>,
    now: DateTime<Utc>,
) {
    if !progress.completed_steps.contains(&step) {
        progress.completed_steps.push(step);
    }
    // Remove from skipped if it was previously skipped
    progress.skipped_steps.retain(|s| s != &step);

    // Store step data if provided
    if let Some(d) = data {
        if !progress.step_data.is_object() {
            progress.step_data = serde_json::json!({});
        }
        if let Some(obj) = progress.step_data.as_object_mut() {
            obj.insert(step.as_str().to_string(), d);
        }
    }

    // Advance to next step if completing the current one
    if progress.current_step == step {
        if let Some(next) = step.next() {
            progress.current_step = next;
        }
    }

    // Check if all steps are completed or skipped
    let all_done = OnboardingStep::all()
        .iter()
        .all(|s| progress.completed_steps.contains(s) || progress.skipped_steps.contains(s));
    if all_done && progress.completed_at.is_none() {
        progress.completed_at = Some(now);
    }
}

fn apply_skip_step(progress: &mut OnboardingProgress, step: OnboardingStep, now: DateTime<Utc>) {
    if !progress.skipped_steps.contains(&step) && !progress.completed_steps.contains(&step) {
        progress.skipped_steps.push(step);
    }

    // Advance to next step if skipping the current one
    if progress.current_step == step {
        if let Some(next) = step.next() {
            progress.current_step = next;
        }
    }

    // Check if all steps are completed or skipped
    let all_done = OnboardingStep::all()
        .iter()
        .all(|s| progress.completed_steps.contains(s) || progress.skipped_steps.contains(s));
    if all_done && progress.completed_at.is_none() {
        progress.completed_at = Some(now);
    }
}

fn new_progress(user_id: Uuid) -> OnboardingProgress {
    OnboardingProgress {
        user_id,
        current_step: OnboardingStep::AiSetup,
        completed_steps: vec![],
        skipped_steps: vec![],
        step_data: serde_json::json!({}),
        dismissed: false,
        completed_at: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_complete_and_skip_steps_preserve_prior_steps_and_set_completed_at() {
        let user_id = Uuid::now_v7();
        let mut progress = new_progress(user_id);
        let t1 = Utc::now();

        apply_skip_step(&mut progress, OnboardingStep::AiSetup, t1);
        assert_eq!(progress.skipped_steps, vec![OnboardingStep::AiSetup]);
        assert_eq!(progress.current_step, OnboardingStep::OrgContext);

        // Completing a previously skipped step removes it from skipped_steps and records data.
        apply_complete_step(
            &mut progress,
            OnboardingStep::AiSetup,
            Some(serde_json::json!({"provider": "anthropic"})),
            t1,
        );
        assert_eq!(progress.completed_steps, vec![OnboardingStep::AiSetup]);
        assert!(progress.skipped_steps.is_empty());
        assert_eq!(progress.step_data["ai_setup"]["provider"], "anthropic");

        // Completing remaining steps sets completed_at once every step is covered.
        for &step in &OnboardingStep::all()[1..] {
            apply_complete_step(&mut progress, step, None, t1);
        }
        assert_eq!(progress.completed_at, Some(t1));
        assert_eq!(progress.completed_steps.len(), OnboardingStep::all().len());
    }
}
