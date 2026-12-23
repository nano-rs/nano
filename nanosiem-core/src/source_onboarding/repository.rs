// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL repository for `source_onboarding_items`.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::{
    normalize_and_validate_source_key, OnboardingStatus, StoredOnboardingItem,
    UpdateSourceOnboardingInput, MAX_NOTES_LEN,
};

#[derive(Debug, thiserror::Error)]
pub enum SourceOnboardingRepoError {
    #[error("invalid source onboarding input: {0}")]
    Invalid(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, FromRow)]
struct SourceOnboardingRow {
    tenant_id: String,
    source_key: String,
    display_name: String,
    vendor: String,
    category: String,
    status: String,
    owner: String,
    target_date: Option<NaiveDate>,
    priority: i16,
    wave: String,
    notes: String,
    required_ocsf_classes: Vec<i32>,
    linked_log_source_id: Option<Uuid>,
    migrated_rule_ids: Vec<Uuid>,
    completed_at: Option<DateTime<Utc>>,
    completed_by: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SourceOnboardingRow> for StoredOnboardingItem {
    fn from(r: SourceOnboardingRow) -> Self {
        Self {
            tenant_id: r.tenant_id,
            source_key: r.source_key,
            display_name: r.display_name,
            vendor: r.vendor,
            category: r.category,
            status: OnboardingStatus::parse(&r.status).unwrap_or(OnboardingStatus::Planned),
            owner: r.owner,
            target_date: r.target_date,
            priority: r.priority,
            wave: r.wave,
            notes: r.notes,
            required_ocsf_classes: r
                .required_ocsf_classes
                .into_iter()
                .filter_map(|c| u32::try_from(c).ok())
                .collect(),
            linked_log_source_id: r.linked_log_source_id,
            migrated_rule_ids: r.migrated_rule_ids,
            completed_at: r.completed_at,
            completed_by: r.completed_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

/// Repository for `source_onboarding_items` (migration 434).
#[derive(Clone)]
pub struct SourceOnboardingRepository {
    pool: PgPool,
}

impl SourceOnboardingRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn list(&self, tenant_id: &str) -> Result<Vec<StoredOnboardingItem>, SourceOnboardingRepoError> {
        let rows: Vec<SourceOnboardingRow> = sqlx::query_as(
            "SELECT tenant_id, source_key, display_name, vendor, category, status, owner, \
                    target_date, priority, wave, notes, required_ocsf_classes, \
                    linked_log_source_id, migrated_rule_ids, completed_at, completed_by, \
                    created_at, updated_at \
               FROM source_onboarding_items \
              WHERE tenant_id = $1 \
              ORDER BY priority ASC, source_key ASC",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get(
        &self,
        tenant_id: &str,
        source_key: &str,
    ) -> Result<Option<StoredOnboardingItem>, SourceOnboardingRepoError> {
        let key = normalize_and_validate_source_key(source_key)
            .map_err(SourceOnboardingRepoError::Invalid)?;
        let row: Option<SourceOnboardingRow> = sqlx::query_as(
            "SELECT tenant_id, source_key, display_name, vendor, category, status, owner, \
                    target_date, priority, wave, notes, required_ocsf_classes, \
                    linked_log_source_id, migrated_rule_ids, completed_at, completed_by, \
                    created_at, updated_at \
               FROM source_onboarding_items \
              WHERE tenant_id = $1 AND source_key = $2",
        )
        .bind(tenant_id)
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(Into::into))
    }

    /// Upsert/patch an onboarding item by `source_key`.
    pub async fn upsert_patch(
        &self,
        tenant_id: &str,
        raw_source_key: &str,
        patch: &UpdateSourceOnboardingInput,
        actor_id: Uuid,
    ) -> Result<StoredOnboardingItem, SourceOnboardingRepoError> {
        let source_key = normalize_and_validate_source_key(raw_source_key)
            .map_err(SourceOnboardingRepoError::Invalid)?;

        if let Some(p) = patch.priority {
            if !(1..=3).contains(&p) {
                return Err(SourceOnboardingRepoError::Invalid(
                    "priority must be between 1 and 3".into(),
                ));
            }
        }
        if let Some(ref notes) = patch.notes {
            if notes.len() > MAX_NOTES_LEN {
                return Err(SourceOnboardingRepoError::Invalid(format!(
                    "notes exceed {MAX_NOTES_LEN} characters"
                )));
            }
        }
        if let Some(ref owner) = patch.owner {
            if owner.len() > 200 {
                return Err(SourceOnboardingRepoError::Invalid(
                    "owner exceeds 200 characters".into(),
                ));
            }
        }
        if let Some(ref wave) = patch.wave {
            if wave.len() > 200 {
                return Err(SourceOnboardingRepoError::Invalid(
                    "wave exceeds 200 characters".into(),
                ));
            }
        }
        if let Some(ref display_name) = patch.display_name {
            let trimmed = display_name.trim();
            if trimmed.is_empty() || trimmed.len() > 200 {
                return Err(SourceOnboardingRepoError::Invalid(
                    "display_name must be between 1 and 200 characters".into(),
                ));
            }
        }

        let mut tx = self.pool.begin().await?;
        // Serialize concurrent PATCHes on the same (tenant_id, source_key) to
        // prevent read-modify-write lost updates.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 3684))")
            .bind(format!("{tenant_id}:{source_key}"))
            .execute(&mut *tx)
            .await?;

        let existing: Option<StoredOnboardingItem> = sqlx::query_as::<_, SourceOnboardingRow>(
            "SELECT tenant_id, source_key, display_name, vendor, category, status, owner, \
                    target_date, priority, wave, notes, required_ocsf_classes, \
                    linked_log_source_id, migrated_rule_ids, completed_at, completed_by, \
                    created_at, updated_at \
               FROM source_onboarding_items \
              WHERE tenant_id = $1 AND source_key = $2",
        )
        .bind(tenant_id)
        .bind(&source_key)
        .fetch_optional(&mut *tx)
        .await?
        .map(Into::into);
        let now = Utc::now();

        let display_name = patch
            .display_name
            .as_deref()
            .map(str::trim)
            .map(String::from)
            .or_else(|| existing.as_ref().map(|e| e.display_name.clone()))
            .unwrap_or_else(|| default_display_name(&source_key));
        let vendor = patch
            .vendor
            .as_deref()
            .map(str::trim)
            .map(|s| s.chars().take(200).collect())
            .or_else(|| existing.as_ref().map(|e| e.vendor.clone()))
            .unwrap_or_default();
        let category = patch
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(64).collect())
            .or_else(|| existing.as_ref().map(|e| e.category.clone()))
            .unwrap_or_else(|| "other".to_string());
        let status = patch
            .status
            .or_else(|| existing.as_ref().map(|e| e.status))
            .unwrap_or(OnboardingStatus::Planned);
        let owner = patch
            .owner
            .as_deref()
            .map(str::trim)
            .map(String::from)
            .or_else(|| existing.as_ref().map(|e| e.owner.clone()))
            .unwrap_or_default();
        let target_date = match patch.target_date {
            Some(explicit) => explicit,
            None => existing.as_ref().and_then(|e| e.target_date),
        };
        let priority = patch
            .priority
            .or_else(|| existing.as_ref().map(|e| e.priority))
            .unwrap_or(2);
        let wave = patch
            .wave
            .as_deref()
            .map(str::trim)
            .map(String::from)
            .or_else(|| existing.as_ref().map(|e| e.wave.clone()))
            .unwrap_or_default();
        let notes = patch
            .notes
            .clone()
            .or_else(|| existing.as_ref().map(|e| e.notes.clone()))
            .unwrap_or_default();
        let required_ocsf_classes: Vec<i32> = patch
            .required_ocsf_classes
            .clone()
            .or_else(|| existing.as_ref().map(|e| e.required_ocsf_classes.clone()))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|c| i32::try_from(c).ok())
            .collect();
        let linked_log_source_id = match patch.linked_log_source_id {
            Some(explicit) => explicit,
            None => existing.as_ref().and_then(|e| e.linked_log_source_id),
        };

        let (completed_at, completed_by) = if status == OnboardingStatus::Completed {
            (
                existing.as_ref().and_then(|e| e.completed_at).or(Some(now)),
                existing
                    .as_ref()
                    .and_then(|e| e.completed_by)
                    .or(Some(actor_id)),
            )
        } else {
            (None, None)
        };

        let row: SourceOnboardingRow = sqlx::query_as(
            "INSERT INTO source_onboarding_items ( \
                tenant_id, source_key, display_name, vendor, category, status, owner, \
                target_date, priority, wave, notes, required_ocsf_classes, \
                linked_log_source_id, completed_at, completed_by, updated_at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16 \
             ) \
             ON CONFLICT (tenant_id, source_key) DO UPDATE SET \
                display_name = EXCLUDED.display_name, \
                vendor = EXCLUDED.vendor, \
                category = EXCLUDED.category, \
                status = EXCLUDED.status, \
                owner = EXCLUDED.owner, \
                target_date = EXCLUDED.target_date, \
                priority = EXCLUDED.priority, \
                wave = EXCLUDED.wave, \
                notes = EXCLUDED.notes, \
                required_ocsf_classes = EXCLUDED.required_ocsf_classes, \
                linked_log_source_id = EXCLUDED.linked_log_source_id, \
                completed_at = EXCLUDED.completed_at, \
                completed_by = EXCLUDED.completed_by, \
                updated_at = EXCLUDED.updated_at \
             RETURNING tenant_id, source_key, display_name, vendor, category, status, owner, \
                       target_date, priority, wave, notes, required_ocsf_classes, \
                       linked_log_source_id, migrated_rule_ids, completed_at, completed_by, \
                       created_at, updated_at",
        )
        .bind(tenant_id)
        .bind(&source_key)
        .bind(&display_name)
        .bind(&vendor)
        .bind(&category)
        .bind(status.as_str())
        .bind(&owner)
        .bind(target_date)
        .bind(priority)
        .bind(&wave)
        .bind(&notes)
        .bind(&required_ocsf_classes)
        .bind(linked_log_source_id)
        .bind(completed_at)
        .bind(completed_by)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(row.into())
    }

    /// Link a newly imported SIEM Migration rule and its required OCSF classes
    /// onto every required source key in `source_onboarding_items` (idempotent).
    pub async fn link_migrated_rule_sources(
        &self,
        tenant_id: &str,
        rule_id: Uuid,
        required_sources: &[(String, String, String, String)], // (source_key, display_name, vendor, category)
        required_ocsf_classes: &[u32],
    ) -> Result<Vec<String>, SourceOnboardingRepoError> {
        let classes_i32: Vec<i32> = required_ocsf_classes
            .iter()
            .filter_map(|c| i32::try_from(*c).ok())
            .collect();
        let mut linked_keys = Vec::with_capacity(required_sources.len());

        for (raw_key, display_name, vendor, category) in required_sources {
            let Ok(source_key) = normalize_and_validate_source_key(raw_key) else {
                continue;
            };
            sqlx::query(
                "INSERT INTO source_onboarding_items ( \
                    tenant_id, source_key, display_name, vendor, category, \
                    required_ocsf_classes, migrated_rule_ids, updated_at \
                 ) VALUES ( \
                    $1, $2, $3, $4, $5, $6, ARRAY[$7::uuid], NOW() \
                 ) \
                 ON CONFLICT (tenant_id, source_key) DO UPDATE SET \
                    required_ocsf_classes = ARRAY( \
                        SELECT DISTINCT unnest( \
                            source_onboarding_items.required_ocsf_classes || EXCLUDED.required_ocsf_classes \
                        ) ORDER BY 1 \
                    ), \
                    migrated_rule_ids = CASE \
                        WHEN $7::uuid = ANY(source_onboarding_items.migrated_rule_ids) \
                            THEN source_onboarding_items.migrated_rule_ids \
                        ELSE array_append(source_onboarding_items.migrated_rule_ids, $7::uuid) \
                    END, \
                    updated_at = NOW()",
            )
            .bind(tenant_id)
            .bind(&source_key)
            .bind(display_name)
            .bind(vendor)
            .bind(category)
            .bind(&classes_i32)
            .bind(rule_id)
            .execute(&self.pool)
            .await?;

            linked_keys.push(source_key);
        }

        Ok(linked_keys)
    }
}

fn default_display_name(source_key: &str) -> String {
    source_key
        .split(['_', '-', '.'])
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
