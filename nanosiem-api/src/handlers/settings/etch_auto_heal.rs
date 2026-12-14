// SPDX-License-Identifier: AGPL-3.0-or-later

//! Settings API for `nano/etch` automatic parser self-healing.
//!
//! - `GET /api/settings/etch-auto-heal` (`settings:view`, `settings:system`, or `parsers:view`)
//! - `PUT /api/settings/etch-auto-heal` (`settings:system`)
//!
//! Auto-heal is **ON by default** (`enabled: true`) using nano's deterministic offline
//! synthesizer (`use_ai_provider: false`, $0 API cost, air-gap safe). Administrators can
//! disable auto-heal at any time from Settings (or hard-lock it off via
//! `NANO_ETCH_AUTO_HEAL_ENABLED=false` in `.env`).

use axum::{extract::State, Extension, Json};
use chrono::{DateTime, NaiveDate, Utc};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, ETCH_AUTO_HEAL_SETTINGS_UPDATED,
};
use nanosiem_core::auth::permissions;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use utoipa::ToSchema;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Optional environment override for `nano/etch` auto-heal (`false`/`0`/`off` hard-disables).
pub const ETCH_AUTO_HEAL_ENV: &str = "NANO_ETCH_AUTO_HEAL_ENABLED";

pub const DEFAULT_ETCH_AUTO_HEAL_ENABLED: bool = true;
pub const DEFAULT_ETCH_AUTO_HEAL_USE_AI: bool = false;
pub const DEFAULT_ETCH_AUTO_HEAL_MAX_PER_DAY: i32 = 20;
pub const DEFAULT_ETCH_AUTO_HEAL_MIN_SAMPLES: i32 = 10;

pub const MIN_ETCH_AUTO_HEAL_MAX_PER_DAY: i32 = 1;
pub const MAX_ETCH_AUTO_HEAL_MAX_PER_DAY: i32 = 200;
pub const MIN_ETCH_AUTO_HEAL_MIN_SAMPLES: i32 = 1;
pub const MAX_ETCH_AUTO_HEAL_MIN_SAMPLES: i32 = 10_000;

/// Stored `nano/etch` auto-heal settings and live daily telemetry from PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtchAutoHealStoredState {
    pub enabled: bool,
    pub use_ai_provider: bool,
    pub max_heals_per_day: i32,
    pub min_quarantine_samples: i32,
    pub day_utc: Option<NaiveDate>,
    pub day_count: i32,
    pub last_cycle_at: Option<DateTime<Utc>>,
    pub last_action: Option<String>,
}

impl Default for EtchAutoHealStoredState {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_ETCH_AUTO_HEAL_ENABLED,
            use_ai_provider: DEFAULT_ETCH_AUTO_HEAL_USE_AI,
            max_heals_per_day: DEFAULT_ETCH_AUTO_HEAL_MAX_PER_DAY,
            min_quarantine_samples: DEFAULT_ETCH_AUTO_HEAL_MIN_SAMPLES,
            day_utc: None,
            day_count: 0,
            last_cycle_at: None,
            last_action: None,
        }
    }
}

/// Snapshot of user-editable settings for audit diffs (`changes_between`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct EtchAutoHealAuditSnapshot {
    enabled: bool,
    use_ai_provider: bool,
    max_heals_per_day: i32,
    min_quarantine_samples: i32,
}

impl From<&EtchAutoHealStoredState> for EtchAutoHealAuditSnapshot {
    fn from(s: &EtchAutoHealStoredState) -> Self {
        Self {
            enabled: s.enabled,
            use_ai_provider: s.use_ai_provider,
            max_heals_per_day: s.max_heals_per_day,
            min_quarantine_samples: s.min_quarantine_samples,
        }
    }
}

/// Response for `GET` / `PUT /api/settings/etch-auto-heal`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EtchAutoHealSettingsResponse {
    /// Persisted cluster setting in PostgreSQL (default: `true`).
    pub enabled: bool,
    /// Effective runtime state after applying any `NANO_ETCH_AUTO_HEAL_ENABLED` env override.
    pub effective_enabled: bool,
    /// Present when an environment variable overrides the persisted setting (`"disabled_by_env"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_override: Option<String>,
    /// When `false` (default), background auto-heal uses nano's deterministic offline synthesizer
    /// ($0 API cost, air-gap safe). When `true`, background auto-heal may call the configured AI
    /// provider subject to `max_heals_per_day`.
    pub use_ai_provider: bool,
    /// Maximum parser auto-forge / drift-repair promotions permitted per UTC day (`1..=200`).
    pub max_heals_per_day: i32,
    /// Minimum quarantined events required for a named unknown source before auto-forging (`1..=10000`).
    pub min_quarantine_samples: i32,
    /// Number of auto-heal promotions performed so far today (UTC).
    pub heals_today: i32,
    /// Timestamp of the last completed `nano-jobs` auto-heal scan cycle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_cycle_at: Option<DateTime<Utc>>,
    /// Brief human-readable summary of the most recent auto-heal action or skip reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_action: Option<String>,
    /// Whether at least one `nano/spool` ingest node (`NANO_OCSF_INGEST_URL`) is configured
    /// for live drift & quarantine polling. `false` on ClickHouse-only deployments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest_configured: Option<bool>,
}

/// Partial update body for `PUT /api/settings/etch-auto-heal`.
#[derive(Debug, Default, Clone, Deserialize, ToSchema)]
pub struct UpdateEtchAutoHealSettingsRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub use_ai_provider: Option<bool>,
    #[serde(default)]
    pub max_heals_per_day: Option<i32>,
    #[serde(default)]
    pub min_quarantine_samples: Option<i32>,
}

/// Parse optional `NANO_ETCH_AUTO_HEAL_ENABLED` env kill-switch (`Some(false)` locks off).
pub fn parse_env_override_value(raw: Option<&str>) -> Option<bool> {
    let v = raw?.trim().to_ascii_lowercase();
    match v.as_str() {
        "0" | "false" | "no" | "off" => Some(false),
        "1" | "true" | "yes" | "on" => Some(true),
        _ => None,
    }
}

pub fn env_auto_heal_override() -> Option<bool> {
    let raw = std::env::var(ETCH_AUTO_HEAL_ENV).ok();
    parse_env_override_value(raw.as_deref())
}

/// Resolve effective enablement and optional override tag from stored state + env.
///
/// Only `NANO_ETCH_AUTO_HEAL_ENABLED=false` hard-overrides the persisted DB setting (so an
/// operator who disables auto-heal in Settings is never silently forced back on by an env var,
/// while an operator who locks it off in `.env` keeps it locked off).
pub fn resolve_effective_enabled(
    db_enabled: bool,
    env_override: Option<bool>,
) -> (bool, Option<String>) {
    if env_override == Some(false) {
        (false, Some("disabled_by_env".to_string()))
    } else {
        (db_enabled, None)
    }
}

impl EtchAutoHealStoredState {
    pub fn heals_today_for(&self, today_utc: NaiveDate) -> i32 {
        if self.day_utc == Some(today_utc) {
            self.day_count.max(0)
        } else {
            0
        }
    }

    pub fn into_response_with_env(
        self,
        env_override: Option<bool>,
        today_utc: NaiveDate,
    ) -> EtchAutoHealSettingsResponse {
        let (effective_enabled, env_tag) = resolve_effective_enabled(self.enabled, env_override);
        let heals_today = self.heals_today_for(today_utc);
        EtchAutoHealSettingsResponse {
            enabled: self.enabled,
            effective_enabled,
            env_override: env_tag,
            use_ai_provider: self.use_ai_provider,
            max_heals_per_day: self.max_heals_per_day,
            min_quarantine_samples: self.min_quarantine_samples,
            heals_today,
            last_cycle_at: self.last_cycle_at,
            last_action: self.last_action,
            ingest_configured: Some(
                !crate::handlers::parsers_forge::resolve_forge_ingest_base_urls().is_empty(),
            ),
        }
    }
}

/// Load `nano/etch` auto-heal state from `system_settings` (gracefully defaults if the row is
/// absent or migration 417 has not yet been applied in an isolated test database).
pub async fn load_etch_auto_heal_state(pool: &PgPool) -> Result<EtchAutoHealStoredState, ApiError> {
    let res = sqlx::query(
        r#"
        SELECT
            COALESCE(etch_auto_heal_enabled, TRUE) AS enabled,
            COALESCE(etch_auto_heal_use_ai, FALSE) AS use_ai_provider,
            COALESCE(etch_auto_heal_max_per_day, 20) AS max_heals_per_day,
            COALESCE(etch_auto_heal_min_samples, 10) AS min_quarantine_samples,
            etch_auto_heal_day_utc AS day_utc,
            COALESCE(etch_auto_heal_day_count, 0) AS day_count,
            etch_auto_heal_last_cycle_at AS last_cycle_at,
            etch_auto_heal_last_action AS last_action
        FROM system_settings
        WHERE id = 'default'
        "#,
    )
    .fetch_optional(pool)
    .await;

    match res {
        Ok(Some(row)) => Ok(EtchAutoHealStoredState {
            enabled: row.get::<bool, _>("enabled"),
            use_ai_provider: row.get::<bool, _>("use_ai_provider"),
            max_heals_per_day: row.get::<i32, _>("max_heals_per_day"),
            min_quarantine_samples: row.get::<i32, _>("min_quarantine_samples"),
            day_utc: row.get::<Option<NaiveDate>, _>("day_utc"),
            day_count: row.get::<i32, _>("day_count"),
            last_cycle_at: row.get::<Option<DateTime<Utc>>, _>("last_cycle_at"),
            last_action: row.get::<Option<String>, _>("last_action"),
        }),
        Ok(None) => Ok(EtchAutoHealStoredState::default()),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42703") => {
            // Undefined column during rolling upgrade before migration 417 finishes.
            Ok(EtchAutoHealStoredState::default())
        }
        Err(err) => Err(ApiError::DatabaseError(err.to_string())),
    }
}

/// Record the outcome of an auto-heal scan cycle in PostgreSQL so `nano-api` and `nano-jobs`
/// always report consistent telemetry across restarts and HA replicas.
fn truncate_etch_action(action: Option<&str>) -> Option<String> {
    action.map(|s| {
        let trimmed = s.trim();
        if trimmed.len() > 240 {
            let mut end = 240;
            while !trimmed.is_char_boundary(end) {
                end -= 1;
            }
            trimmed[..end].to_string()
        } else {
            trimmed.to_string()
        }
    })
}

/// Read the authoritative current UTC calendar date from PostgreSQL (`NEW-P2-02`).
pub async fn load_pg_utc_date(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar::<_, NaiveDate>("SELECT (NOW() AT TIME ZONE 'UTC')::date")
        .fetch_one(pool)
        .await
        .unwrap_or_else(|_| chrono::Utc::now().date_naive())
}

/// Update ONLY end-of-cycle telemetry (`etch_auto_heal_last_cycle_at`, `etch_auto_heal_last_action`)
/// WITHOUT touching the daily billing columns (`etch_auto_heal_day_utc`, `etch_auto_heal_day_count`)
/// so a delayed prior-day cycle finishing after midnight can NEVER erase or reset a newer day's
/// daily charges (`NEW-P2-02`).
pub async fn record_etch_auto_heal_cycle_telemetry(
    pool: &PgPool,
    last_action: Option<&str>,
) -> Result<(), ApiError> {
    let truncated_action = truncate_etch_action(last_action);
    let res = sqlx::query(
        r#"
        INSERT INTO system_settings (
            id,
            etch_auto_heal_last_cycle_at,
            etch_auto_heal_last_action,
            updated_at
        )
        VALUES ('default', NOW(), $1, NOW())
        ON CONFLICT (id) DO UPDATE SET
            etch_auto_heal_last_cycle_at = NOW(),
            etch_auto_heal_last_action = COALESCE(
                EXCLUDED.etch_auto_heal_last_action,
                system_settings.etch_auto_heal_last_action
            ),
            updated_at = NOW()
        "#,
    )
    .bind(truncated_action.as_deref())
    .execute(pool)
    .await;

    match res {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42703") => Ok(()),
        Err(err) => Err(ApiError::DatabaseError(err.to_string())),
    }
}

/// Record cycle telemetry (and optional positive delta) in `system_settings`.
///
/// NEW-P2-02: Zero-delta telemetry updates NEVER touch `etch_auto_heal_day_utc` or
/// `etch_auto_heal_day_count`, and positive-delta updates NEVER move `etch_auto_heal_day_utc`
/// backwards or overwrite a newer day's count.
pub async fn record_etch_auto_heal_cycle(
    pool: &PgPool,
    today_utc: NaiveDate,
    heals_delta: i32,
    last_action: Option<&str>,
) -> Result<(), ApiError> {
    let delta = heals_delta.max(0);
    if delta == 0 {
        return record_etch_auto_heal_cycle_telemetry(pool, last_action).await;
    }
    let truncated_action = truncate_etch_action(last_action);

    let res = sqlx::query(
        r#"
        INSERT INTO system_settings (
            id,
            etch_auto_heal_day_utc,
            etch_auto_heal_day_count,
            etch_auto_heal_last_cycle_at,
            etch_auto_heal_last_action,
            updated_at
        )
        VALUES ('default', $1, $2, NOW(), $3, NOW())
        ON CONFLICT (id) DO UPDATE SET
            etch_auto_heal_day_count = CASE
                WHEN system_settings.etch_auto_heal_day_utc > EXCLUDED.etch_auto_heal_day_utc
                    THEN system_settings.etch_auto_heal_day_count
                WHEN system_settings.etch_auto_heal_day_utc = EXCLUDED.etch_auto_heal_day_utc
                    THEN COALESCE(system_settings.etch_auto_heal_day_count, 0) + EXCLUDED.etch_auto_heal_day_count
                ELSE EXCLUDED.etch_auto_heal_day_count
            END,
            etch_auto_heal_day_utc = GREATEST(
                COALESCE(system_settings.etch_auto_heal_day_utc, EXCLUDED.etch_auto_heal_day_utc),
                EXCLUDED.etch_auto_heal_day_utc
            ),
            etch_auto_heal_last_cycle_at = NOW(),
            etch_auto_heal_last_action = COALESCE(EXCLUDED.etch_auto_heal_last_action, system_settings.etch_auto_heal_last_action),
            updated_at = NOW()
        "#,
    )
    .bind(today_utc)
    .bind(delta)
    .bind(truncated_action.as_deref())
    .execute(pool)
    .await;

    match res {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42703") => Ok(()),
        Err(err) => Err(ApiError::DatabaseError(err.to_string())),
    }
}

/// Atomically reserve 1 daily auto-heal attempt slot in `system_settings` BEFORE dispatching
/// synthesis or drift repair (`P2-06`, `NEW-P2-02`).
///
/// Computes the authoritative billing date from PostgreSQL's `(NOW() AT TIME ZONE 'UTC')::date`
/// AT EACH atomic reservation (never trusting a stale cycle-start timestamp across UTC midnight),
/// and never rolls `etch_auto_heal_day_utc` backwards.
pub async fn try_reserve_etch_auto_heal_attempt(
    pool: &PgPool,
    max_heals_per_day: i32,
    action_hint: Option<&str>,
) -> Result<bool, ApiError> {
    let cap = max_heals_per_day.max(1);
    let truncated_action = truncate_etch_action(action_hint);

    // Ensure singleton row exists without touching counters if already present.
    let init_res = sqlx::query(
        r#"
        INSERT INTO system_settings (
            id,
            etch_auto_heal_day_utc,
            etch_auto_heal_day_count,
            updated_at
        )
        VALUES ('default', (NOW() AT TIME ZONE 'UTC')::date, 0, NOW())
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .execute(pool)
    .await;
    match init_res {
        Ok(_) => {}
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42703") => {
            return Ok(true);
        }
        Err(err) => return Err(ApiError::DatabaseError(err.to_string())),
    }

    let res = sqlx::query_scalar::<_, i32>(
        r#"
        WITH utc_today AS (
            SELECT (NOW() AT TIME ZONE 'UTC')::date AS d
        )
        UPDATE system_settings
        SET
            etch_auto_heal_day_count = CASE
                WHEN etch_auto_heal_day_utc = (SELECT d FROM utc_today)
                    THEN COALESCE(etch_auto_heal_day_count, 0) + 1
                ELSE 1
            END,
            etch_auto_heal_day_utc = (SELECT d FROM utc_today),
            etch_auto_heal_last_cycle_at = NOW(),
            etch_auto_heal_last_action = COALESCE($2, etch_auto_heal_last_action),
            updated_at = NOW()
        WHERE id = 'default'
          AND (
              etch_auto_heal_day_utc IS NULL
              OR etch_auto_heal_day_utc < (SELECT d FROM utc_today)
              OR (
                  etch_auto_heal_day_utc = (SELECT d FROM utc_today)
                  AND COALESCE(etch_auto_heal_day_count, 0) < $1
              )
          )
        RETURNING etch_auto_heal_day_count
        "#,
    )
    .bind(cap)
    .bind(truncated_action.as_deref())
    .fetch_optional(pool)
    .await;

    match res {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42703") => Ok(true),
        Err(err) => Err(ApiError::DatabaseError(err.to_string())),
    }
}

/// Date-parameterized atomic reservation helper (used by deterministic midnight-rollover tests
/// to assert that a reservation on Day N+1 can never be rolled back by a stale Day N call).
#[cfg(test)]
pub(crate) async fn try_reserve_etch_auto_heal_attempt_for_date(
    pool: &PgPool,
    billing_date_utc: NaiveDate,
    max_heals_per_day: i32,
    action_hint: Option<&str>,
) -> Result<bool, ApiError> {
    let cap = max_heals_per_day.max(1);
    let truncated_action = truncate_etch_action(action_hint);
    sqlx::query(
        r#"
        INSERT INTO system_settings (
            id,
            etch_auto_heal_day_utc,
            etch_auto_heal_day_count,
            updated_at
        )
        VALUES ('default', $1, 0, NOW())
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(billing_date_utc)
    .execute(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let res = sqlx::query_scalar::<_, i32>(
        r#"
        UPDATE system_settings
        SET
            etch_auto_heal_day_count = CASE
                WHEN etch_auto_heal_day_utc = $1
                    THEN COALESCE(etch_auto_heal_day_count, 0) + 1
                ELSE 1
            END,
            etch_auto_heal_day_utc = $1,
            etch_auto_heal_last_cycle_at = NOW(),
            etch_auto_heal_last_action = COALESCE($3, etch_auto_heal_last_action),
            updated_at = NOW()
        WHERE id = 'default'
          AND (
              etch_auto_heal_day_utc IS NULL
              OR etch_auto_heal_day_utc < $1
              OR (
                  etch_auto_heal_day_utc = $1
                  AND COALESCE(etch_auto_heal_day_count, 0) < $2
              )
          )
        RETURNING etch_auto_heal_day_count
        "#,
    )
    .bind(billing_date_utc)
    .bind(cap)
    .bind(truncated_action.as_deref())
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    Ok(res.is_some())
}

pub fn validate_etch_auto_heal_update(
    req: &UpdateEtchAutoHealSettingsRequest,
) -> Result<(), ApiError> {
    if let Some(max_per_day) = req.max_heals_per_day {
        if !(MIN_ETCH_AUTO_HEAL_MAX_PER_DAY..=MAX_ETCH_AUTO_HEAL_MAX_PER_DAY)
            .contains(&max_per_day)
        {
            return Err(ApiError::ValidationError(format!(
                "max_heals_per_day must be between {MIN_ETCH_AUTO_HEAL_MAX_PER_DAY} and {MAX_ETCH_AUTO_HEAL_MAX_PER_DAY}"
            )));
        }
    }
    if let Some(min_samples) = req.min_quarantine_samples {
        if !(MIN_ETCH_AUTO_HEAL_MIN_SAMPLES..=MAX_ETCH_AUTO_HEAL_MIN_SAMPLES)
            .contains(&min_samples)
        {
            return Err(ApiError::ValidationError(format!(
                "min_quarantine_samples must be between {MIN_ETCH_AUTO_HEAL_MIN_SAMPLES} and {MAX_ETCH_AUTO_HEAL_MIN_SAMPLES}"
            )));
        }
    }
    Ok(())
}

/// Get `nano/etch` automatic parser self-healing settings.
///
/// GET /api/settings/etch-auto-heal
#[utoipa::path(
    get,
    path = "/api/settings/etch-auto-heal",
    tag = "settings",
    responses(
        (status = 200, description = "nano/etch auto-heal settings and daily telemetry", body = EtchAutoHealSettingsResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_etch_auto_heal_settings(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<EtchAutoHealSettingsResponse>, ApiError> {
    if !auth.has_permission(permissions::SETTINGS_VIEW)
        && !auth.has_permission(permissions::SETTINGS_SYSTEM)
        && !auth.has_permission(permissions::PARSERS_VIEW)
    {
        return Err(ApiError::Forbidden(
            "Missing required permission: settings:view, settings:system, or parsers:view"
                .to_string(),
        ));
    }

    let stored = load_etch_auto_heal_state(&state.pool).await?;
    Ok(Json(stored.into_response_with_env(
        env_auto_heal_override(),
        Utc::now().date_naive(),
    )))
}

/// Update `nano/etch` automatic parser self-healing settings.
///
/// PUT /api/settings/etch-auto-heal
#[utoipa::path(
    put,
    path = "/api/settings/etch-auto-heal",
    tag = "settings",
    request_body = UpdateEtchAutoHealSettingsRequest,
    responses(
        (status = 200, description = "Updated nano/etch auto-heal settings", body = EtchAutoHealSettingsResponse),
        (status = 400, description = "Validation error", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_etch_auto_heal_settings(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<UpdateEtchAutoHealSettingsRequest>,
) -> Result<Json<EtchAutoHealSettingsResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    validate_etch_auto_heal_update(&req)?;

    let before = load_etch_auto_heal_state(&state.pool).await?;
    let next_enabled = req.enabled.unwrap_or(before.enabled);
    let next_use_ai = req.use_ai_provider.unwrap_or(before.use_ai_provider);
    let next_max_per_day = req.max_heals_per_day.unwrap_or(before.max_heals_per_day);
    let next_min_samples = req
        .min_quarantine_samples
        .unwrap_or(before.min_quarantine_samples);

    sqlx::query(
        r#"
        INSERT INTO system_settings (
            id,
            etch_auto_heal_enabled,
            etch_auto_heal_use_ai,
            etch_auto_heal_max_per_day,
            etch_auto_heal_min_samples,
            updated_at
        )
        VALUES ('default', $1, $2, $3, $4, NOW())
        ON CONFLICT (id) DO UPDATE SET
            etch_auto_heal_enabled = EXCLUDED.etch_auto_heal_enabled,
            etch_auto_heal_use_ai = EXCLUDED.etch_auto_heal_use_ai,
            etch_auto_heal_max_per_day = EXCLUDED.etch_auto_heal_max_per_day,
            etch_auto_heal_min_samples = EXCLUDED.etch_auto_heal_min_samples,
            updated_at = NOW()
        "#,
    )
    .bind(next_enabled)
    .bind(next_use_ai)
    .bind(next_max_per_day)
    .bind(next_min_samples)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let after = load_etch_auto_heal_state(&state.pool).await?;
    let before_snap = EtchAutoHealAuditSnapshot::from(&before);
    let after_snap = EtchAutoHealAuditSnapshot::from(&after);

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, ETCH_AUTO_HEAL_SETTINGS_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("etch_auto_heal".to_string()))
            .client_context(&client)
            .details(nanosiem_core::audit::changes::changes_between(
                &before_snap,
                &after_snap,
            ))
            .build(),
    );

    Ok(Json(after.into_response_with_env(
        env_auto_heal_override(),
        Utc::now().date_naive(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_enabled_offline_mode() {
        let state = EtchAutoHealStoredState::default();
        assert!(state.enabled, "etch auto-heal must be ON by default");
        assert!(
            !state.use_ai_provider,
            "background auto-heal must default to $0 offline deterministic synthesis"
        );
        let today = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let resp = state.into_response_with_env(None, today);
        assert!(resp.enabled);
        assert!(resp.effective_enabled);
        assert_eq!(resp.env_override, None);
        assert_eq!(resp.max_heals_per_day, 20);
        assert_eq!(resp.min_quarantine_samples, 10);
        assert_eq!(resp.heals_today, 0);
    }

    #[test]
    fn env_false_locks_off_while_db_false_stays_off() {
        assert_eq!(
            resolve_effective_enabled(true, Some(false)),
            (false, Some("disabled_by_env".to_string()))
        );
        assert_eq!(
            resolve_effective_enabled(false, Some(true)),
            (false, None),
            "Settings toggle disabling auto-heal must not be forced back on by env=true"
        );
        assert_eq!(resolve_effective_enabled(true, None), (true, None));
        assert_eq!(resolve_effective_enabled(false, None), (false, None));
    }

    #[test]
    fn daily_counter_resets_across_utc_midnight() {
        let yesterday = NaiveDate::from_ymd_opt(2026, 12, 3).unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let state = EtchAutoHealStoredState {
            day_utc: Some(yesterday),
            day_count: 17,
            ..Default::default()
        };
        assert_eq!(state.heals_today_for(yesterday), 17);
        assert_eq!(state.heals_today_for(today), 0);
    }

    #[test]
    fn validation_rejects_out_of_range_bounds() {
        assert!(validate_etch_auto_heal_update(&UpdateEtchAutoHealSettingsRequest {
            max_heals_per_day: Some(0),
            ..Default::default()
        })
        .is_err());
        assert!(validate_etch_auto_heal_update(&UpdateEtchAutoHealSettingsRequest {
            max_heals_per_day: Some(201),
            ..Default::default()
        })
        .is_err());
        assert!(validate_etch_auto_heal_update(&UpdateEtchAutoHealSettingsRequest {
            min_quarantine_samples: Some(0),
            ..Default::default()
        })
        .is_err());
        assert!(validate_etch_auto_heal_update(&UpdateEtchAutoHealSettingsRequest {
            min_quarantine_samples: Some(10_001),
            ..Default::default()
        })
        .is_err());
        assert!(validate_etch_auto_heal_update(&UpdateEtchAutoHealSettingsRequest {
            enabled: Some(false),
            use_ai_provider: Some(true),
            max_heals_per_day: Some(25),
            min_quarantine_samples: Some(15),
        })
        .is_ok());
    }

    #[tokio::test]
    async fn astra_r2_new_p2_02_midnight_rollover_delayed_cycle_never_erases_today_charges() {
        let Ok(pg_url) = std::env::var("ASTRA_R2_PG_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&pg_url)
            .await
            .expect("connect ASTRA_R2_PG_URL");
        // Ensure clean repeatable starting state regardless of prior test runs.
        sqlx::query(
            "UPDATE system_settings \
             SET etch_auto_heal_day_utc = NULL, etch_auto_heal_day_count = 0 \
             WHERE id = 'default'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let day1 = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let day2 = NaiveDate::from_ymd_opt(2026, 12, 11).unwrap();

        // 1. Seed Day 2 reservation (1 attempt used on Day 2).
        let reserved_day2 = try_reserve_etch_auto_heal_attempt_for_date(&pool, day2, 20, Some("day2_attempt"))
            .await
            .expect("reserve day2");
        assert!(reserved_day2, "day2 reservation must succeed");

        // 2. A delayed Day 1 cycle finishes AFTER midnight and writes telemetry ONLY -> Day 2
        //    billing date and count MUST remain untouched!
        record_etch_auto_heal_cycle_telemetry(&pool, Some("delayed day1 summary"))
            .await
            .expect("telemetry update");
        let after_tel = load_etch_auto_heal_state(&pool).await.unwrap();
        assert_eq!(after_tel.day_utc, Some(day2));
        assert_eq!(after_tel.day_count, 1);
        assert_eq!(after_tel.last_action.as_deref(), Some("delayed day1 summary"));

        // 3. Even a legacy `record_etch_auto_heal_cycle` call passing Day 1 + count=0 MUST NEVER
        //    roll `day_utc` backwards from Day 2 to Day 1 or reset Day 2's charges to 0!
        record_etch_auto_heal_cycle(&pool, day1, 0, Some("legacy delayed day1 summary"))
            .await
            .expect("legacy cycle update");
        let after_legacy = load_etch_auto_heal_state(&pool).await.unwrap();
        assert_eq!(
            after_legacy.day_utc,
            Some(day2),
            "NEW-P2-02: delayed prior-day cycle must never roll etch_auto_heal_day_utc backwards"
        );
        assert_eq!(
            after_legacy.day_count, 1,
            "NEW-P2-02: delayed prior-day cycle must never zero today's daily charges"
        );

        // 4. Stale Day 1 reservation after Day 2 has already started MUST be rejected (`false`)!
        let stale_day1 = try_reserve_etch_auto_heal_attempt_for_date(&pool, day1, 20, Some("stale_day1"))
            .await
            .expect("stale day1 attempt query");
        assert!(
            !stale_day1,
            "NEW-P2-02: stale prior-day reservation must not overwrite or decrement Day 2 counter"
        );
        let after_stale = load_etch_auto_heal_state(&pool).await.unwrap();
        assert_eq!(after_stale.day_utc, Some(day2));
        assert_eq!(after_stale.day_count, 1);

        // 5. Verify live PG UTC-date atomic reservation (`try_reserve_etch_auto_heal_attempt`)
        //    computes `(NOW() AT TIME ZONE 'UTC')::date` inside PostgreSQL!
        let pg_today = load_pg_utc_date(&pool).await;
        // Reset row to an older date so `try_reserve_etch_auto_heal_attempt` rolls cleanly to pg_today.
        sqlx::query(
            "UPDATE system_settings SET etch_auto_heal_day_utc = $1 WHERE id = 'default'",
        )
        .bind(day1)
        .execute(&pool)
        .await
        .unwrap();
        let live_reserved = try_reserve_etch_auto_heal_attempt(&pool, 20, Some("live_attempt"))
            .await
            .expect("live PG UTC reservation");
        assert!(live_reserved, "must reserve slot");
        let after_live = load_etch_auto_heal_state(&pool).await.unwrap();
        assert_eq!(after_live.day_utc, Some(pg_today));
        assert_eq!(after_live.day_count, 1);
    }
}
