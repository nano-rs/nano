// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization tier and usage handlers

use axum::{extract::State, Extension, Json};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

// ============================================================================
// Request/Response Types
// ============================================================================

/// Response for tier status (limits + current usage + proactive warnings)
#[derive(Debug, Serialize, ToSchema)]
pub struct TierStatusResponse {
    pub limits: nanosiem_core::TierLimits,
    pub usage: TierUsageResponse,
    /// AI usage for the current billing period
    pub ai_usage: nanosiem_core::AiUsage,
    /// Proactive warnings when resources are at 80%+ of tier limits
    pub warnings: Vec<nanosiem_core::TierWarning>,
}

/// Current usage counts
#[derive(Debug, Serialize, ToSchema)]
pub struct TierUsageResponse {
    pub data_sources: u32,
    pub detection_rules: u32,
    pub team_members: u32,
    pub today: nanosiem_core::DailyUsage,
}

/// Request to update the v2 entitlement identity. `tier` is accepted only for
/// pre-v2 clients and normalizes to licensed plus historical capacity.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetTierRequest {
    /// Compatibility tier name: hobby, startup, growth, team, starter, pro,
    /// enterprise, unrestricted, open, or licensed.
    #[serde(default)]
    pub tier: Option<String>,
    /// Product edition. It must match the running open/enterprise build.
    #[serde(default)]
    pub edition: Option<nanosiem_core::EntitlementEdition>,
    /// Deployment operator. It may be echoed by clients but is controlled by
    /// provisioning or a signed license and cannot be changed here.
    #[serde(default)]
    pub operator: Option<nanosiem_core::EntitlementOperator>,
    /// Contracted decimal GB/day capacity. Capacity never selects features.
    #[serde(default)]
    pub capacity_gb_per_day: Option<f64>,
}

/// Query params for usage history
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct UsageRangeQuery {
    /// Start date (YYYY-MM-DD), defaults to 30 days ago
    pub from: Option<chrono::NaiveDate>,
    /// End date (YYYY-MM-DD), defaults to today
    pub to: Option<chrono::NaiveDate>,
}

/// Query params for the AI usage detail endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AiUsageQuery {
    /// Start date (YYYY-MM-DD, UTC), defaults to the first of the current month
    pub from: Option<chrono::NaiveDate>,
    /// End date (YYYY-MM-DD, UTC, inclusive), defaults to today
    pub to: Option<chrono::NaiveDate>,
    /// Max rows for the recent-call log (1–500, default 50)
    pub limit: Option<i64>,
}

/// Detailed AI usage: billed credits plus per-agent / daily / recent breakdowns
/// from the `ai_usage_events` ledger (NAN-1519).
#[derive(Debug, Serialize, ToSchema)]
pub struct AiUsageDetailResponse {
    /// Billed AI credits this month — authoritative, sourced from
    /// `ai_request_counts` (one charge per request). The ledger breakdowns below
    /// count individual LLM calls, so their summed `credits` may exceed this.
    pub credits_used: i32,
    /// Monthly credit limit (None = unlimited)
    pub credits_limit: Option<u32>,
    pub model_tier: nanosiem_core::AiModelTier,
    /// Inclusive start date the breakdowns cover (UTC)
    pub from: chrono::NaiveDate,
    /// Inclusive end date the breakdowns cover (UTC)
    pub to: chrono::NaiveDate,
    /// Per-agent rollup over [from, to]
    pub by_agent: Vec<nanosiem_core::AgentUsage>,
    /// Daily series over [from, to]
    pub daily: Vec<nanosiem_core::DailyAiUsage>,
    /// Most recent AI calls (latest first), independent of the date range
    pub recent: Vec<nanosiem_core::AiUsageEvent>,
}

// ============================================================================
// Handler Functions
// ============================================================================

/// Clamp stored entitlements to what this build can actually serve.
///
/// The row cannot grant a surface the binary does not contain. Open-core
/// builds have no OIDC/SAML handlers, so
/// reporting `sso_enabled: true` there contradicts `/api/capabilities` and the
/// 404s from `/api/settings/oidc` (NAN-3378).
pub(crate) fn clamp_to_build(mut limits: nanosiem_core::TierLimits) -> nanosiem_core::TierLimits {
    limits.entitlement.edition = if cfg!(feature = "enterprise") {
        nanosiem_core::EntitlementEdition::Licensed
    } else {
        nanosiem_core::EntitlementEdition::Open
    };
    limits.tier = if cfg!(feature = "enterprise") {
        nanosiem_core::OrganizationTier::Licensed
    } else {
        nanosiem_core::OrganizationTier::Open
    };
    limits.sso_enabled = crate::handlers::capabilities::SSO_AVAILABLE
        && limits.entitlement.edition == nanosiem_core::EntitlementEdition::Licensed;
    limits
}

fn validate_operator_provenance(
    requested: Option<nanosiem_core::EntitlementOperator>,
    current: nanosiem_core::EntitlementOperator,
) -> Result<(), ApiError> {
    if requested.is_some_and(|operator| operator != current) {
        return Err(ApiError::ValidationError(
            "operator is controlled by deployment provisioning or the signed license".into(),
        ));
    }
    Ok(())
}

/// Get current organization tier, limits, and usage
#[utoipa::path(
    get,
    path = "/api/settings/tier",
    tag = "settings",
    responses(
        (status = 200, description = "Current tier, limits and usage", body = TierStatusResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_tier_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<TierStatusResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let limits = clamp_to_build(tier_settings.get_tier_limits().await?);

    let today = chrono::Utc::now().date_naive();
    let today_usage = tier_settings.get_daily_usage(today).await?;

    // Count current resources; rules only as far as the caller may read them.
    let read_scope = auth.rule_read_scope();
    let rules = state
        .detection_service
        .list_rules()
        .await
        .map(|r| r.iter().filter(|r| read_scope.allows(&r.tags)).count() as u32)
        .unwrap_or(0);

    let data_sources = state
        .log_source_service
        .list(None)
        .await
        .map(|s| s.len() as u32)
        .unwrap_or(0);

    let team_members = state
        .user_repo
        .count_users()
        .await
        .map(|c| c as u32)
        .unwrap_or(0);

    let usage = TierUsageResponse {
        data_sources,
        detection_rules: rules,
        team_members,
        today: today_usage,
    };

    // Generate proactive warnings for resources approaching limits
    let core_usage = nanosiem_core::TierUsage {
        data_sources,
        detection_rules: rules,
        team_members,
        today: usage.today.clone(),
    };
    let warnings = nanosiem_core::generate_warnings(&limits, &core_usage);

    // AI credit usage for current month
    let credits_used = tier_settings.get_ai_credits_used().await.unwrap_or(0);
    let ai_usage = nanosiem_core::AiUsage {
        credits_used,
        credits_limit: limits.ai_credits_per_month,
        model_tier: limits.ai_model_tier,
    };

    Ok(Json(TierStatusResponse {
        limits,
        usage,
        ai_usage,
        warnings,
    }))
}

/// Update entitlement capacity or accept a legacy tier input. Operator is
/// read-only provenance controlled by provisioning or the signed license.
#[utoipa::path(
    put,
    path = "/api/settings/tier",
    tag = "settings",
    request_body = SetTierRequest,
    responses(
        (status = 200, description = "Updated tier limits", body = nanosiem_core::TierLimits),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 422, description = "Invalid tier or capacity", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn set_tier(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<SetTierRequest>,
) -> Result<Json<nanosiem_core::TierLimits>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let current = tier_settings.get_tier_limits().await?;
    let mut entitlement = current.entitlement;
    let build_edition = if cfg!(feature = "enterprise") {
        nanosiem_core::EntitlementEdition::Licensed
    } else {
        nanosiem_core::EntitlementEdition::Open
    };
    if let Some(tier_name) = req.tier.as_deref() {
        let tier: nanosiem_core::OrganizationTier = tier_name
            .parse()
            .map_err(|e: nanosiem_core::TierError| ApiError::ValidationError(e.to_string()))?;
        entitlement = nanosiem_core::Entitlement::from_legacy_tier(tier, entitlement.operator);
        entitlement.edition = build_edition;
        if entitlement.capacity_gb_per_day.is_none() {
            entitlement.capacity_gb_per_day = current.entitlement.capacity_gb_per_day;
        }
    }
    if let Some(edition) = req.edition {
        entitlement.edition = edition;
    }
    validate_operator_provenance(req.operator, current.entitlement.operator)?;
    if let Some(capacity) = req.capacity_gb_per_day {
        entitlement.capacity_gb_per_day = Some(capacity);
    }
    if entitlement.edition != build_edition {
        return Err(ApiError::ValidationError(format!(
            "edition must match this {} build",
            build_edition
        )));
    }
    let limits = clamp_to_build(tier_settings.set_entitlement(entitlement).await?);

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, nanosiem_core::audit::TIER_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("tier".to_string()))
            .details(serde_json::json!({
                "legacy_tier": req.tier,
                "entitlement": limits.entitlement,
            }))
            .client_context(&client)
            .build(),
    );

    tracing::info!(
        edition = %limits.entitlement.edition,
        operator = %limits.entitlement.operator,
        capacity_gb_per_day = ?limits.entitlement.capacity_gb_per_day,
        user_id = %auth.user_id(),
        "Entitlement updated"
    );

    Ok(Json(limits))
}

/// Update specific tier limit overrides
#[utoipa::path(
    put,
    path = "/api/settings/tier/limits",
    tag = "settings",
    request_body = nanosiem_core::UpdateTierLimits,
    responses(
        (status = 200, description = "Updated tier limits", body = nanosiem_core::TierLimits),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_tier_limits(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<nanosiem_core::UpdateTierLimits>,
) -> Result<Json<nanosiem_core::TierLimits>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let limits = clamp_to_build(tier_settings.update_limits(req).await?);

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Settings,
            nanosiem_core::audit::TIER_LIMITS_UPDATED,
        )
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("settings", None, Some("tier_limits".to_string()))
        .client_context(&client)
        .build(),
    );

    Ok(Json(limits))
}

/// Get daily usage history
#[utoipa::path(
    get,
    path = "/api/settings/tier/usage",
    tag = "settings",
    params(UsageRangeQuery),
    responses(
        (status = 200, description = "Daily usage history", body = Vec<nanosiem_core::DailyUsage>),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_usage_history(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    axum::extract::Query(query): axum::extract::Query<UsageRangeQuery>,
) -> Result<Json<Vec<nanosiem_core::DailyUsage>>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let today = chrono::Utc::now().date_naive();
    let from = query
        .from
        .unwrap_or_else(|| today - chrono::Duration::days(30));
    let to = query.to.unwrap_or(today);

    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let usage = tier_settings.get_usage_range(from, to).await?;

    Ok(Json(usage))
}

/// Get detailed AI usage: billed credits + per-agent, daily, and recent-call
/// breakdowns from the AI usage ledger (NAN-1519).
#[utoipa::path(
    get,
    path = "/api/settings/ai-usage",
    tag = "settings",
    params(AiUsageQuery),
    responses(
        (status = 200, description = "AI usage detail", body = AiUsageDetailResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_ai_usage_detail(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    axum::extract::Query(query): axum::extract::Query<AiUsageQuery>,
) -> Result<Json<AiUsageDetailResponse>, ApiError> {
    use chrono::Datelike;

    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let today = chrono::Utc::now().date_naive();
    let first_of_month = today.with_day(1).unwrap_or(today);
    let from = query.from.unwrap_or(first_of_month);
    let to = query.to.unwrap_or(today);
    if from > to {
        return Err(ApiError::BadRequest(
            "`from` must be on or before `to`".to_string(),
        ));
    }
    let limit = query.limit.unwrap_or(50);

    // Convert the inclusive [from, to] date range to a half-open UTC timestamp
    // range [from 00:00, (to+1) 00:00) so the `to` day is fully covered.
    // `checked_add_days` guards against overflow on extreme user-supplied dates
    // (a bare `+ Duration::days(1)` would panic at chrono's max date).
    let from_ts = from.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
    let to_excl = to
        .checked_add_days(chrono::Days::new(1))
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|dt| dt.and_utc())
        .ok_or_else(|| ApiError::BadRequest("`to` date is out of range".to_string()))?;

    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let limits = tier_settings.get_tier_limits().await?;
    // Headline billed-credit figure degrades to 0 rather than failing the whole
    // request — the ledger breakdowns below are the primary payload here.
    let credits_used = tier_settings.get_ai_credits_used().await.unwrap_or(0);
    let by_agent = tier_settings
        .get_ai_usage_by_agent(from_ts, to_excl)
        .await?;
    let daily = tier_settings.get_ai_usage_daily(from_ts, to_excl).await?;
    let recent = tier_settings.get_recent_ai_events(limit).await?;

    Ok(Json(AiUsageDetailResponse {
        credits_used,
        credits_limit: limits.ai_credits_per_month,
        model_tier: limits.ai_model_tier,
        from,
        to,
        by_agent,
        daily,
        recent,
    }))
}

#[cfg(test)]
#[path = "tier_tests.rs"]
mod tests;
