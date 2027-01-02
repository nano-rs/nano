// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-Tenant Near-Real-Time (NRT) Entity Fusion & Autonomous Wake Settings (`NAN-6533`).
//!
//! Open-core (`AGPL-3.0-or-later`) so `EntityFusionWorker` can read per-tenant
//! `fusion_mode` (`active` default at GA, `shadow`, `off`) across all editions
//! and tiers, while enterprise REST APIs & AI wake orchestrators share the exact
//! same strongly-typed settings model and validation bounds.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::types::FusionMode;

/// Default daily NRT AI spend cap in USD cents (`$20.00/day`).
pub const DEFAULT_NRT_AI_DAILY_BUDGET_CENTS: i32 = 2_000;
/// Maximum configurable daily NRT AI spend cap in USD cents (`$500.00/day`).
pub const MAX_NRT_AI_DAILY_BUDGET_CENTS: i32 = 50_000;

/// Default daily Tier-1 Decision AI Gate calls cap (`1,500/day`).
pub const DEFAULT_MAX_GATE_CALLS_PER_DAY: i32 = 1_500;
/// Upper bound on daily Tier-1 Decision AI Gate calls cap.
pub const MAX_GATE_CALLS_PER_DAY_CEILING: i32 = 50_000;

/// Default daily Tier-2 Entity-Scoped Wakes cap (`200/day`).
pub const DEFAULT_MAX_WAKES_PER_DAY: i32 = 200;
/// Upper bound on daily Tier-2 Entity-Scoped Wakes cap.
pub const MAX_WAKES_PER_DAY_CEILING: i32 = 5_000;

/// Default rolling 24h loop-guard wake cap per `(tenant, scope, entity)` (`3`).
pub const DEFAULT_MAX_WAKES_PER_ENTITY_24H: i32 = 3;
/// Upper bound on per-entity 24h loop guard.
pub const MAX_WAKES_PER_ENTITY_24H_CEILING: i32 = 50;

/// Default percentage of the daily AI cap reserved strictly for critical /
/// high-diversity chains (`25%` => non-critical stops at `75%`).
pub const DEFAULT_CRITICAL_RESERVE_PCT: i16 = 25;
/// Upper bound on critical reserve percentage (`50%`).
pub const MAX_CRITICAL_RESERVE_PCT: i16 = 50;

/// Default deterministic blind human audit sample percentage for Gate `hold`/`drop`
/// decisions (`5%`).
pub const DEFAULT_NRT_BLIND_AUDIT_SAMPLE_PCT: i16 = 5;
/// Upper bound on blind audit sample percentage (`25%`).
pub const MAX_NRT_BLIND_AUDIT_SAMPLE_PCT: i16 = 25;

/// Default short TTL cache duration (seconds) for per-tenant `fusion_mode` lookups
/// inside [`super::EntityFusionWorker`].
pub const DEFAULT_MODE_CACHE_TTL_SECS: u64 = 15;

/// Persisted per-tenant Near-Real-Time Entity Fusion & AI Wake settings
/// (`nrt_fusion_settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NrtFusionSettings {
    pub tenant_id: String,
    /// Deterministic zero-LLM cross-family entity fusion mode (`active` default at GA).
    pub fusion_mode: FusionMode,
    /// Whether bounded NRT AI micro-investigations (Tier-1 Gate + Tier-2 Scoped Wake)
    /// are enabled when an AI provider is configured. Deterministic NRT alerts NEVER
    /// block on this flag and keep running at `$0`.
    pub nrt_ai_enabled: bool,
    /// Daily NRT AI spend cap in USD cents (`2000` = `$20.00/day`, `0..=50000`).
    pub nrt_ai_daily_budget_cents: i32,
    /// Maximum Tier-1 Decision AI Gate calls per UTC day (`1500` default).
    pub max_gate_calls_per_day: i32,
    /// Maximum Tier-2 Entity-Scoped Wakes per UTC day (`200` default).
    pub max_wakes_per_day: i32,
    /// Rolling 24-hour wake loop-guard limit per `(tenant, scope, entity)` (`3` default).
    pub max_wakes_per_entity_24h: i32,
    /// Percentage of the daily AI cap reserved strictly for critical / high-diversity
    /// chains (`25` default; non-critical stops at `100 - critical_reserve_pct`).
    pub critical_reserve_pct: i16,
    /// Percentage (`0..=25`, default `5`) of Gate `hold`/`drop` decisions sampled
    /// deterministically into the blind human audit queue.
    pub blind_audit_sample_pct: i16,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for NrtFusionSettings {
    fn default() -> Self {
        Self::default_for_tenant("default")
    }
}

impl NrtFusionSettings {
    pub fn default_for_tenant(tenant_id: impl AsRef<str>) -> Self {
        let tenant = tenant_id.as_ref().trim();
        Self {
            tenant_id: if tenant.is_empty() {
                "default".to_string()
            } else {
                tenant.to_string()
            },
            fusion_mode: FusionMode::Active,
            nrt_ai_enabled: true,
            nrt_ai_daily_budget_cents: DEFAULT_NRT_AI_DAILY_BUDGET_CENTS,
            max_gate_calls_per_day: DEFAULT_MAX_GATE_CALLS_PER_DAY,
            max_wakes_per_day: DEFAULT_MAX_WAKES_PER_DAY,
            max_wakes_per_entity_24h: DEFAULT_MAX_WAKES_PER_ENTITY_24H,
            critical_reserve_pct: DEFAULT_CRITICAL_RESERVE_PCT,
            blind_audit_sample_pct: DEFAULT_NRT_BLIND_AUDIT_SAMPLE_PCT,
            updated_at: None,
        }
    }

    /// Daily AI spend cap expressed in USD (`cents / 100.0`).
    pub fn nrt_ai_daily_budget_usd(&self) -> f64 {
        f64::from(self.nrt_ai_daily_budget_cents.max(0)) / 100.0
    }

    /// Daily AI spend cap expressed in microdollars (`cents * 10_000`).
    pub fn nrt_ai_daily_budget_microdollars(&self) -> i64 {
        i64::from(self.nrt_ai_daily_budget_cents.max(0)) * 10_000
    }
}

/// Partial update payload validated before persisting to `nrt_fusion_settings`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateNrtFusionSettingsRequest {
    #[serde(default)]
    pub fusion_mode: Option<FusionMode>,
    #[serde(default)]
    pub nrt_ai_enabled: Option<bool>,
    /// Daily NRT AI spend cap in USD (`0.0..=500.0`, rounded to nearest cent).
    /// Mutually harmonized with `nrt_ai_daily_budget_cents` if provided.
    #[serde(default)]
    pub nrt_ai_daily_budget_usd: Option<f64>,
    /// Optional exact daily NRT AI spend cap in USD cents (`0..=50000`).
    #[serde(default)]
    pub nrt_ai_daily_budget_cents: Option<i32>,
    #[serde(default)]
    pub max_gate_calls_per_day: Option<i32>,
    #[serde(default)]
    pub max_wakes_per_day: Option<i32>,
    #[serde(default)]
    pub max_wakes_per_entity_24h: Option<i32>,
    #[serde(default)]
    pub critical_reserve_pct: Option<i16>,
    #[serde(default)]
    pub blind_audit_sample_pct: Option<i16>,
}

impl UpdateNrtFusionSettingsRequest {
    pub fn is_empty(&self) -> bool {
        self.fusion_mode.is_none()
            && self.nrt_ai_enabled.is_none()
            && self.nrt_ai_daily_budget_usd.is_none()
            && self.nrt_ai_daily_budget_cents.is_none()
            && self.max_gate_calls_per_day.is_none()
            && self.max_wakes_per_day.is_none()
            && self.max_wakes_per_entity_24h.is_none()
            && self.critical_reserve_pct.is_none()
            && self.blind_audit_sample_pct.is_none()
    }
}

/// Apply and strictly validate a partial update onto `current`.
pub fn apply_nrt_settings_update(
    current: &NrtFusionSettings,
    req: &UpdateNrtFusionSettingsRequest,
) -> Result<NrtFusionSettings, String> {
    if req.is_empty() {
        return Err("nothing to update: provide at least one NRT hunting setting".to_string());
    }
    let mut next = current.clone();

    if let Some(mode) = req.fusion_mode {
        next.fusion_mode = mode;
    }
    if let Some(enabled) = req.nrt_ai_enabled {
        next.nrt_ai_enabled = enabled;
    }

    match (req.nrt_ai_daily_budget_usd, req.nrt_ai_daily_budget_cents) {
        (Some(usd), Some(cents)) => {
            if !usd.is_finite() || usd < 0.0 || usd > 500.0 {
                return Err("nrt_ai_daily_budget_usd must be between $0.00 and $500.00".to_string());
            }
            let derived = (usd * 100.0).round() as i32;
            if derived != cents {
                return Err(
                    "nrt_ai_daily_budget_usd and nrt_ai_daily_budget_cents disagree".to_string(),
                );
            }
            if !(0..=MAX_NRT_AI_DAILY_BUDGET_CENTS).contains(&cents) {
                return Err(format!(
                    "nrt_ai_daily_budget_cents must be between 0 and {MAX_NRT_AI_DAILY_BUDGET_CENTS}"
                ));
            }
            next.nrt_ai_daily_budget_cents = cents;
        }
        (Some(usd), None) => {
            if !usd.is_finite() || usd < 0.0 || usd > 500.0 {
                return Err("nrt_ai_daily_budget_usd must be between $0.00 and $500.00".to_string());
            }
            let cents = (usd * 100.0).round() as i32;
            if !(0..=MAX_NRT_AI_DAILY_BUDGET_CENTS).contains(&cents) {
                return Err("nrt_ai_daily_budget_usd must be between $0.00 and $500.00".to_string());
            }
            next.nrt_ai_daily_budget_cents = cents;
        }
        (None, Some(cents)) => {
            if !(0..=MAX_NRT_AI_DAILY_BUDGET_CENTS).contains(&cents) {
                return Err(format!(
                    "nrt_ai_daily_budget_cents must be between 0 and {MAX_NRT_AI_DAILY_BUDGET_CENTS}"
                ));
            }
            next.nrt_ai_daily_budget_cents = cents;
        }
        (None, None) => {}
    }

    if let Some(gate_cap) = req.max_gate_calls_per_day {
        if !(0..=MAX_GATE_CALLS_PER_DAY_CEILING).contains(&gate_cap) {
            return Err(format!(
                "max_gate_calls_per_day must be between 0 and {MAX_GATE_CALLS_PER_DAY_CEILING}"
            ));
        }
        next.max_gate_calls_per_day = gate_cap;
    }

    if let Some(wake_cap) = req.max_wakes_per_day {
        if !(0..=MAX_WAKES_PER_DAY_CEILING).contains(&wake_cap) {
            return Err(format!(
                "max_wakes_per_day must be between 0 and {MAX_WAKES_PER_DAY_CEILING}"
            ));
        }
        next.max_wakes_per_day = wake_cap;
    }

    if let Some(entity_cap) = req.max_wakes_per_entity_24h {
        if !(0..=MAX_WAKES_PER_ENTITY_24H_CEILING).contains(&entity_cap) {
            return Err(format!(
                "max_wakes_per_entity_24h must be between 0 and {MAX_WAKES_PER_ENTITY_24H_CEILING}"
            ));
        }
        next.max_wakes_per_entity_24h = entity_cap;
    }

    if let Some(reserve_pct) = req.critical_reserve_pct {
        if !(0..=MAX_CRITICAL_RESERVE_PCT).contains(&reserve_pct) {
            return Err(format!(
                "critical_reserve_pct must be between 0 and {MAX_CRITICAL_RESERVE_PCT}"
            ));
        }
        next.critical_reserve_pct = reserve_pct;
    }

    if let Some(sample_pct) = req.blind_audit_sample_pct {
        if !(0..=MAX_NRT_BLIND_AUDIT_SAMPLE_PCT).contains(&sample_pct) {
            return Err(format!(
                "blind_audit_sample_pct must be between 0 and {MAX_NRT_BLIND_AUDIT_SAMPLE_PCT}"
            ));
        }
        next.blind_audit_sample_pct = sample_pct;
    }

    Ok(next)
}

/// Deterministic zero-LLM daily counters computed strictly from open-core tables.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NrtDeterministicDailyStats {
    pub deterministic_alerts_today: i64,
    pub shadow_would_alerts_today: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_dan_confirmed_ga_product_defaults() {
        let s = NrtFusionSettings::default();
        assert_eq!(s.fusion_mode, FusionMode::Active);
        assert!(s.nrt_ai_enabled);
        assert_eq!(s.nrt_ai_daily_budget_cents, 2_000);
        assert!((s.nrt_ai_daily_budget_usd() - 20.0).abs() < f64::EPSILON);
        assert_eq!(s.max_gate_calls_per_day, 1_500);
        assert_eq!(s.max_wakes_per_day, 200);
        assert_eq!(s.max_wakes_per_entity_24h, 3);
        assert_eq!(s.critical_reserve_pct, 25);
        assert_eq!(s.blind_audit_sample_pct, 5);
    }

    #[test]
    fn validation_accepts_bounds_and_rejects_out_of_range() {
        let cur = NrtFusionSettings::default();

        assert!(apply_nrt_settings_update(&cur, &UpdateNrtFusionSettingsRequest::default()).is_err());

        let updated = apply_nrt_settings_update(
            &cur,
            &UpdateNrtFusionSettingsRequest {
                fusion_mode: Some(FusionMode::Shadow),
                nrt_ai_enabled: Some(false),
                nrt_ai_daily_budget_usd: Some(45.5),
                max_gate_calls_per_day: Some(2_500),
                max_wakes_per_day: Some(150),
                max_wakes_per_entity_24h: Some(5),
                critical_reserve_pct: Some(30),
                blind_audit_sample_pct: Some(10),
                ..Default::default()
            },
        )
        .expect("valid update");
        assert_eq!(updated.fusion_mode, FusionMode::Shadow);
        assert!(!updated.nrt_ai_enabled);
        assert_eq!(updated.nrt_ai_daily_budget_cents, 4_550);
        assert_eq!(updated.max_gate_calls_per_day, 2_500);
        assert_eq!(updated.max_wakes_per_day, 150);
        assert_eq!(updated.max_wakes_per_entity_24h, 5);
        assert_eq!(updated.critical_reserve_pct, 30);
        assert_eq!(updated.blind_audit_sample_pct, 10);

        // Zero budget ($0/day) is valid (deterministic NRT keeps firing at $0).
        let zero = apply_nrt_settings_update(
            &cur,
            &UpdateNrtFusionSettingsRequest {
                nrt_ai_daily_budget_usd: Some(0.0),
                ..Default::default()
            },
        )
        .expect("$0/day valid");
        assert_eq!(zero.nrt_ai_daily_budget_cents, 0);

        // Out-of-bounds rejected.
        for bad in [
            UpdateNrtFusionSettingsRequest {
                nrt_ai_daily_budget_usd: Some(-1.0),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                nrt_ai_daily_budget_usd: Some(501.0),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                nrt_ai_daily_budget_usd: Some(f64::NAN),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                nrt_ai_daily_budget_usd: Some(10.0),
                nrt_ai_daily_budget_cents: Some(2000),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                critical_reserve_pct: Some(60),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                blind_audit_sample_pct: Some(30),
                ..Default::default()
            },
            UpdateNrtFusionSettingsRequest {
                max_wakes_per_entity_24h: Some(99),
                ..Default::default()
            },
        ] {
            assert!(
                apply_nrt_settings_update(&cur, &bad).is_err(),
                "expected invalid request to fail: {bad:?}"
            );
        }
    }
}
