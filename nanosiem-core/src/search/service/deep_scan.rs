// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded deep-scan cap policy for opt-in async interactive views (NAN-6510).
//!
//! Interactive investigation views (`| asset`, `| baseline`, `| lateral`,
//! `| retro`, `| cloud`) deliberately apply tight sub-second scan/window caps
//! on synchronous requests so a wide time range or hot Multi-VM bucket never
//! starves the interactive admission pool.
//!
//! When an analyst explicitly opts in via **"Run full scan (async)"**
//! (`async_mode: true`, `deep_scan: true`), background search jobs lift those
//! interactive caps to generous, **explicitly bounded** safety ceilings.
//!
//! Security & DoS invariants:
//! 1. `deep_scan: true` NEVER activates on synchronous HTTP/SSE paths —
//!    [`deep_scan_active`] requires `is_background_job == true`.
//! 2. Every deep-scan ceiling is explicitly finite and paired with existing
//!    `ViewMemoryLedger` / background job byte budgets and execution timeouts
//!    so no single job can OOM a search pod.

/// Interactive `| asset` view window cap (6 hours).
pub const INTERACTIVE_ASSET_VIEW_HOURS: i64 = 6;
/// Deep-scan async `| asset` view window ceiling (72 hours / 3 days; 12x interactive).
pub const DEEP_ASSET_VIEW_HOURS: i64 = 72;

/// Interactive `| cloud` view window cap on ClickHouse (6 hours).
pub const INTERACTIVE_CLOUD_VIEW_HOURS: i64 = 6;
/// Deep-scan async `| cloud` view window ceiling on ClickHouse (72 hours / 3 days; 12x interactive).
pub const DEEP_CLOUD_VIEW_HOURS: i64 = 72;

/// Interactive `| baseline` current-window cap (7 days).
pub const INTERACTIVE_BASELINE_CURRENT_DAYS: i64 = 7;
/// Deep-scan async `| baseline` current-window ceiling (30 days; bounded against 90d lookback).
pub const DEEP_BASELINE_CURRENT_DAYS: i64 = 30;

/// Interactive `| baseline` per-dimension row cap on ClickHouse (`crate::baseline::NEW_TO_ENTITY_ROW_CAP`).
pub const INTERACTIVE_BASELINE_ROW_CAP: usize = crate::baseline::NEW_TO_ENTITY_ROW_CAP;
/// Deep-scan async `| baseline` per-dimension row ceiling on ClickHouse (20x interactive).
pub const DEEP_BASELINE_ROW_CAP: usize = 2_000;

/// Interactive `| lateral` per-hop event cap on ClickHouse.
pub const INTERACTIVE_LATERAL_EVENTS_PER_HOP: usize = 10_000;
/// Deep-scan async `| lateral` per-hop event ceiling on ClickHouse (10x interactive).
pub const DEEP_LATERAL_EVENTS_PER_HOP: usize = 100_000;

/// Interactive `| lateral` cumulative edge cap on ClickHouse.
pub const INTERACTIVE_LATERAL_MAX_EDGES: usize = 30_000;
/// Deep-scan async `| lateral` cumulative edge ceiling on ClickHouse (5x interactive).
pub const DEEP_LATERAL_MAX_EDGES: usize = 150_000;

/// Interactive `| retro` indicator cap on ClickHouse.
pub const INTERACTIVE_RETRO_MAX_INDICATORS: usize = 1_000;
/// Deep-scan async `| retro` indicator ceiling on ClickHouse (10x interactive).
pub const DEEP_RETRO_MAX_INDICATORS: usize = 10_000;

// ── NanoStore (`nano_ocsf`) bounded deep-scan ceilings ──────────────────────

/// Deep-scan async `| asset` event & facet scan ceiling on NanoStore (20x Multi-VM / 10x Single-VM).
pub const DEEP_NANO_ASSET_EVENTS_SCAN_CAP: usize = 200_000;
/// Deep-scan async `| asset` dossier aggregation scan ceiling on NanoStore.
pub const DEEP_NANO_ASSET_DOSSIER_SCAN_CAP: usize = 200_000;

/// Deep-scan async `| baseline` Multi-VM remote segment ceiling (12.5x interactive 160).
pub const DEEP_NANO_BASELINE_MULTI_VM_MAX_STATS_SEGMENTS: usize = 2_000;
/// Deep-scan async `| baseline` current-window distinct tuple ceiling (~3x interactive 65k).
pub const DEEP_NANO_BASELINE_CURRENT_CAP: usize = 200_000;
/// Deep-scan async `| baseline` lookback row scan ceiling (20x Multi-VM 10k).
pub const DEEP_NANO_BASELINE_LOOKBACK_CAP: usize = 200_000;

/// Deep-scan async `| lateral` per-hop event scan ceiling on NanoStore (15x Multi-VM 10k).
pub const DEEP_NANO_LATERAL_HOP_SCAN_CAP: usize = 150_000;
/// Deep-scan async `| lateral` cumulative edge ceiling on NanoStore (10x interactive 5k).
pub const DEEP_NANO_LATERAL_MAX_EDGES: usize = 50_000;
/// Deep-scan async `| lateral` pushdown frontier ceiling on NanoStore (4x interactive 64).
pub const DEEP_NANO_LATERAL_MAX_PUSHDOWN_FRONTIER: usize = 256;

/// Deep-scan async `| retro` matched-event row ceiling on NanoStore (5x `/api/search/retro` 100k, 50x `/api/search` 10k).
pub const DEEP_NANO_RETRO_VIEW_ROW_BUDGET: usize = 500_000;

/// Deep-scan async `| cloud` event scan ceiling on NanoStore (10x–12.5x interactive 20k–25k).
pub const DEEP_NANO_CLOUD_SCAN_CAP: usize = 250_000;

/// Returns `true` ONLY when the request explicitly opted into `deep_scan` AND
/// execution is running inside a durable background search job.
///
/// Synchronous interactive calls (`is_background_job == false`) ALWAYS return
/// `false` regardless of what `requested` carries.
#[inline]
pub const fn deep_scan_active(requested: Option<bool>, is_background_job: bool) -> bool {
    is_background_job && matches!(requested, Some(true))
}

#[inline]
pub const fn asset_view_max_hours(deep_scan: bool) -> i64 {
    if deep_scan {
        DEEP_ASSET_VIEW_HOURS
    } else {
        INTERACTIVE_ASSET_VIEW_HOURS
    }
}

#[inline]
pub const fn cloud_view_max_hours(deep_scan: bool) -> i64 {
    if deep_scan {
        DEEP_CLOUD_VIEW_HOURS
    } else {
        INTERACTIVE_CLOUD_VIEW_HOURS
    }
}

#[inline]
pub const fn baseline_current_max_days(deep_scan: bool) -> i64 {
    if deep_scan {
        DEEP_BASELINE_CURRENT_DAYS
    } else {
        INTERACTIVE_BASELINE_CURRENT_DAYS
    }
}

#[inline]
pub const fn baseline_new_to_entity_row_cap(deep_scan: bool) -> usize {
    if deep_scan {
        DEEP_BASELINE_ROW_CAP
    } else {
        INTERACTIVE_BASELINE_ROW_CAP
    }
}

#[inline]
pub const fn lateral_max_events_per_hop(deep_scan: bool) -> usize {
    if deep_scan {
        DEEP_LATERAL_EVENTS_PER_HOP
    } else {
        INTERACTIVE_LATERAL_EVENTS_PER_HOP
    }
}

#[inline]
pub const fn lateral_max_edges(deep_scan: bool) -> usize {
    if deep_scan {
        DEEP_LATERAL_MAX_EDGES
    } else {
        INTERACTIVE_LATERAL_MAX_EDGES
    }
}

#[inline]
pub const fn retro_max_indicators(deep_scan: bool) -> usize {
    if deep_scan {
        DEEP_RETRO_MAX_INDICATORS
    } else {
        INTERACTIVE_RETRO_MAX_INDICATORS
    }
}

/// Returns `true` when `query` contains a `| cloud` stage whose deep-scan
/// overview hydration can query ClickHouse `signals` anomalies/alerts.
pub fn query_has_cloud_command(query: &str) -> bool {
    crate::query::parse_query(query)
        .ok()
        .is_some_and(|parsed| crate::search::query_processing::extract_cloud_command(&parsed).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_path_never_activates_deep_scan() {
        assert!(!deep_scan_active(None, false));
        assert!(!deep_scan_active(Some(false), false));
        assert!(
            !deep_scan_active(Some(true), false),
            "sync requests must never lift interactive scan caps"
        );
    }

    #[test]
    fn background_job_activates_deep_scan_only_when_opted_in() {
        assert!(!deep_scan_active(None, true));
        assert!(!deep_scan_active(Some(false), true));
        assert!(deep_scan_active(Some(true), true));
    }

    #[test]
    fn deep_caps_lift_all_five_views_and_stay_explicitly_bounded() {
        // | asset
        assert_eq!(asset_view_max_hours(false), 6);
        assert_eq!(asset_view_max_hours(true), 72);
        assert!(asset_view_max_hours(true) > asset_view_max_hours(false));
        assert!(asset_view_max_hours(true) <= 168);

        // | baseline
        assert_eq!(baseline_current_max_days(false), 7);
        assert_eq!(baseline_current_max_days(true), 30);
        assert!(baseline_current_max_days(true) > baseline_current_max_days(false));
        assert!(baseline_current_max_days(true) <= 90);
        assert!(baseline_new_to_entity_row_cap(true) > baseline_new_to_entity_row_cap(false));
        assert!(baseline_new_to_entity_row_cap(true) <= 10_000);

        // | lateral
        assert!(lateral_max_events_per_hop(true) > lateral_max_events_per_hop(false));
        assert!(lateral_max_events_per_hop(true) <= 500_000);
        assert!(lateral_max_edges(true) > lateral_max_edges(false));
        assert!(lateral_max_edges(true) <= 500_000);

        // | retro
        assert!(retro_max_indicators(true) > retro_max_indicators(false));
        assert!(retro_max_indicators(true) <= 50_000);

        // | cloud
        assert_eq!(cloud_view_max_hours(false), 6);
        assert_eq!(cloud_view_max_hours(true), 72);
        assert!(cloud_view_max_hours(true) > cloud_view_max_hours(false));
        assert!(cloud_view_max_hours(true) <= 168);

        // NanoStore deep ceilings are strictly bounded
        assert!(DEEP_NANO_ASSET_EVENTS_SCAN_CAP <= 1_000_000);
        assert!(DEEP_NANO_ASSET_DOSSIER_SCAN_CAP <= 1_000_000);
        assert!(DEEP_NANO_BASELINE_MULTI_VM_MAX_STATS_SEGMENTS <= 10_000);
        assert!(DEEP_NANO_BASELINE_CURRENT_CAP <= 1_000_000);
        assert!(DEEP_NANO_BASELINE_LOOKBACK_CAP <= 1_000_000);
        assert!(DEEP_NANO_LATERAL_HOP_SCAN_CAP <= 1_000_000);
        assert!(DEEP_NANO_LATERAL_MAX_EDGES <= 500_000);
        assert!(DEEP_NANO_RETRO_VIEW_ROW_BUDGET <= 1_000_000);
        assert!(DEEP_NANO_CLOUD_SCAN_CAP <= 1_000_000);
    }

    #[test]
    fn query_has_cloud_command_matches_only_cloud_pipe_stage() {
        assert!(query_has_cloud_command("* | cloud"));
        assert!(query_has_cloud_command("cloud.provider=\"aws\" | cloud principal=alice"));
        assert!(query_has_cloud_command("* | cloud account=123456789012"));
        assert!(!query_has_cloud_command("device.hostname=\"web-01\" | asset"));
        assert!(!query_has_cloud_command(
            "message=\"literal | cloud\" | asset"
        ));
        assert!(!query_has_cloud_command("* | stats count by cloud.provider"));
    }
}
