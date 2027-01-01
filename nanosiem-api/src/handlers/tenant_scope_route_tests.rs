// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308: which handlers apply the tenant checks. The checks themselves are
//! tested where they live (`RuleReadScope`, `is_limited_to_one_tenant`,
//! `check_caller_can_mutate_rule_scope`); handlers need a full `AppState`, so
//! this pins the wiring by source text.

/// The body of `pub async fn name` in `source`.
fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("pub async fn {name}("))
        .unwrap_or_else(|| panic!("handler `{name}` not found"));
    let rest = &source[start..];
    &rest[..rest.find("\n}\n").expect("end of handler")]
}

fn assert_guarded(source: &str, guard: &[&str], handlers: &[&str]) {
    for handler in handlers {
        let body = body_of(source, handler);
        assert!(guard.iter().any(|g| body.contains(g)), "`{handler}` lost its check: {guard:?}");
    }
}

/// f096: every route that returns rules or data derived from them.
#[test]
fn rule_reads_apply_the_callers_rule_scope() {
    let guard = &[
        "rule_read_scope()",
        "ensure_rule_visible(",
        "ensure_match_visible(",
        "hidden_rule_ids(",
        "ensure_alert_rule_visible(",
        "retain_visible(",
        "ensure_visible(",
        // Stored reports span all tenants: refused outright.
        "ensure_not_tenant_limited(",
    ];
    macro_rules! check {
        ($file:literal, $($handler:literal),+ $(,)?) => {
            assert_guarded(include_str!($file), guard, &[$($handler),+]);
        };
    }
    check!("detections/crud.rs", "list_detections", "get_detection");
    check!("detections/import_export.rs", "export_detections");
    check!(
        "detections/testing.rs",
        "test_detection",
        "test_rule_canaries"
    );
    check!("detections/retro_hunt.rs", "get_retro_hunt", "list_retro_hunt_runs");
    check!(
        "detections/stats.rs",
        "get_detection_stats",
        "get_today_counts",
        "get_detection_matches",
    );
    check!(
        "detections/aggregates.rs",
        "get_detection_health_summary",
        "get_noisy_rules",
        "get_fleet_health",
        "get_scheduling_lag",
    );
    check!("detections/predicates.rs", "get_rule_predicates");
    check!("detections/dispositions.rs", "get_rule_disposition_stats", "set_match_disposition");
    check!("tuning/versions.rs", "list_versions", "get_version", "get_rule_versions");
    check!(
        "alerts.rs",
        "list_alerts",
        "stream_alerts",
        "get_alert",
        "acknowledge_alert",
        "close_alert",
        "assign_alert",
        "bulk_alerts",
        "alert_counts",
        "alert_velocity",
    );
    check!("system.rs", "get_system_overview");
    check!("mitre.rs", "get_mitre_coverage", "get_quarantined_mappings");
    check!("rule_repositories/rules.rs", "list_repository_rules", "preview_import");
    check!("rule_repositories/upstream.rs", "get_upstream_updates", "get_upstream_diff");
    check!("settings/tier.rs", "get_tier_status");
    check!(
        "siem_health.rs",
        "list_reports",
        "get_latest_report",
        "get_report",
        "trigger_health_check",
    );
    // These files are not in the open-core mirror.
    #[cfg(feature = "enterprise")]
    {
        check!("tuning/baselines.rs", "get_baseline", "get_metrics", "get_breaches");
        check!("tuning/settings.rs", "get_tuning_settings");
        check!("tuning/logs.rs", "list_logs", "get_log");
        check!("tuning/proposals.rs", "list_proposals", "get_proposal");
        check!("tuning/notifications.rs", "list_tuning_notifications");
        check!("playbooks/suggest.rs", "suggest_for_rule");
        check!(
            "hunts/agent_detections.rs",
            "get_hunt_agent_detections",
            "list_agent_detections",
            "list_agent_detection_trips",
        );
    }
}

/// f214
#[test]
fn dismissing_an_upstream_change_checks_the_rules_tenant() {
    let body = body_of(include_str!("rule_repositories/upstream.rs"), "dismiss_upstream_changes");
    let check = body.find("ensure_caller_can_mutate_rule_scope(").expect("tenant check");
    let write = body.find("dismiss_upstream_changes(*").expect("the dismissal");
    assert!(check < write, "the check must come before the write");
}

/// f276
#[test]
fn deployment_wide_storage_changes_refuse_tenant_limited_callers() {
    let guard = &["ensure_not_tenant_limited("];
    assert_guarded(
        include_str!("settings/retention.rs"),
        guard,
        &[
            "update_retention_config",
            "run_retention_now",
            "update_clickhouse_retention",
            "run_clickhouse_retention_now",
        ],
    );
    // Not in the open-core mirror.
    #[cfg(feature = "enterprise")]
    assert_guarded(
        include_str!("settings/tiering.rs"),
        guard,
        &[
            "update_tiering_config",
            "set_tiering_credentials",
            "test_tiering_connection",
            "apply_tiering_config",
        ],
    );
    assert_guarded(
        include_str!("settings/ingestion.rs"),
        guard,
        &["pause_ingestion", "resume_ingestion"],
    );
}

/// Review round 1, P1 1: a caller who cannot read the rule must not learn a
/// proposal's state, or have it changed, before being refused.
#[cfg(feature = "enterprise")]
#[test]
fn approving_a_proposal_checks_the_rule_first() {
    let body = body_of(include_str!("tuning/proposals.rs"), "approve_proposal");
    let read = body.find("rule_read_scope()").expect("read check");
    let change = body.find("ensure_caller_can_mutate_rule_scope(").expect("change check");
    let state = body.find("proposal.status").expect("the proposal's state");
    assert!(read < change && change < state);
}

/// Review round 1, P2 13: account and shared-object reads.
#[test]
fn account_reads_are_limited_to_the_callers_tenant() {
    let guard = &["readable_accounts(", "readable_key("];
    assert_guarded(include_str!("users.rs"), guard, &["list_users", "get_user"]);
    assert_guarded(
        include_str!("sessions.rs"),
        guard,
        &["list_all_sessions", "get_session", "count_sessions"],
    );
    assert_guarded(
        include_str!("api_keys.rs"),
        guard,
        &["list_keys", "get_key", "get_key_usage"],
    );
    assert_guarded(include_str!("alerts.rs"), guard, &["list_alert_assignees"]);
    assert_guarded(include_str!("dashboards/crud.rs"), guard, &["list_dashboards"]);
    let one = &["ensure_dashboard_in_reach("];
    assert_guarded(
        include_str!("dashboards/crud.rs"),
        one,
        &["get_dashboard", "update_dashboard", "share_dashboard", "delete_dashboard"],
    );
    assert_guarded(include_str!("dashboards/export.rs"), one, &["export_dashboard"]);
}

/// A shared group's roles and name reach other tenants' users.
#[test]
fn a_tenant_caller_changes_only_its_own_groups() {
    assert_guarded(
        include_str!("groups.rs"),
        &["readable_accounts(", "visible_group_roles(", "may_see_role_name("],
        &["list_groups", "get_group", "get_group_members"],
    );
    use crate::handlers::test_callers::caller;
    assert_guarded(
        include_str!("groups.rs"),
        &["ensure_own_tenant_group(", "ensure_own_tenant_roles("],
        &["create_group", "update_group", "delete_group", "update_group_roles"],
    );
    let acme = caller(&["admin", "tenant:acme"], &["*"], &[]);
    assert!(acme.is_own_tenant_role("tenant:Acme"));
    assert!(!acme.is_own_tenant_role("tenant:globex") && !acme.is_own_tenant_role("Admin"));
    let malformed = caller(&["tenant:"], &["*"], &[]);
    assert!(!malformed.is_own_tenant_role("tenant:"));
}

/// Review round 2: `text` comes before `change` in the handler.
fn assert_checked_first(source: &str, handler: &str, check: &str, change: &str) {
    let body = body_of(source, handler);
    let check_at = body.find(check).unwrap_or_else(|| panic!("`{handler}` lost `{check}`"));
    let change_at = body.find(change).unwrap_or_else(|| panic!("`{handler}`: no `{change}`"));
    assert!(check_at < change_at, "`{handler}` must check before it acts");
}

#[test]
fn every_change_to_an_api_key_checks_its_owner() {
    let source = include_str!("api_keys.rs");
    for handler in ["update_key", "delete_key", "enable_key", "disable_key", "reset_key"] {
        assert_guarded(source, &["ensure_can_manage_key_owner("], &[handler]);
    }
    // And that check refuses a key without an owner.
    let start = source.find("async fn ensure_can_manage_key_owner(").unwrap();
    let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
    assert!(body.contains("refuses_ownerless_key(auth, key)"));
}

#[test]
fn only_an_admin_of_every_tenant_overrides_a_dashboards_owner() {
    assert_guarded(
        include_str!("dashboards/crud.rs"),
        &["acts_on_any_dashboard(&auth)"],
        &["update_dashboard", "share_dashboard", "reassign_dashboard_owner", "delete_dashboard"],
    );
}

/// Records without a tenant that a tenant caller still reads: the handler takes
/// out what describes the deployment or another tenant.
#[test]
fn shared_records_are_cut_down_for_a_tenant_caller() {
    let guard = &["is_limited_to_one_tenant()"];
    macro_rules! check {
        ($file:literal, $($handler:literal),+ $(,)?) => {
            assert_guarded(include_str!($file), guard, &[$($handler),+]);
        };
    }
    check!("log_sources.rs", "list_log_sources", "get_log_source");
    check!("lookup/tables.rs", "list_lookup_tables", "get_lookup_table");
    check!("folder_settings.rs", "list_folder_settings");
    check!("identity.rs", "get_identity_stats");
    check!("query_library.rs", "list_queries", "get_query", "get_categories", "get_tags");
    // These files are not in the open-core mirror.
    #[cfg(feature = "enterprise")]
    {
        check!("playbooks/crud.rs", "list_playbooks", "get_playbook", "list_versions");
        check!("playbooks/suggest.rs", "suggest_for_rule");
        check!("license.rs", "get_license_status");
        check!("settings/internal_domains.rs", "get_internal_domains");
        check!("enrichment/agent.rs", "agent_lookup");
    }
    let tokens = &["visible_tokens(&state, &auth)"];
    assert_guarded(
        include_str!("log_source_connect.rs"),
        tokens,
        &["list_connect_status", "get_connect_status"],
    );
    assert_guarded(
        include_str!("log_source_health_series.rs"),
        tokens,
        &["list_health_series", "get_health_series"],
    );
    assert_guarded(
        include_str!("notifications.rs"),
        &["rule_read_scope()"],
        &["list_notifications", "get_unread_count"],
    );
}

#[test]
fn a_tenant_caller_is_checked_before_shared_state_changes() {
    assert_checked_first(
        include_str!("dashboards/crud.rs"),
        "share_dashboard",
        "ensure_groups_in_reach(",
        "repo.share",
    );
    let rules = include_str!("detections/crud.rs");
    assert_checked_first(rules, "create_detection", "ensure_case_groups_in_reach(", "create_rule");
    assert_checked_first(rules, "update_detection", "ensure_case_groups_in_reach(", "update_rule");
    let import = include_str!("detections/import_export.rs");
    assert_checked_first(import, "import_detections", "ensure_case_groups_in_reach(", "create_rule");
    #[cfg(feature = "enterprise")]
    assert_checked_first(
        include_str!("playbooks/dry_resolve.rs"),
        "dry_resolve",
        "allows_alert(",
        "let alert = state",
    );
    #[cfg(feature = "enterprise")]
    assert_checked_first(
        include_str!("tuning/logs.rs"),
        "revert_tuning",
        "ensure_rule_visible(",
        "log.proposal.proposal_type",
    );
    assert_guarded(
        include_str!("rule_repositories/rules.rs"),
        &["plan_import(*id, &path, &import_request, &grants)"],
        &["import_rule"],
    );
}

/// The rule scope reaches code that only knows the task it runs in, such as the
/// AI tools, from every way to sign in.
#[test]
fn every_signed_in_request_carries_the_callers_rule_scope() {
    let source = include_str!("../middleware/auth.rs");
    let with_tenant = source.matches("external_executor::with_gdpr_tenant(").count();
    assert!(with_tenant >= 4);
    assert_eq!(source.matches("rule_scope.bind(next.run(request))").count(), with_tenant);
}
