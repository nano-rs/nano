"""v2.5 open-core Settings UI coverage: upgrading 10 smoke-only open routes.

Upgrades these open-core Settings routes from smoke-only to real browser
verification:
  1. ``/settings/storage`` & ``/settings/storage?tab=postgres``
  2. ``/settings/search``
  3. ``/settings/prevalence``
  4. ``/settings/etch`` (Auto-Heal toggle OFF/ON + save + restore)
  5. ``/settings/gdpr`` (submit + preview dialog)
  6. ``/settings/webhooks`` (legacy redirect -> ``/settings/notifications``)
  7. ``/settings/lookup-urls`` (add host, persist, remove host)
  8. ``/settings/access-control`` & ``/settings/access-control?tab=groups``
     (create group, inspect detail, delete group)
  9. ``/settings/audit`` (UTC date filter + CSV export)
 10. ``/settings/user`` (preferences toggles & theme persistence)
"""

from __future__ import annotations

import re
import time
import uuid

import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.ui import UiPage

pytestmark = [pytest.mark.ui]


def _html_theme_classes(page: UiPage) -> set[str]:
    raw = page.attr({"css": "html"}, "class") or ""
    return set(raw.split())


def test_v25_settings_storage_search_and_prevalence(
    page: UiPage,
    nano: Nano,
) -> None:
    """/settings/storage (+?tab=postgres), /settings/search, and /settings/prevalence."""
    # 1. /settings/storage canonicalizes and switches cleanly to ?tab=postgres.
    page.goto("/settings/storage")
    page.wait_for({"role": "tab", "name": uilib.rx(r"OCSF Logs")}, timeout_ms=20_000)
    page.wait_for({"role": "tab", "name": uilib.rx(r"PostgreSQL|Postgres")}, timeout_ms=10_000)
    assert "tab=" in page.url

    page.goto("/settings/storage?tab=postgres")
    page.wait_for({"text": "Database size"}, timeout_ms=20_000)
    pg_text = page.main_text()
    for metric in ("Database size", "Records", "Tables", "Alert range"):
        assert metric in pg_text, f"PostgreSQL storage tab missing {metric!r}"

    # 2. /settings/search — verify admission + query limits save & restore.
    orig_limits = expect(nano.api.get("/api/settings/search/query-limits"), 200)
    orig_admission = expect(nano.api.get("/api/settings/search/admission"), 200)
    try:
        page.goto("/settings/search")
        exec_input = {"css": 'input[aria-label="Interactive max execution time"]'}
        page.wait_for(exec_input, timeout_ms=20_000)
        page.wait_for(
            {"role": "button", "name": "Save admission settings"},
            timeout_ms=10_000,
        )
        page.wait_for(
            {"role": "button", "name": "Save query limits"},
            timeout_ms=10_000,
        )

        orig_exec = int(orig_admission.get("interactive_max_execution_time") or 300)
        bumped_exec = orig_exec + 15 if orig_exec < 3500 else orig_exec - 15
        page.fill(uilib.field(exec_input, str(bumped_exec)))
        t0 = page.now_ms()
        page.click({"role": "button", "name": "Save admission settings"})
        page.wait_text("saved", exact=False, timeout_ms=15_000)
        save_calls = [
            r
            for r in page.api_responses_since(t0)
            if "/api/settings/search/admission" in r.get("url", "")
            and r.get("method") in ("PUT", "PATCH", "POST")
        ]
        assert any(int(r.get("status", 0)) in (200, 204) for r in save_calls), (
            f"expected 2xx saving search admission settings; got {save_calls}"
        )

        page.reload()
        page.wait_for(exec_input, timeout_ms=15_000)
        assert int(page.value(exec_input)) == bumped_exec
    finally:
        expect(
            nano.api.put("/api/settings/search/admission", json=orig_admission),
            200,
            204,
        )
        expect(
            nano.api.put("/api/settings/search/query-limits", json=orig_limits),
            200,
            204,
        )

    # 3. /settings/prevalence — verify read-only retention + editable switch save/restore.
    orig_prev = expect(nano.api.get("/api/prevalence/settings"), 200)
    try:
        page.goto("/settings/prevalence")
        page.wait_for({"testid": "prevalence-retention-days"}, timeout_ms=20_000)
        retention_text = page.texts({"testid": "prevalence-retention-days"})
        assert retention_text and retention_text[0].strip().isdigit(), (
            f"expected numeric retention days; got {retention_text!r}"
        )
        page.wait_for({"role": "button", "name": "Save changes"}, timeout_ms=10_000)

        # Toggle hash tracking switch, save, reload, verify persisted.
        hash_switch = {"css": 'button[role="switch"]', "nth": 0}
        before_checked = page.attr(hash_switch, "aria-checked")
        page.click(hash_switch)
        page.click({"role": "button", "name": "Save changes"})
        page.wait_text("Settings saved", exact=False, timeout_ms=15_000)

        page.reload()
        page.wait_for({"testid": "prevalence-retention-days"}, timeout_ms=15_000)
        after_checked = page.attr(hash_switch, "aria-checked")
        assert after_checked != before_checked, (
            f"prevalence tracking switch did not persist across reload "
            f"({before_checked} -> {after_checked})"
        )
    finally:
        expect(
            nano.api.put(
                "/api/prevalence/settings",
                json={
                    "rarity_threshold": orig_prev.get("rarity_threshold", 3),
                    "enable_hash_tracking": orig_prev.get("enable_hash_tracking", True),
                    "enable_domain_tracking": orig_prev.get("enable_domain_tracking", True),
                    "enable_ip_tracking": orig_prev.get("enable_ip_tracking", True),
                    "cache_ttl_seconds": orig_prev.get("cache_ttl_seconds", 60),
                },
            ),
            200,
            204,
        )


def test_v25_settings_etch_auto_heal_toggle_and_restore(
    page: UiPage,
    nano: Nano,
) -> None:
    """/settings/etch toggles nano/etch auto-heal OFF -> ON and persists cleanly."""
    orig = expect(nano.api.get("/api/settings/etch-auto-heal"), 200)
    try:
        page.goto("/settings/etch")
        toggle = {"testid": "etch-auto-heal-toggle"}
        save_btn = {"testid": "etch-save-button"}
        state_badge = {"testid": "etch-effective-state"}

        page.wait_for(toggle, timeout_ms=20_000)
        page.wait_for(state_badge, timeout_ms=10_000)

        if orig.get("env_override") == "disabled_by_env":
            # Env-locked deployments display the override banner and lock writes off.
            page.wait_for({"testid": "etch-env-override-banner"}, timeout_ms=10_000)
            assert page.texts(state_badge)[0].strip() == "Disabled"
            return

        # Toggle OFF (or invert current state), save, reload, verify Live status updates.
        initial_enabled = bool(orig.get("enabled", True))
        target_enabled = not initial_enabled
        expected_label = "Active" if target_enabled else "Disabled"

        page.click(toggle)
        page.click(save_btn)
        page.wait_text("Settings saved", exact=False, timeout_ms=15_000)
        page.wait_for({"testid": "etch-effective-state", "text": expected_label}, timeout_ms=10_000)

        page.reload()
        page.wait_for(state_badge, timeout_ms=15_000)
        assert page.texts(state_badge)[0].strip() == expected_label

        # Toggle back via UI to exercise both OFF -> ON and ON -> OFF transitions.
        page.click(toggle)
        page.click(save_btn)
        page.wait_text("Settings saved", exact=False, timeout_ms=15_000)
        restored_label = "Active" if initial_enabled else "Disabled"
        page.wait_for({"testid": "etch-effective-state", "text": restored_label}, timeout_ms=10_000)
    finally:
        if orig.get("env_override") != "disabled_by_env":
            expect(
                nano.api.put(
                    "/api/settings/etch-auto-heal",
                    json={
                        "enabled": bool(orig.get("enabled", True)),
                        "use_ai_provider": bool(orig.get("use_ai_provider", False)),
                        "max_heals_per_day": int(orig.get("max_heals_per_day", 20)),
                        "min_quarantine_samples": int(orig.get("min_quarantine_samples", 10)),
                    },
                ),
                200,
                204,
            )


def test_v25_settings_gdpr_webhooks_and_lookup_urls(
    page: UiPage,
    nano: Nano,
) -> None:
    """/settings/gdpr preview request, /settings/webhooks redirect, /settings/lookup-urls CRUD."""
    # 1. /settings/gdpr — create & preview an anonymization request without executing it.
    tag = uuid.uuid4().hex[:8]
    page.goto("/settings/gdpr")
    id_input = {"placeholder": "jdoe"}
    page.wait_for(id_input, timeout_ms=20_000)
    page.fill(
        uilib.field(id_input, f"v25_gdpr_ghost_{tag}"),
        uilib.field(
            {"placeholder": "GDPR erasure request ticket #..."},
            f"E2E preview ticket #{tag}",
        ),
    )
    t0 = page.now_ms()
    page.click({"role": "button", "name": "Submit request"})

    preview_dialog = {"role": "alertdialog"}
    page.wait_for(preview_dialog, timeout_ms=15_000)
    dialog_text = " ".join(page.texts(preview_dialog))
    assert "Anonymization request created" in dialog_text
    assert "Logs" in dialog_text
    post_calls = [
        r
        for r in page.api_responses_since(t0)
        if "/api/gdpr/anonymize" in r.get("url", "") and r.get("method") == "POST"
    ]
    assert any(int(r.get("status", 0)) in (200, 201) for r in post_calls), (
        f"expected POST /api/gdpr/anonymize 2xx; got {post_calls}"
    )
    page.click({"role": "button", "name": "OK", "within": preview_dialog})
    page.wait_for(preview_dialog, gone=True, timeout_ms=10_000)

    # 2. /settings/webhooks — legacy bookmark redirects cleanly to /settings/notifications.
    page.goto("/settings/webhooks")
    page.wait_url(r"/settings/notifications", timeout_ms=15_000)
    page.wait_for({"testid": "add-channel"}, timeout_ms=15_000)

    # 3. /settings/lookup-urls — add host, verify persistence, remove host.
    orig_lookup = expect(nano.api.get("/api/settings/inputlookup-allowed-domains"), 200)
    test_host = f"v25-allow-{tag}.example.com"
    try:
        page.goto("/settings/lookup-urls")
        page.wait_for({"testid": "lookup-mode"}, timeout_ms=20_000)

        if not orig_lookup.get("locked"):
            host_input = {"placeholder": "feeds.example.com"}
            page.wait_for(host_input, timeout_ms=10_000)
            page.fill(uilib.field(host_input, test_host))
            page.click({"role": "button", "name": "Add host"})
            page.wait_text(test_host, exact=False, timeout_ms=15_000)

            page.reload()
            page.wait_for({"testid": "lookup-mode"}, timeout_ms=15_000)
            assert test_host in page.main_text(), (
                f"added host {test_host} did not persist across reload"
            )

            remove_btn = {"css": f'button[aria-label="Remove {test_host}"]'}
            page.wait_for(remove_btn, timeout_ms=10_000)
            page.click(remove_btn)
            page.wait_for(remove_btn, gone=True, timeout_ms=15_000)
    finally:
        if not orig_lookup.get("locked"):
            expect(
                nano.api.put(
                    "/api/settings/inputlookup-allowed-domains",
                    json={"domains": orig_lookup.get("domains", [])},
                ),
                200,
                204,
            )


def test_v25_settings_access_control_groups_audit_and_user(
    page: UiPage,
    nano: Nano,
) -> None:
    """/settings/access-control (?tab=groups CRUD), /settings/audit (UTC filter + export), /settings/user."""
    tag = uuid.uuid4().hex[:8]
    group_name = f"v25-group-{tag}"
    created_group_id: str | None = None

    # 1. /settings/access-control + ?tab=groups — create, inspect, and delete a group.
    try:
        page.goto("/settings/access-control")
        page.wait_for({"role": "tab", "name": uilib.rx(r"Groups")}, timeout_ms=20_000)
        page.goto("/settings/access-control?tab=groups")
        new_group_btn = {"css": 'button[title="New group"]'}
        page.wait_for(new_group_btn, timeout_ms=20_000)

        page.click(new_group_btn)
        sheet = {"role": "dialog"}
        page.wait_for(sheet, timeout_ms=10_000)
        page.fill(
            uilib.field({"placeholder": "e.g. Threat Intel", "within": sheet}, group_name),
            uilib.field(
                {"placeholder": "One line: who is in this group", "within": sheet},
                "Temporary E2E v2.5 group",
            ),
        )
        page.click({"role": "button", "name": "Create group", "within": sheet})
        page.wait_for(sheet, gone=True, timeout_ms=15_000)

        # Filter to the created group, select it, and verify detail pane renders.
        page.fill(uilib.field({"placeholder": "Filter groups…"}, group_name))
        group_item = {"role": "button", "name": uilib.rx(re.escape(group_name))}
        page.wait_for(group_item, timeout_ms=15_000)
        page.click(group_item)
        page.wait_text("Temporary E2E v2.5 group", exact=False, timeout_ms=10_000)

        # Record ID for defensive cleanup in finally.
        groups_resp = expect(nano.api.get("/api/groups"), 200)
        for g in groups_resp.get("groups", []):
            if g.get("name") == group_name:
                created_group_id = g.get("id")
                break

        # Delete via UI danger zone + ConfirmDialog.
        page.click({"role": "button", "name": "Delete group"})
        confirm = {"role": "alertdialog"}
        page.wait_for(confirm, timeout_ms=10_000)
        page.click({"role": "button", "name": "Delete", "within": confirm})
        page.wait_for(confirm, gone=True, timeout_ms=15_000)
        page.wait_for(group_item, gone=True, timeout_ms=15_000)
        created_group_id = None
    finally:
        if created_group_id:
            expect(nano.api.delete(f"/api/groups/{created_group_id}"), 200, 204, 404)

    # 2. /settings/audit — UTC date filter popover + CSV export.
    page.goto("/settings/audit")
    page.wait_for({"placeholder": "Search logs…"}, timeout_ms=20_000)
    page.wait_for({"role": "button", "name": "Export CSV"}, timeout_ms=10_000)
    page.wait_for({"role": "button", "name": "Export all"}, timeout_ms=10_000)

    # Open Filters popover, apply a Start Time date filter, verify GET /api/audit fires.
    page.click({"role": "button", "name": uilib.rx(r"Filters")})
    start_input = {"css": 'input[type="datetime-local"]', "nth": 0}
    page.wait_for(start_input, timeout_ms=10_000)
    t0 = page.now_ms()
    today_utc = time.strftime("%Y-%m-%dT00:00", time.gmtime())
    page.fill(uilib.field(start_input, today_utc))
    page.wait_for({"text": "Active"}, timeout_ms=10_000)
    audit_calls = [
        r
        for r in page.api_responses_since(t0)
        if "/api/audit" in r.get("url", "") and r.get("method") == "GET"
    ]
    assert any(int(r.get("status", 0)) == 200 for r in audit_calls), (
        f"expected 200 GET /api/audit after UTC start filter; got {audit_calls}"
    )
    page.click({"role": "button", "name": "Clear filters"})

    # Trigger server-side Export all and verify POST /api/audit/export succeeds.
    t_exp = page.now_ms()
    fname, _csv_body = page.download({"role": "button", "name": "Export all"}, timeout_ms=25_000)
    assert fname.endswith(".csv"), f"unexpected audit export filename: {fname!r}"
    export_calls = [
        r
        for r in page.api_responses_since(t_exp)
        if "/api/audit/export" in r.get("url", "") and r.get("method") == "POST"
    ]
    assert any(int(r.get("status", 0)) == 200 for r in export_calls), (
        f"expected 200 POST /api/audit/export; got {export_calls}"
    )

    # 3. /settings/user — toggles and theme persistence across reload.
    page.goto("/settings/user")
    sidebar_sw = {"css": 'button[aria-label="Auto-collapse sidebar"]'}
    suggest_sw = {"css": 'button[aria-label="Auto-suggest in search"]'}
    theme_select = {"testid": "user-theme-select"}
    page.wait_for(sidebar_sw, timeout_ms=20_000)
    page.wait_for(suggest_sw, timeout_ms=10_000)
    page.wait_for(theme_select, timeout_ms=10_000)

    orig_classes = _html_theme_classes(page)
    orig_sidebar = page.attr(sidebar_sw, "aria-checked")
    try:
        page.click(sidebar_sw)
        page.wait_text("Preference saved", exact=False, timeout_ms=10_000)
        page.choose(theme_select, "Matte Black")
        page.wait_text("Theme updated", exact=False, timeout_ms=10_000)

        page.reload()
        page.wait_for(sidebar_sw, timeout_ms=15_000)
        assert page.attr(sidebar_sw, "aria-checked") != orig_sidebar
        assert "matte" in _html_theme_classes(page)
    finally:
        if page.attr(sidebar_sw, "aria-checked") != orig_sidebar:
            page.click(sidebar_sw)
        restore_label = "Light" if "light" in orig_classes else "Dark"
        page.choose(theme_select, restore_label)
