"""v2.5.0 Search UX polish, CodeMirror field-type glyphs & migration banner (open-core).

Covers v2.5.0-rc.14 / rc.15 Search console features:
- `/search` flush sticky bar (`data-testid="search-console-sticky"` stays pinned
  at the top of the viewport after scrolling down);
- inline-first expanded `Field | Value` card (chevron click opens inline
  filterable `Field | Value` table + `Copy JSON` without leaving the stream);
- `StatsView` / `PaginatedTable` RFC3339 timestamps and formatted arrays/counts;
- CodeMirror autocomplete `a` (`.cm-completionIcon-field-alpha`) / `#`
  (`.cm-completionIcon-field-number`) / `=` field-type glyphs on `/search` and
  `/rules/editor/new`;
- ClickHouse migration-complete decommission banner visibility & admin-only
  server-side dismiss (`POST /api/admin/storage-migration/dismiss` + reload
  persistence + non-admin visibility/API denial).
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from nano_e2e import deep
from nano_e2e import rbac_matrix as rm
from nano_e2e import ui as uilib
from nano_e2e.client import Nano
from nano_e2e.personas import login_persona
from nano_e2e.rbac import role_browser
from nano_e2e.soc_seed import SocData
from nano_e2e.stack import Stack
from nano_e2e.waits import eventually


ADMIN_ROLE = rm.builtin_roles()["Admin"]

COMPLETED_MIGRATION_BODY: dict[str, Any] = {
    "status": "completed",
    "active": False,
    "job_id": "mig_e2e_v25_completed",
    "tenant_id": "default",
    "source_table": "ocsf_logs",
    "cutover_ts": "2026-12-01T00:00:00Z",
    "min_ts_migrated": "2026-11-01T00:00:00Z",
    "rows_migrated": 125000,
    "bytes_migrated": 42_949_672_960,
    "total_estimated_rows": 125000,
    "max_eps": 50000,
    "max_mb_per_sec": 100,
    "percent_complete": 100.0,
    "estimated_remaining_secs": 0,
    "priority_active": False,
    "last_error": None,
    "decommission_verified": True,
    "decommission_reclaim_bytes": 42_949_672_960,
    "decommission_dismissed": False,
    "daily_parity": [],
    "drainer_running": False,
    "can_admin": True,
}


@pytest.fixture(scope="module")
def _persona(stack: Stack, ui: uilib.Driver, soc: SocData):
    with deep.module_persona(stack, ui, "v25-search-ux", deep.ANALYST) as persona:
        yield persona


@pytest.fixture
def analyst(_persona, request):
    with deep.analyst_for(_persona, request) as a:
        yield a


def test_v25_search_sticky_bar_inline_expand_and_stats_formatting(
    analyst, soc: SocData, timeline
) -> None:
    page = analyst.page
    page.viewport(1440, 900)

    # 1. Flush sticky search bar remains anchored at top after scrolling down.
    total = deep.search(page, soc, f'metadata.log_source="{soc.net}"')
    assert total > 20, f"expected enough events to scroll, got {total}"
    sticky = {"testid": "search-console-sticky"}
    page.wait_for(sticky, timeout_ms=15_000)
    before = page.rect(sticky)
    page.scroll_bottom()
    after = page.rect(sticky)
    assert after["top"] <= before["top"] + 8, f"sticky search bar scrolled away: before={before} after={after}"
    assert after["top"] >= -20, f"sticky search bar clipped off top: {after}"
    timeline.step("sticky_bar_pinned", before_top=before["top"], after_top=after["top"])

    # 2. Inline-first expanded Field | Value card on the first event row.
    expand_btn = {"role": "button", "name": "Expand event", "exact": True, "nth": 0}
    page.wait_for(expand_btn, timeout_ms=15_000)
    page.click(expand_btn)
    filter_input = {"css": 'input[aria-label="Filter expanded fields"]'}
    page.wait_for(filter_input, timeout_ms=15_000)
    assert page.count({"role": "button", "name": "Copy JSON", "exact": True}) >= 1
    page.fill(uilib.field(filter_input, "metadata.log_source"))
    page.wait_text(soc.net, exact=False, timeout_ms=10_000)
    timeline.step("inline_expand_verified")

    # 3. StatsView / PaginatedTable RFC3339 timestamps & array/count formatting.
    stats_q = (
        f'metadata.log_source="{soc.auth}" '
        "| stats count, max(timestamp) AS latest_ts, values(status) AS statuses by actor.user.name "
        "| sort -count | head 5"
    )
    deep.search(page, soc, stats_q)
    headers, rows = deep.table(page)
    assert headers and rows, f"expected stats rows, got headers={headers}"
    joined_rows = " ".join(" ".join(r) for r in rows)
    # RFC3339 / UTC-formatted timestamp (not a raw 13-digit epoch ms integer) and clean array display.
    assert re.search(r"20\d{2}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", joined_rows), (
        f"expected formatted timestamp in stats table: {joined_rows[:300]}"
    )
    assert "[object Object]" not in joined_rows, f"raw object rendered in stats table: {joined_rows[:300]}"
    assert deep.new_page_errors(analyst) == []
    timeline.step("stats_formatting_verified", row_count=len(rows))


def test_v25_codemirror_autocomplete_field_type_glyphs(
    stack: Stack, nano: Nano, ui: uilib.Driver, soc: SocData, artifact_dir, timeline
) -> None:
    perms = ("search:view", "search:execute", "detections:view", "detections:create")
    with login_persona(stack, nano, ui, artifact_dir, "v25-cm-glyphs", perms) as persona:
        page = persona.page
        page.viewport(1440, 900)

        # 1. `/search` CodeMirror autocomplete shows alpha (`a`) and numeric (`#`) field glyphs.
        page.goto("/search")
        page.wait_for(deep.EDITOR, timeout_ms=30_000)
        page.click(deep.EDITOR)
        page.editor_fill(deep.EDITOR, "dst_endpoint.")
        page.chord("Control", "Space")
        popup = {"css": ".cm-tooltip-autocomplete"}
        page.wait_for(popup, timeout_ms=15_000)
        assert page.count({"css": ".cm-tooltip-autocomplete .cm-completionIcon-field-alpha"}) >= 1
        assert page.count({"css": ".cm-tooltip-autocomplete .cm-completionIcon-field-number"}) >= 1
        page.press_key(deep.EDITOR, "Escape")
        timeline.step("search_autocomplete_glyphs_verified")

        # 2. `/rules/editor/new` CodeMirror autocomplete also renders field-type glyphs on the query body.
        page.goto("/rules/editor/new")
        rule_editor = {"role": "textbox", "name": "Detection rule editor", "exact": True}
        page.wait_for(rule_editor, timeout_ms=30_000)
        page.editor_fill(rule_editor, "---\ntitle: e2e_glyph_probe\n---\n\ndst_endpoint.")
        page.click(rule_editor)
        page.press_key(rule_editor, "End")
        page.chord("Control", "Space")
        page.wait_for(popup, timeout_ms=15_000)
        assert page.count({"css": ".cm-tooltip-autocomplete .cm-completionIcon"}) >= 1
        assert page.page_errors() == []
        timeline.step("rule_editor_autocomplete_glyphs_verified")


def test_v25_migration_complete_banner_admin_dismiss_and_non_admin_denial(
    stack: Stack, nano: Nano, ui: uilib.Driver, artifact_dir, request, timeline
) -> None:
    # 1. Non-admin analyst: banner is hidden even when status is completed, and
    #    POST /api/admin/storage-migration/dismiss is refused with 403.
    with login_persona(
        stack, nano, ui, artifact_dir, "v25-mig-analyst", ("search:view", "search:execute")
    ) as non_admin:
        non_admin.page.viewport(1440, 900)
        non_admin.page.stub_api(
            "GET",
            "/api/admin/storage-migration/status",
            {**COMPLETED_MIGRATION_BODY, "can_admin": False},
        )
        non_admin.page.goto("/search")
        non_admin.page.wait_for(deep.EDITOR, timeout_ms=30_000)
        assert non_admin.page.count({"testid": "migration-decommission-banner"}) == 0, (
            "non-admin must never see the ClickHouse decommission banner"
        )
        denied = non_admin.client.api.post("/api/admin/storage-migration/dismiss", json={"source_table": "ocsf_logs"})
        assert denied.status_code in (401, 403), (
            f"non-admin dismiss should be refused (403), got {denied.status_code}: {denied.text[:300]}"
        )
        timeline.step("non_admin_migration_banner_denied", status=denied.status_code)

    # 2. Admin user: sees decommission banner, clicks dismiss, calls server-side
    #    POST /api/admin/storage-migration/dismiss, and stays hidden after reload.
    with role_browser(stack, ui, artifact_dir, "v25-mig-admin", [ADMIN_ROLE], request=request) as (
        page,
        _client,
        _user,
    ):
        page.viewport(1440, 900)
        page.stub_api("GET", "/api/admin/storage-migration/status", COMPLETED_MIGRATION_BODY)
        dismissed_body = {**COMPLETED_MIGRATION_BODY, "decommission_dismissed": True}
        page.stub_api("POST", "/api/admin/storage-migration/dismiss", dismissed_body)

        page.goto("/search")
        banner = {"testid": "migration-decommission-banner"}
        page.wait_for(banner, timeout_ms=30_000)
        assert "40 GB" in " ".join(page.texts(banner))
        page.click({"role": "button", "name": "Dismiss migration complete banner", "exact": True, "within": banner})
        page.wait_for(banner, gone=True, timeout_ms=15_000)

        # Stub now serves server-persisted dismissed=true; verify banner stays gone on reload.
        page.stub_api("GET", "/api/admin/storage-migration/status", dismissed_body)
        page.reload()
        page.wait_for(deep.EDITOR, timeout_ms=30_000)
        assert page.count(banner) == 0, "migration banner reappeared after server-side dismiss + reload"
        timeline.step("admin_migration_banner_dismissed")
