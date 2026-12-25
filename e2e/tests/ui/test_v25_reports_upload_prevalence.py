"""v2.5 open-core UI coverage for Reports, Upload redirect, Getting Started, Prevalence, and Retro-Hunt.

Upgrades these smoke-only open-core routes to real browser flows:
  - ``/reports``: create/list/run/delete scheduled report + run history expand
    (success artifact & failed status rendering).
  - ``/upload``: legacy redirect to ``/rules/lookup-tables`` + lookup upload CTA.
  - ``/enrichments/:id``: legacy redirect into ``/marketplace`` (un-skips route).
  - ``/getting-started``: checklist progress card & step navigation links.
  - ``/prevalence``: Bearer-authenticated Blob CSV export + KPI/filter controls.
  - ``/rules/retro-hunt/new``: create retro-hunt rule -> redirect to detail -> cleanup.
"""

from __future__ import annotations

import re
import uuid

import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.ui import UiPage

pytestmark = [pytest.mark.ui]


def test_v25_reports_create_run_history_expand_and_delete(
    page: UiPage,
    nano: Nano,
) -> None:
    """/reports: create scheduled report, trigger run, inspect run history, delete."""
    tag = uuid.uuid4().hex[:8]
    report_name = f"v25-report-{tag}"
    created_id: str | None = None

    try:
        page.goto("/reports")
        page.wait_for({"role": "button", "name": "New report"}, timeout_ms=20_000)
        page.click({"role": "button", "name": "New report"})

        sheet = {"role": "dialog"}
        page.wait_for(sheet, timeout_ms=10_000)
        page.fill(
            uilib.field({"placeholder": "Weekly auth failures report", "within": sheet}, report_name),
            uilib.field(
                {"placeholder": "What this report covers…", "within": sheet},
                "Automated v2.5 E2E report",
            ),
            uilib.field(
                {
                    "placeholder": "class_uid=3002 status_id=2 | stats count by user.name",
                    "within": sheet,
                },
                'metadata.log_source="v25_smoke" | stats count',
            ),
            uilib.field({"placeholder": "0 8 * * *", "within": sheet}, "0 9 * * 1"),
        )
        page.click({"role": "button", "name": "Schedule report", "within": sheet})
        page.wait_for(sheet, gone=True, timeout_ms=15_000)

        # Report appears in the table.
        row = {"css": "tbody tr", "has": {"text": report_name}}
        page.wait_for(row, timeout_ms=15_000)

        # Look up its ID so we can stub deterministic run history and guarantee cleanup.
        listed = expect(nano.api.get("/api/reports?filter=all"), 200)
        reports_list = listed.get("reports", listed if isinstance(listed, list) else [])
        for r in reports_list:
            if r.get("name") == report_name:
                created_id = r.get("id")
                break
        assert created_id, f"created report {report_name!r} not found via GET /api/reports"

        # Trigger an ad-hoc Run now and assert POST /api/reports/:id/run fires.
        t0 = page.now_ms()
        page.click({"css": 'button[aria-label="Run now"]', "within": row})
        page.wait_text("Run started", exact=False, timeout_ms=15_000)
        run_calls = [
            r
            for r in page.api_responses_since(t0)
            if f"/api/reports/{created_id}/run" in r.get("url", "")
            and r.get("method") == "POST"
        ]
        assert any(int(r.get("status", 0)) in (200, 201, 202) for r in run_calls), (
            f"expected 2xx POST /api/reports/{created_id}/run; got {run_calls}"
        )

        # Stub run history with a completed run + a failed run so we deterministically
        # exercise ReportRunHistory expansion, UTC timestamp formatting, and artifact detail.
        ok_run_id = f"run-ok-{tag}"
        fail_run_id = f"run-fail-{tag}"
        page.stub_api(
            "GET",
            f"/api/reports/{created_id}/runs",
            body={
                "runs": [
                    {
                        "id": ok_run_id,
                        "report_id": created_id,
                        "status": "success",
                        "started_at": "2026-04-01T08:00:00Z",
                        "completed_at": "2026-04-01T08:00:03Z",
                        "duration_ms": 3100,
                        "row_count": 42,
                        "triggered_by": "manual",
                        "truncated": False,
                        "artifact_truncated": False,
                    },
                    {
                        "id": fail_run_id,
                        "report_id": created_id,
                        "status": "failed",
                        "started_at": "2026-03-31T08:00:00Z",
                        "completed_at": "2026-03-31T08:00:01Z",
                        "duration_ms": 950,
                        "row_count": None,
                        "triggered_by": "schedule",
                        "truncated": False,
                        "artifact_truncated": False,
                        "error": "query timed out after 30s",
                    },
                ]
            },
        )
        page.stub_api(
            "GET",
            f"/api/reports/runs/{ok_run_id}",
            body={
                "run": {
                    "id": ok_run_id,
                    "report_id": created_id,
                    "status": "success",
                    "started_at": "2026-04-01T08:00:00Z",
                    "duration_ms": 3100,
                    "row_count": 42,
                    "triggered_by": "manual",
                },
                "artifacts": [
                    {
                        "id": f"art-{tag}",
                        "run_id": ok_run_id,
                        "kind": "csv",
                        "filename": f"{report_name}.csv",
                        "size_bytes": 2048,
                    }
                ],
            },
        )
        try:
            # Click report row to expand ReportRunHistory.
            page.click({"text": report_name, "within": row})
            page.wait_text("success", exact=False, timeout_ms=10_000)
            page.wait_text("failed", exact=False, timeout_ms=10_000)

            # Expand the success run row to load its artifact chip.
            ok_run_row = {"css": "tbody tr", "has": {"text": "42"}}
            page.click(ok_run_row)
            page.wait_for({"css": f'button[title="{report_name}.csv"]'}, timeout_ms=10_000)
        finally:
            page.unstub_api("GET", f"/api/reports/{created_id}/runs")
            page.unstub_api("GET", f"/api/reports/runs/{ok_run_id}")

        # Delete via More actions -> Delete -> ConfirmDialog.
        page.click({"css": 'button[aria-label="More actions"]', "within": row})
        page.click({"role": "menuitem", "name": "Delete"})
        confirm = {"role": "alertdialog"}
        page.wait_for(confirm, timeout_ms=10_000)
        page.click({"role": "button", "name": "Delete", "within": confirm})
        page.wait_for(confirm, gone=True, timeout_ms=15_000)
        page.wait_for(row, gone=True, timeout_ms=15_000)
        created_id = None
    finally:
        if created_id:
            expect(nano.api.delete(f"/api/reports/{created_id}"), 200, 204, 404)


def test_v25_upload_redirect_getting_started_and_prevalence_export(
    page: UiPage,
) -> None:
    """/upload & /enrichments/:id redirects, /getting-started checklist, /prevalence CSV export."""
    # 1. /upload redirects cleanly to /rules/lookup-tables (where CSV lookup upload lives).
    page.goto("/upload")
    page.wait_url(r"/rules/lookup-tables", timeout_ms=15_000)
    page.wait_for({"role": "heading", "name": uilib.rx(r"Lookup Tables")}, timeout_ms=15_000)

    # 1b. Legacy /enrichments/:id deep-links redirect cleanly into /marketplace.
    page.goto("/enrichments/threatfox")
    page.wait_url(r"/marketplace\?slug=threatfox", timeout_ms=15_000)
    page.goto("/enrichments/unknown_legacy_slug")
    page.wait_url(r"/marketplace$", timeout_ms=15_000)

    # 2. /getting-started renders setup progress bar and interactive checklist rows.
    page.goto("/getting-started")
    page.wait_for({"css": '[role="progressbar"]'}, timeout_ms=20_000)
    gs_text = page.main_text()
    for step_label in ("Team Setup", "Log Source", "Log Parser", "First Search"):
        assert step_label in gs_text, f"/getting-started missing checklist step {step_label!r}"

    # Verify clicking the First Search checklist CTA navigates to /search.
    first_search_row = {"css": "div.rounded-xl", "has": {"text": "First Search"}}
    page.click(
        {
            "role": "button",
            "name": uilib.rx(r"Configure|Review"),
            "within": first_search_row,
        }
    )
    page.wait_url(r"/search", timeout_ms=15_000)

    # 3. /prevalence — opens unified Baselines workspace on the Rarity tab + Bearer Blob CSV export.
    page.goto("/prevalence")
    page.wait_for(
        {"role": "heading", "name": uilib.rx(r"^Baselines$")},
        timeout_ms=20_000,
    )
    rarity_tab = {"role": "tab", "name": "Rarity", "exact": True}
    page.wait_for(rarity_tab, timeout_ms=10_000)
    assert page.attr(rarity_tab, "aria-selected") == "true", (
        "/prevalence should open the Baselines workspace on the Rarity tab"
    )
    page.wait_for({"css": 'button[aria-label="Time window"]'}, timeout_ms=10_000)
    export_btn = {"role": "button", "name": "Export"}
    page.wait_for(export_btn, timeout_ms=15_000)

    # Clicking Export uses authenticated Bearer fetch -> Blob download (never window.open).
    t0 = page.now_ms()
    fname, _csv_body = page.download(export_btn, timeout_ms=25_000)
    assert fname.endswith(".csv"), f"unexpected prevalence export filename: {fname!r}"
    exp_calls = [
        r
        for r in page.api_responses_since(t0)
        if "/api/prevalence/export" in r.get("url", "") and r.get("method") == "GET"
    ]
    assert any(int(r.get("status", 0)) == 200 for r in exp_calls), (
        f"expected 200 Bearer GET /api/prevalence/export; got {exp_calls}"
    )


def test_v25_retro_hunt_new_author_and_cleanup(
    page: UiPage,
    nano: Nano,
) -> None:
    """/rules/retro-hunt/new creates a retro-hunt rule, redirects to detail, and cleans up."""
    tag = uuid.uuid4().hex[:8]
    rule_name = f"v25-retro-hunt-{tag}"
    created_id: str | None = None

    try:
        page.goto("/rules/retro-hunt/new")
        page.wait_for({"testid": "retro-hunt-name"}, timeout_ms=20_000)
        page.fill(
            uilib.field({"testid": "retro-hunt-name"}, rule_name),
            uilib.field({"testid": "retro-hunt-description"}, "v2.5 E2E retro-hunt verification"),
            uilib.field({"testid": "retro-hunt-lookback"}, "14"),
            uilib.field({"testid": "retro-hunt-max-indicators"}, "100"),
        )
        page.select_native({"testid": "retro-hunt-severity"}, "medium")
        page.select_native({"testid": "retro-hunt-mode"}, "live")

        page.click({"role": "button", "name": "Create rule"})
        page.wait_url(r"/rules/retro-hunt/[0-9a-f-]+$", timeout_ms=20_000)
        m = re.search(r"/rules/retro-hunt/([0-9a-f-]+)$", page.url)
        assert m, f"expected redirect to /rules/retro-hunt/<id>, got {page.url}"
        created_id = m.group(1)

        page.wait_text(rule_name, exact=False, timeout_ms=15_000)
        page.wait_for({"role": "link", "name": "View hits"}, timeout_ms=10_000)
        page.wait_for({"role": "button", "name": "Saved"}, timeout_ms=10_000)
    finally:
        if created_id:
            expect(nano.api.delete(f"/api/detections/{created_id}"), 200, 204, 404)
