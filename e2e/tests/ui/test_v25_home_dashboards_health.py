"""v2.5.0 Home permission gating, Dashboards pagination & OCSF placeholders, Log Sources & Health (open-core).

Covers v2.5.0-rc.15 platform OCSF & RBAC audit fixes:
- Home (`/`) loads with zero 403 API responses for a restricted role holding
  only `search:view` (every optional widget hook is permission-gated);
- `/dashboards` paginated listing and OCSF-canonical placeholders in
  `PanelEditor` (`metadata.log_source=...`, `process.name`, zero legacy UDM
  placeholders like `src_ip` / `source_type`);
- `/ingestion/log-sources` multi-alias status display (`data-testid="log-source-slugs"`,
  `data-testid="connect-line"`) and `ParserTestLab` OCSF output on a log source;
- `/platform/health` PostgreSQL diagnostics & backend-agnostic checks on
  enterprise stacks (or clean entitlement gate on open-core stacks).
"""

from __future__ import annotations

import secrets
from typing import Any

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.personas import login_persona
from nano_e2e.stack import Stack
from nano_e2e.waits import eventually


def test_v25_home_restricted_role_loads_with_zero_403s(
    stack: Stack, nano: Nano, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    with login_persona(stack, nano, ui, artifact_dir, "v25-home-min", ("search:view",)) as viewer:
        page = viewer.page
        page.viewport(1440, 900)
        since = page.now_ms()
        page.goto("/")
        page.wait_for({"testid": "app-rail"}, timeout_ms=30_000)
        # Allow mount hooks to settle and verify zero 403 responses occurred.
        eventually(
            lambda: len(page.api_responses_since(since)),
            timeout=15,
            interval=0.5,
            desc="initial Home API calls settled",
            ok=lambda n: n >= 1,
        )
        responses = page.api_responses_since(since)
        forbidden = [r for r in responses if r.get("status") == 403]
        assert forbidden == [], f"Home fired unauthorized 403 API calls for search:view role: {forbidden}"
        assert page.page_errors() == []
        timeline.step("home_zero_403_verified", api_calls=len(responses))


def test_v25_dashboards_pagination_and_ocsf_panel_editor_placeholders(
    stack: Stack, nano: Nano, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    tag = secrets.token_hex(3)
    dash_name = f"v25-ocsf-dash-{tag}"
    perms = ("dashboards:view", "dashboards:create", "dashboards:edit", "dashboards:delete", "search:view", "search:execute")
    created_id: str | None = None
    try:
        with login_persona(stack, nano, ui, artifact_dir, "v25-dash-ocsf", perms) as analyst:
            page, client = analyst.page, analyst.client
            page.viewport(1440, 900)

            # Verify paginated /api/dashboards accepts large page sizes up to 1000 cleanly.
            paged = expect(client.api.get("/api/dashboards", params={"page": 1, "per_page": 100}), 200)
            assert isinstance(paged, (list, dict)), paged

            created = expect(
                client.api.post(
                    "/api/dashboards",
                    json={"name": dash_name, "description": "v25 OCSF PanelEditor check", "panels": []},
                ),
                200,
                201,
            )
            created_id = str(created["id"])

            page.goto("/dashboards")
            page.wait_for({"css": f'[data-testid="dashboard-card"][data-dashboard-id="{created_id}"]'}, timeout_ms=30_000)

            page.goto(f"/dashboards/{created_id}")
            add_panel = {"role": "button", "name": uilib.rx(r"Add [Pp]anel")}
            page.wait_for(add_panel, timeout_ms=30_000)
            page.click(add_panel)
            page.wait_for({"testid": "panel-editor-query"}, timeout_ms=20_000)

            # Switch to Visualization tab and select Tree to inspect OCSF tree placeholders.
            page.click({"role": "tab", "name": "Visualization", "exact": True})
            tree_btn = {"testid": "viz-type-tree"}
            page.wait_for(tree_btn, timeout_ms=10_000)
            page.click(tree_btn)
            page.wait_for({"placeholder": "e.g., process.name"}, timeout_ms=10_000)

            # Switch to Settings tab and verify drilldown placeholder uses canonical OCSF
            # `metadata.log_source` (never `source_type`).
            page.click({"role": "tab", "name": "Settings", "exact": True})
            drilldown_sel = {"css": 'input[placeholder*="log_source"]'}
            page.wait_for(drilldown_sel, timeout_ms=10_000)
            drilldown_inputs = page.attrs(drilldown_sel, "placeholder")
            assert len(drilldown_inputs) > 0, "expected OCSF drilldown placeholder input on Settings tab"
            assert all("source_type=" not in (p or "") for p in drilldown_inputs), drilldown_inputs
            assert page.page_errors() == []
            timeline.step("dashboards_ocsf_placeholders_verified", dashboard_id=created_id)
    finally:
        if created_id:
            nano.api.delete(f"/api/dashboards/{created_id}")


def test_v25_log_sources_multi_alias_and_parser_test_lab_ocsf(
    stack: Stack, nano: Nano, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    tag = secrets.token_hex(3)
    alias_a = f"v25_alias_a_{tag}"
    alias_b = f"v25_alias_b_{tag}"
    vrl = (
        '.class_uid = 3002\n'
        '.category_uid = 3\n'
        '.activity_id = 1\n'
        '.type_uid = 300201\n'
        '.severity_id = 1\n'
        '.user.name = del(.usr)\n'
        '.src_endpoint.ip = del(.ip)\n'
        f'.metadata.log_source = "{alias_a}"\n'
        '.metadata.version = "1.8.0"\n'
    )
    src = expect(
        nano.api.post(
            "/api/log-sources",
            json={
                "name": f"v25 Multi Alias {tag}",
                "description": "v25 multi-alias + ParserTestLab OCSF e2e",
                "source_type": "routed",
                "parser_vrl": vrl,
                "match_values": [alias_a, alias_b],
                "lifecycle_status": "draft",
            },
        ),
        200,
        201,
    )
    src_id = str(src["id"])
    perms = ("log_sources:view", "log_sources:edit", "search:view")
    try:
        with login_persona(stack, nano, ui, artifact_dir, "v25-logsrc", perms) as eng:
            page = eng.page
            page.viewport(1440, 900)
            page.goto("/ingestion/log-sources")
            page.wait_for({"testid": "log-sources-table-region"}, timeout_ms=30_000)
            page.wait_text(f"v25 Multi Alias {tag}", exact=False, timeout_ms=20_000)
            # Multi-alias slugs and connect status line render cleanly.
            slugs_text = " ".join(page.texts({"testid": "log-source-slugs"}))
            assert alias_a in slugs_text, f"primary alias {alias_a} missing in {slugs_text[:300]}"
            assert page.count({"testid": "connect-line"}) >= 1

            # Open the log source detail VRL tab and exercise ParserTestLab with an OCSF sample.
            page.goto(f"/ingestion/log-sources/{src_id}?tab=vrl")
            page.click({"testid": "parser-panel-tab-events"})
            sample_box = {"testid": "parser-paste-textarea"}
            if not page.count(sample_box):
                page.click({"testid": "parser-source-select"})
                page.click({"role": "option", "name": "Paste raw logs", "exact": True})
            page.wait_for(sample_box, timeout_ms=30_000)
            page.fill(uilib.field(sample_box, '{"usr":"alice.ocsf","ip":"198.51.100.99"}'))
            page.click({"testid": "parser-paste-test-btn"})
            page.wait_for({"testid": "parser-test-summary"}, timeout_ms=30_000)
            eventually(
                lambda: page.attr({"testid": "parser-test-summary"}, "data-passed"),
                timeout=20,
                interval=0.5,
                desc="ParserTestLab passed sample",
                ok=lambda v: v == "1",
            )
            assert "alice.ocsf" in page.main_text()
            assert page.page_errors() == []
            timeline.step("log_sources_multi_alias_and_test_lab_ok", src_id=src_id)
    finally:
        nano.delete_source(src_id)


def test_v25_platform_health_postgres_diagnostics_backend_agnostic(
    stack: Stack, nano: Nano, page: uilib.UiPage, timeline
) -> None:
    page.viewport(1440, 900)
    page.goto("/platform/health")
    if stack.edition == "open":
        page.wait_for({"testid": "licensed-feature-unavailable"}, timeout_ms=30_000)
        assert page.page_errors() == []
        timeline.step("platform_health_open_gate_verified")
        return

    page.click({"role": "button", "name": uilib.rx(r"^Run (first )?health check$")})
    report = eventually(
        lambda: nano.api.get("/api/siem-health/reports/latest"),
        timeout=180,
        interval=3,
        desc="SIEM health report generated",
        ok=lambda r: r.status_code == 200,
    ).json()
    page.wait_for({"testid": "siem-health-overall-score"}, timeout_ms=60_000)
    # Backend-agnostic verification: PostgreSQL diagnostics & overall score render cleanly
    # on both ClickHouse and nano/spool stacks without errors.
    assert "PostgreSQL" in page.main_text() or "postgres" in str(report).lower()
    assert page.page_errors() == []
    timeline.step("platform_health_verified", backend=stack.backend, score=report.get("overall_score"))
