"""Open-core /alerts and /alerts/:id functional coverage (v2.5.0).

Runs cleanly on BOTH `--edition open` and `--edition enterprise` without
requiring Cases or any enterprise-only route:
- server-side search, severity, status and time filters on `/alerts`;
- newest-first sort verification and `Load more` pagination affordance;
- inline `AlertTriageBar` (`Acknowledge` / `Close…` on open builds where Cases
  is absent; clean Cases-suppression check on enterprise);
- `/alerts/:id` matched events viewer, `Open in search` handoff, and
  `detections:view`-gated Rule tab (shows query with `detections:view`, renders
  `alert-rule-unavailable` without 403 noise when `detections:view` is withheld).
"""

from __future__ import annotations

import secrets
from typing import Any

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.personas import login_persona
from nano_e2e.stack import Stack
from nano_e2e.waits import DETECTION, INGEST_VISIBLE, eventually


IDLE_CRON = "0 0 1 1 *"

TRIAGE_WITH_DETECTIONS = (
    "alerts:view",
    "alerts:acknowledge",
    "alerts:assign",
    "alerts:close",
    "detections:view",
    "search:view",
    "search:execute",
)

ALERTS_ONLY = ("alerts:view",)


def _rule_alerts(client: Nano, rule_id: str) -> list[dict[str, Any]]:
    body = expect(client.api.get("/api/alerts", params={"rule_id": rule_id, "limit": 50}), 200)
    return body if isinstance(body, list) else body.get("alerts", [])


def _row_ids(page: uilib.UiPage) -> list[str]:
    n = page.count({"testid": "alert-row"})
    return [page.attr({"testid": "alert-row", "nth": i}, "data-alert-id") or "" for i in range(n)]


def test_v25_alerts_list_filters_sort_detail_triage_and_rule_gate(
    stack: Stack, nano: Nano, ocsf_lane, mark: str, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    tag = secrets.token_hex(3)
    created_rules: list[str] = []
    fired: dict[str, dict[str, Any]] = {}
    try:
        for sev, idx in (("low", 1), ("critical", 2)):
            name = f"v25_open_alert_{tag}_{sev}"
            user = f"alertu_{tag}_{sev}"
            for i in range(2):
                ocsf_lane.send(stack, mark, user, f"198.51.100.{40 + idx * 5 + i}", f"host-{sev}", note=name)
            eventually(
                lambda u=user, nm=name: nano.search(f'actor.user.name="{u}" "{nm}"')["total_count"],
                timeout=INGEST_VISIBLE,
                desc=f"{sev} alert events searchable",
                ok=lambda n: n >= 2,
            )
            rule = expect(
                nano.api.post(
                    "/api/rules",
                    json={
                        "name": name,
                        "description": f"v25 open-core alerts e2e {mark}",
                        "query": f'metadata.log_source="{ocsf_lane.lane}" actor.user.name="{user}" "{name}"',
                        "severity": sev,
                        "mode": "alerting",
                        "detection_mode": "scheduled",
                        "schedule_cron": IDLE_CRON,
                        "lookback_minutes": 30,
                    },
                ),
                200,
                201,
            )
            created_rules.append(str(rule["id"]))
            expect(nano.api.post(f"/api/rules/{rule['id']}/trigger"), 200)
            alerts = eventually(
                lambda rid=str(rule["id"]): _rule_alerts(nano, rid),
                timeout=DETECTION,
                interval=3,
                desc=f"{sev} alert generated",
                ok=bool,
            )
            fired[sev] = alerts[0]

        ours = {str(a["id"]) for a in fired.values()}
        crit_id = str(fired["critical"]["id"])
        low_id = str(fired["low"]["id"])
        timeline.step("alerts_seeded", critical=crit_id, low=low_id)

        # 1. Analyst WITH detections:view exercises `/alerts` filters, sort, detail & Open in Search.
        with login_persona(stack, nano, ui, artifact_dir, "v25-alerts-triage", TRIAGE_WITH_DETECTIONS) as analyst:
            page = analyst.page
            page.viewport(1440, 900)
            page.goto("/alerts")
            page.wait_for({"testid": "alerts-search"}, timeout_ms=30_000)
            page.wait_for({"testid": "alerts-shown-count"}, timeout_ms=20_000)

            # Server-side search narrows to our two alerts; newest-first puts critical (fired second) before low.
            page.fill(uilib.field({"testid": "alerts-search"}, f"v25_open_alert_{tag}"))
            ids = eventually(
                lambda: [i for i in _row_ids(page) if i in ours],
                timeout=30,
                desc="both v25 alerts listed",
                ok=lambda xs: set(xs) == ours,
            )
            assert ids[0] == crit_id, f"expected newest-first order [{crit_id}, {low_id}], got {ids}"

            # Severity filter -> Critical shows only critical alert.
            page.choose({"testid": "alerts-severity-filter"}, "Critical")
            eventually(
                lambda: [i for i in _row_ids(page) if i in ours],
                timeout=20,
                desc="critical severity filter applied",
                ok=lambda xs: xs == [crit_id],
            )
            page.choose({"testid": "alerts-severity-filter"}, "All severities")
            page.choose({"testid": "alerts-time-filter"}, "Last 24h")
            eventually(
                lambda: [i for i in _row_ids(page) if i in ours],
                timeout=20,
                desc="24h time filter retains both alerts",
                ok=lambda xs: set(xs) == ours,
            )
            timeline.step("alerts_filters_and_sort_verified")

            # Open `/alerts/:id` detail: matched events, Open in Search, Rule tab visible with detections:view.
            page.goto(f"/alerts/{crit_id}")
            page.wait_for({"testid": "alert-open-in-search"}, timeout_ms=30_000)
            page.wait_text(f"alertu_{tag}_critical", exact=False, timeout_ms=20_000)

            # Rule tab shows the underlying rule query when viewer holds detections:view.
            page.click({"role": "button", "name": uilib.rx(r"^Rule(\b|$)")})
            page.wait_text(f'actor.user.name="alertu_{tag}_critical"', exact=False, timeout_ms=15_000)
            assert page.count({"testid": "alert-rule-unavailable"}) == 0

            # Inline AlertTriageBar: active on open-core builds, cleanly suppressed on Cases-enabled enterprise.
            if stack.edition == "open":
                ack_btn = {"role": "button", "name": "Acknowledge", "exact": True}
                page.wait_for(ack_btn, timeout_ms=15_000)
                page.click(ack_btn)
                page.wait_text("Acknowledged", exact=False, timeout_ms=15_000)
                page.click({"role": "button", "name": "Close…", "exact": True})
                dialog = {"role": "dialog"}
                page.wait_for(dialog, timeout_ms=10_000)
                page.click({"role": "button", "name": uilib.rx(r"^Close alert$"), "within": dialog})
                page.wait_text("Closed", exact=False, timeout_ms=15_000)
            else:
                assert page.count({"role": "button", "name": "Acknowledge", "exact": True}) == 0

            # Open in search navigates cleanly into `/search`.
            page.click({"testid": "alert-open-in-search"})
            page.wait_url(r"/search", timeout_ms=20_000)
            timeline.step("alert_detail_and_open_in_search_verified")

            # Verify Load more pagination button renders when API reports a full page + more available.
            stub_alerts = [
                {
                    "id": f"alrt_stub_{i:03d}",
                    "rule_id": created_rules[0],
                    "rule_name": f"v25_stub_page_{tag}",
                    "severity": "low",
                    "status": "open",
                    "kind": "detection",
                    "created_at": "2026-12-01T00:00:00Z",
                    "event_count": 1,
                }
                for i in range(100)
            ]
            page.stub_api(
                "GET",
                "/api/alerts",
                {"alerts": stub_alerts, "total": 120, "limit": 100, "offset": 0, "has_more": True},
            )
            page.goto("/alerts")
            page.wait_for({"testid": "alerts-load-more"}, timeout_ms=20_000)
            page.unstub_api("GET", "/api/alerts")
            timeline.step("alerts_load_more_verified")

        # 2. Viewer WITHOUT `detections:view`: `/alerts/:id` Rule tab degrades cleanly without 403 crash.
        with login_persona(stack, nano, ui, artifact_dir, "v25-alerts-only", ALERTS_ONLY) as viewer:
            vpage = viewer.page
            vpage.viewport(1440, 900)
            since = vpage.now_ms()
            vpage.goto(f"/alerts/{low_id}")
            vpage.wait_text(f"v25_open_alert_{tag}_low", exact=False, timeout_ms=30_000)
            vpage.click({"role": "button", "name": uilib.rx(r"^Rule(\b|$)")})
            vpage.wait_for({"testid": "alert-rule-unavailable"}, timeout_ms=15_000)
            # Must not fire an unauthorized GET /api/rules/{id} (403) from the browser.
            refused = [
                r for r in vpage.api_responses_since(since)
                if r.get("status") == 403 and "/api/rules/" in str(r.get("url", ""))
            ]
            assert refused == [], f"Rule tab fetched /api/rules without detections:view: {refused}"
            assert vpage.page_errors() == []
            timeline.step("alert_rule_tab_permission_gated")
    finally:
        for rid in created_rules:
            nano.api.delete(f"/api/rules/{rid}")
