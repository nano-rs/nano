"""End-to-end browser + API security test for real-time/scheduled detections ->
alerts -> per-source RBAC isolation on nano/spool.

Marked `existing_target` so it runs cleanly against the live local nano/spool
stack (`scripts/e2e.sh run ui --target existing -- -k test_spool_detections_and_source_scope_rbac_ui`)
as well as deployed environments.

Verifies:
1. Two isolated log sources (`src_a` open, `src_b` restricted) receive live
   events over `:18080/ingest` carrying a shared marker plus source-unique
   users (`user_a`, `user_b`) and IP (`ip_b`).
2. Two detection rules (`rule_a` and `rule_b`, mode=`alerting`) trigger and
   produce real alerts visible in the `/alerts` UI for admin.
3. A throwaway `granted` analyst (member of the group granted `src_b`) sees
   both `src_a` and `src_b` in Search, `stats`, Alerts, and `/alerts` UI
   (non-vacuous positive control).
4. A throwaway `restricted` analyst (same role, NOT granted `src_b`) sees
   ONLY `src_a` — zero leakage of `user_b`, `ip_b`, `rule_b`, or `alert_b`
   across Search, `stats`, Alerts list, `GET /api/alerts/{id}` (404, not 403),
   rule match stats, and real Chrome `/search` + `/alerts` views.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

import httpx
import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Journal, Nano, expect, row_text
from nano_e2e.rbac import edition_permissions, role_user, typeid_uuid
from nano_e2e.runid import route_key
from nano_e2e.stack import Stack
from nano_e2e.waits import DETECTION, eventually

pytestmark = pytest.mark.existing_target

ANALYST_PERMS = (
    "search:view",
    "search:execute",
    "alerts:view",
    "detections:view",
    "dashboards:view",
    "prevalence:view",
)


def _alerts(client: Nano, **params: Any) -> list[dict[str, Any]]:
    body = expect(client.api.get("/api/alerts", params={"limit": 200, **params}), 200)
    return body if isinstance(body, list) else body.get("alerts", [])


def _login_client(stack: Stack, email: str, password: str, journal: Journal) -> Nano:
    jwt = Nano(stack.api_url, stack.search_url, {}, Journal(None)).login(email, password)
    return Nano(stack.api_url, stack.search_url, {"Authorization": f"Bearer {jwt}"}, journal)


def test_spool_detections_and_source_scope_rbac_ui(
    stack: Stack,
    nano: Nano,
    ui: uilib.Driver,
    page: uilib.UiPage,
    artifact_dir,
    request,
    timeline,
) -> None:
    tag = secrets.token_hex(3)
    mark = f"e2e_detrbac_{tag}"
    rk_a = route_key(request.node.nodeid, f"detA{tag}")
    rk_b = route_key(request.node.nodeid, f"detB{tag}")
    user_a = f"open_usr_{tag}"
    user_b = f"secret_usr_{tag}"
    ip_b = "198.51.100.244"

    endpoint = expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    ingest_url = endpoint["nano_https_url"]

    src_a = nano.create_draft_source(name=rk_a, route_key=rk_a)
    src_b = nano.create_draft_source(name=rk_b, route_key=rk_b)
    cred_a: str | None = None
    cred_b: str | None = None
    cleanup_deletes: list[str] = []

    try:
        cred_a, tok_a = nano.issue_token(src_a["id"], name=f"det-a-{tag}")
        cred_b, tok_b = nano.issue_token(src_b["id"], name=f"det-b-{tag}")
        page.driver.register_secret(tok_a)
        page.driver.register_secret(tok_b)

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for rk, tok, usr, ip in (
            (rk_a, tok_a, user_a, "198.51.100.101"),
            (rk_b, tok_b, user_b, ip_b),
        ):
            payload = {
                "timestamp": now_iso,
                "user": usr,
                "src_ip": ip,
                "action": "suspicious_login",
                "message": f"{mark} suspicious login by {usr} from {ip}",
            }
            res = eventually(
                lambda p=payload, t=tok, r=rk: httpx.post(
                    ingest_url,
                    json=p,
                    headers={"Authorization": f"Bearer {t}", "X-Source-Type": r},
                    timeout=10,
                ),
                timeout=20,
                interval=1,
                desc=f"ingest into {rk}",
                ok=lambda resp: resp.status_code == 200,
            )
            assert res.status_code == 200, res.text

        eventually(
            lambda: nano.search(f'"{mark}"')["total_count"],
            timeout=30,
            interval=1.5,
            desc="both A and B events indexed in nano/spool",
            ok=lambda n: n >= 2,
        )
        timeline.step("events_indexed", rk_a=rk_a, rk_b=rk_b)

        # Create & trigger alerting rules for source A and source B.
        rules: dict[str, dict[str, Any]] = {}
        for key, rk in (("a", rk_a), ("b", rk_b)):
            rule = expect(
                nano.api.post(
                    "/api/rules",
                    json={
                        "name": f"e2e spool det {key} {tag}",
                        "description": "nano/spool detection + RBAC E2E",
                        "query": f'metadata.log_source="{rk}" "{mark}"',
                        "severity": "high",
                        "schedule_cron": "* * * * *",
                        "mode": "alerting",
                        "detection_mode": "scheduled",
                        "lookback_minutes": 15,
                    },
                ),
                200,
                201,
            )
            rules[key] = rule
            cleanup_deletes.append(f"/api/rules/{rule['id']}")
            expect(nano.api.post(f"/api/rules/{rule['id']}/trigger"), 200)

        alert_a = eventually(
            lambda: _alerts(nano, rule_id=rules["a"]["id"]),
            timeout=DETECTION,
            interval=3,
            desc="alert for source A",
            ok=bool,
        )[0]
        alert_b = eventually(
            lambda: _alerts(nano, rule_id=rules["b"]["id"]),
            timeout=DETECTION,
            interval=3,
            desc="alert for source B",
            ok=bool,
        )[0]
        timeline.step("alerts_fired", alert_a=alert_a["id"], alert_b=alert_b["id"])

        # Admin browser view on /alerts must show the fired rule alert.
        page.goto("/alerts")
        page.wait_text(rules["a"]["name"], exact=False, timeout_ms=45_000)
        page.screenshot("spool-detections-admin-alerts.png", full_page=False)

        # Check if source-scopes endpoint is available on this edition/stack.
        restrict_resp = nano.api.post(
            "/api/source-scopes/restricted",
            json={"source_type": rk_b, "description": f"nano/spool E2E restricted {tag}"},
        )
        if restrict_resp.status_code in (403, 404, 501):
            timeline.step("source_scopes_unavailable_on_edition", status=restrict_resp.status_code)
            return
        assert restrict_resp.status_code in (200, 201), restrict_resp.text
        cleanup_deletes.append(f"/api/source-scopes/restricted/{rk_b}")

        perms = edition_permissions(nano.api, ANALYST_PERMS, stack.edition)
        role = expect(
            nano.api.post(
                "/api/roles",
                json={"name": f"e2e-spool-scope-{tag}", "description": "e2e", "permissions": perms},
            ),
            200,
            201,
        )
        cleanup_deletes.append(f"/api/roles/{role['id']}")

        with (
            role_user(stack, f"spool-granted-{tag}", [str(role["id"])], Journal(artifact_dir / "granted.jsonl")) as granted,
            role_user(stack, f"spool-restricted-{tag}", [str(role["id"])], Journal(artifact_dir / "restricted.jsonl")) as restricted,
        ):
            gid = typeid_uuid(granted.group_id)
            expect(
                nano.api.post("/api/source-scopes/grants", json={"source_type": rk_b, "group_id": gid}),
                200,
                201,
            )
            g_client = _login_client(stack, granted.email, granted.password, Journal(artifact_dir / "granted-api.jsonl"))
            r_client = _login_client(stack, restricted.email, restricted.password, Journal(artifact_dir / "restricted-api.jsonl"))
            try:
                # Positive control: granted sees BOTH open A and restricted B (raw events + Detection Findings).
                eventually(
                    lambda: g_client.search(f'class_uid!=2004 "{mark}"')["total_count"],
                    timeout=30,
                    interval=1,
                    desc="granted analyst sees A+B raw events",
                    ok=lambda n: n == 2,
                )
                eventually(
                    lambda: g_client.search(f'class_uid=2004 "{mark}"')["total_count"],
                    timeout=30,
                    interval=1,
                    desc="granted analyst sees A+B Detection Findings",
                    ok=lambda n: n >= 2,
                )
                assert any(a["id"] == alert_b["id"] for a in _alerts(g_client)), "granted analyst missing B alert"

                # Restricted analyst: sees A ONLY — zero leak of B in raw events, Detection Findings, stats, or alerts.
                eventually(
                    lambda: r_client.search(f'class_uid!=2004 "{mark}"')["total_count"],
                    timeout=30,
                    interval=1,
                    desc="restricted analyst sees A raw event only",
                    ok=lambda n: n == 1,
                )
                r_all_rows_json = json.dumps(r_client.rows(f'"{mark}"', limit=50))
                assert user_a in r_all_rows_json, "restricted analyst lost open source A"
                assert user_b not in r_all_rows_json and ip_b not in r_all_rows_json, f"LEAK in search: {r_all_rows_json[:400]}"

                r_findings_json = json.dumps(r_client.rows(f'class_uid=2004 "{mark}"', limit=50))
                assert user_b not in r_findings_json and ip_b not in r_findings_json and rules["b"]["name"] not in r_findings_json, (
                    f"LEAK in Detection Findings: {r_findings_json[:400]}"
                )

                r_stats_json = json.dumps(r_client.rows(f'"{mark}" | stats count by metadata.log_source'))
                assert rk_b not in r_stats_json, f"LEAK in stats: {r_stats_json[:400]}"

                r_alerts = _alerts(r_client)
                assert not any(a["id"] == alert_b["id"] for a in r_alerts), "LEAK: B alert listed for restricted analyst"
                assert rules["b"]["name"] not in json.dumps(r_alerts), "LEAK: B rule name in restricted alert list"
                detail_b = r_client.api.get(f"/api/alerts/{alert_b['id']}")
                assert detail_b.status_code == 404, f"expected 404 for restricted alert detail, got {detail_b.status_code}"

                # Real browser session as restricted analyst: verify /search and /alerts UI show A and zero B.
                r_page = uilib.UiPage.open(ui, artifact_dir / "restricted-ui", name="restricted")
                r_failed = True
                try:
                    uilib.login(r_page, restricted.email, restricted.password)
                    uilib.run_search(r_page, f'class_uid!=2004 "{mark}"')
                    assert uilib.results_count(r_page) == 1
                    search_txt = r_page.main_text()
                    assert user_b not in search_txt and ip_b not in search_txt, "LEAK in restricted Search UI"

                    r_page.goto("/alerts")
                    r_page.wait_text(rules["a"]["name"], exact=False, timeout_ms=30_000)
                    alerts_txt = r_page.main_text()
                    assert rules["b"]["name"] not in alerts_txt and user_b not in alerts_txt, "LEAK in restricted Alerts UI"
                    r_page.screenshot("spool-restricted-alerts-clean.png", full_page=False)
                    r_failed = False
                finally:
                    try:
                        r_page.end_session()
                    except Exception:
                        pass
                    r_page.finish(r_failed)

                timeline.step("source_scope_rbac_verified", open=rk_a, restricted=rk_b)
            finally:
                g_client.close()
                r_client.close()
    finally:
        for path in reversed(cleanup_deletes):
            nano.api.delete(path)
        if cred_a:
            nano.api.post(f"/api/ingest-tokens/{cred_a}/revoke")
        if cred_b:
            nano.api.post(f"/api/ingest-tokens/{cred_b}/revoke")
        nano.delete_source(src_a["id"])
        nano.delete_source(src_b["id"])
