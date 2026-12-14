"""v2.5.0 Rule Matches aggregate overhaul, ?version= deep-link, info severity & TestDrawer (open-core).

Covers v2.5.0-rc.15 Rule Matches & Rule Editor improvements:
- Aggregate rule (`metadata.log_source="..." | stats count by actor.user.name | where count >= 2`)
  triggered and inspected at `/rules/:id/matches`: verifies structured aggregate
  envelope (UTC timestamps, formatted counts/entity summary, zero raw internal
  `_*` keys such as `_match_kind` / `_nano_*` in the analyst grid);
- "Open in search" handoff carries a bounded time window (`start` & `end`);
- Rule logic tab shows NPL query + `Pipeline` chips and links version history
  rows via `?version=<id>` to `/rules/editor/:id`, opening the Versions tab on
  that version;
- Authoring an `informational` severity rule in `/rules/editor/new` and opening
  the `TestDrawer` with OCSF preview formatting and `dataset: signals` routing.
"""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlparse

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.personas import login_persona
from nano_e2e.stack import Stack
from nano_e2e.waits import DETECTION, INGEST_VISIBLE, eventually


DE_PERMS = (
    "search:view",
    "search:execute",
    "detections:view",
    "detections:create",
    "detections:edit",
    "detections:promote",
    "alerts:view",
)
EDITOR = {"role": "textbox", "name": "Detection rule editor", "exact": True}
STATUS = {"testid": "rule-validation-status"}
IDLE_CRON = "0 0 1 1 *"


def _matches(client: Nano, rule_id: str) -> dict[str, Any]:
    return expect(client.api.get(f"/api/rules/{rule_id}/matches", params={"limit": 50}), 200)


def _query_params(url: str) -> dict[str, str]:
    parsed = urlparse(url)
    raw = parsed.fragment or parsed.query
    return {k: v[0] for k, v in parse_qs(raw).items()}


def test_v25_aggregate_rule_matches_envelope_open_in_search_and_version_deeplink(
    stack: Stack, nano: Nano, ocsf_lane, mark: str, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    tag = secrets.token_hex(3)
    user = f"agg_{tag}"
    for i in range(3):
        ocsf_lane.send(stack, mark, user, f"198.51.100.{20 + i}", f"agg-host-{i}", note=f"agg_{tag} seq={i}")
    eventually(
        lambda: nano.search(f'metadata.log_source="{ocsf_lane.lane}" "{mark}" "agg_{tag}"')["total_count"],
        timeout=INGEST_VISIBLE,
        desc="aggregate seed events searchable",
        ok=lambda n: n >= 3,
    )

    agg_query = (
        f'metadata.log_source="{ocsf_lane.lane}" "{mark}" "agg_{tag}" '
        "| stats count by actor.user.name | where count >= 2"
    )
    rule = expect(
        nano.api.post(
            "/api/rules",
            json={
                "name": f"v25_agg_rule_{tag}",
                "description": f"v25 aggregate matches e2e {mark}",
                "query": agg_query,
                "severity": "medium",
                "mode": "live",
                "detection_mode": "scheduled",
                "schedule_cron": IDLE_CRON,
                "lookback_minutes": 30,
            },
        ),
        200,
        201,
    )
    rule_id = str(rule["id"])
    try:
        # Create a v2 edit so Version history has >= 2 versions to deep-link from Rule logic.
        expect(
            nano.api.put(
                f"/api/rules/{rule_id}",
                json={"description": f"v25 aggregate matches e2e {mark} (v2)"},
            ),
            200,
        )
        expect(nano.api.post(f"/api/rules/{rule_id}/trigger"), 200)
        matches_body = eventually(
            lambda: _matches(nano, rule_id),
            timeout=DETECTION,
            interval=3,
            desc="aggregate rule match recorded",
            ok=lambda body: int(body.get("total") or 0) >= 1 and bool(body.get("matches")),
        )
        timeline.step("aggregate_match_recorded", rule_id=rule_id, total=matches_body.get("total"))

        with login_persona(stack, nano, ui, artifact_dir, "v25-matches-de", DE_PERMS) as persona:
            page = persona.page
            page.viewport(1440, 900)
            page.goto(f"/rules/{rule_id}/matches")
            page.wait_for({"testid": "matches-total"}, timeout_ms=30_000)
            assert int(page.texts({"testid": "matches-total"})[0].replace(",", "")) >= 1

            # Verify structured aggregate detail: entity summary, UTC timestamps,
            # NPL Rule conditions + Pipeline chips, and zero raw internal `_*` keys.
            page.wait_text(user, exact=False, timeout_ms=20_000)
            body_text = page.main_text()
            assert "Rule conditions" in body_text, "Rule conditions card missing on /rules/:id/matches"
            assert "Pipeline" in body_text, "Pipeline stages missing on aggregate match detail"
            assert "UTC" in body_text or re.search(r"20\d{2}-\d{2}-\d{2}", body_text), (
                "expected UTC timestamp on aggregate match detail"
            )
            for internal_key in ("_match_kind", "_nano_window_start_ms", "_nano_window_end_ms"):
                assert internal_key not in body_text, f"internal key {internal_key} leaked into Matches grid"
            timeline.step("aggregate_matches_envelope_clean")

            # Rule logic tab -> click version row -> deep-links with `?version=<id>` into /rules/editor/:id.
            page.click({"role": "button", "name": uilib.rx(r"^Rule logic")})
            page.wait_for({"testid": "rule-config-strip"}, timeout_ms=15_000)
            assert "stats count by actor.user.name" in page.main_text()
            version_btn = {"role": "button", "name": uilib.rx(r"^v1\b")}
            page.wait_for(version_btn, timeout_ms=15_000)
            page.click(version_btn)
            page.wait_url(rf"/rules/editor/{re.escape(rule_id)}\?version=", timeout_ms=20_000)
            page.wait_for({"testid": "rule-version-v1"}, timeout_ms=20_000)
            timeline.step("version_deeplink_verified", url=page.url)

            # Back to `/rules/:id/matches` -> "Open in search" carries a bounded window.
            page.goto(f"/rules/{rule_id}/matches")
            page.wait_for({"testid": "matches-total"}, timeout_ms=30_000)
            page.click({"role": "button", "name": "Open in search", "exact": True})
            page.wait_url(r"/search", timeout_ms=20_000)
            params = _query_params(page.url)
            assert params.get("q"), f"Open in search lost query: {page.url}"
            assert params.get("start") and params.get("end"), f"Open in search missing bounded window: {page.url}"
            timeline.step("open_in_search_bounded", start=params.get("start"), end=params.get("end"))
    finally:
        nano.api.delete(f"/api/rules/{rule_id}")


def test_v25_informational_severity_and_test_drawer_signals_dataset(
    stack: Stack, nano: Nano, ocsf_lane, mark: str, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    tag = secrets.token_hex(3)
    user = f"info_{tag}"
    ocsf_lane.send(stack, mark, user, "198.51.100.77", "info-host", note=f"info_{tag}")
    eventually(
        lambda: nano.search(f'actor.user.name="{user}"')["total_count"],
        timeout=INGEST_VISIBLE,
        desc="informational seed event searchable",
        ok=lambda n: n >= 1,
    )

    rule_name = f"v25_info_rule_{tag}"
    yaml_body = "\n".join(
        [
            "---",
            f"title: {rule_name}",
            f'description: "v25 informational severity + TestDrawer e2e {mark}"',
            "author: nano-e2e",
            "severity: informational",
            "mode: staging",
            "detection_mode: scheduled",
            "schedule: 0 0 1 1 *",
            "lookback: 30m",
            "---",
            "",
            f'metadata.log_source="{ocsf_lane.lane}" actor.user.name="{user}"',
        ]
    )

    created_id: str | None = None
    try:
        with login_persona(stack, nano, ui, artifact_dir, "v25-info-de", DE_PERMS) as persona:
            page, client = persona.page, persona.client
            page.viewport(1440, 900)
            page.goto("/rules/editor/new")
            page.wait_for(EDITOR, timeout_ms=30_000)
            page.editor_fill(EDITOR, yaml_body)
            page.wait_attr(STATUS, "data-status", "valid", timeout_ms=30_000)

            # Open TestDrawer and verify OCSF event preview matches our seeded event.
            page.click({"role": "button", "name": "Test rule", "exact": True})
            drawer = {"role": "dialog", "name": "Test rule drawer", "exact": True}
            page.wait_for(drawer, timeout_ms=15_000)
            eventually(
                lambda: page.attr({"testid": "test-rule-matched"}, "data-running"),
                timeout=30,
                interval=0.5,
                desc="test drawer run finished",
                ok=lambda v: v == "false",
            )
            assert int(page.texts({"testid": "test-rule-matched"})[0].replace(",", "")) >= 1
            assert user in " ".join(page.texts(drawer))
            page.press_key(drawer, "Escape")

            # Create the informational rule and confirm API persisted severity == informational.
            page.click({"role": "button", "name": "Create rule", "exact": True})
            page.wait_url(r"/rules/editor/(?!new)[^/?#]+", timeout_ms=30_000)
            created_id = urlparse(page.url).path.rstrip("/").split("/")[-1]
            persisted = expect(client.api.get(f"/api/rules/{created_id}"), 200)
            assert persisted.get("severity") == "informational", persisted
            timeline.step("informational_rule_created", rule_id=created_id)

            # Verify `dataset: signals` authoring validates and routes cleanly through TestDrawer.
            signals_yaml = "\n".join(
                [
                    "---",
                    f"title: v25_signals_probe_{tag}",
                    'description: "dataset=signals TestDrawer check"',
                    "severity: informational",
                    "dataset: signals",
                    "mode: staging",
                    "detection_mode: scheduled",
                    "schedule: 0 0 1 1 *",
                    "lookback: 30m",
                    "---",
                    "",
                    "*",
                ]
            )
            page.goto("/rules/editor/new")
            page.wait_for(EDITOR, timeout_ms=30_000)
            page.editor_fill(EDITOR, signals_yaml)
            page.wait_attr(STATUS, "data-status", "valid", timeout_ms=30_000)
            page.click({"role": "button", "name": "Test rule", "exact": True})
            page.wait_for(drawer, timeout_ms=15_000)
            eventually(
                lambda: page.attr({"testid": "test-rule-matched"}, "data-running"),
                timeout=30,
                interval=0.5,
                desc="signals test drawer finished",
                ok=lambda v: v == "false",
            )
            assert page.count({"testid": "test-rule-error"}) == 0, page.texts({"testid": "test-rule-error"})
            timeline.step("signals_dataset_test_drawer_ok")
    finally:
        if created_id:
            nano.api.delete(f"/api/rules/{created_id}")
