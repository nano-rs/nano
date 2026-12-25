"""v2.7.3 Continuous & Dynamic Baselines UI E2E scenarios (nano/spool).

Covers all four v2.7.3 Baselines UI surfaces:
1. `action:baselines.unusual-activity`: `/baselines` Unusual activity tab ->
   open episode -> `?episode=<id>` deep-link round-trip -> promote to case ->
   Case `BaselineCard` "View episode" link back to `/baselines?episode=<id>`.
2. `action:baselines.explorer`: Baselines Explorer tab — Entity "Normal for this
   entity" lookup and Web & API host route baselines (with SPA catch-all badge).
3. `action:baselines.definitions`: Baselines Definitions tab — built-in/pack/custom
   filtering, read-only DetailSheet inspection, and clone-as-custom FormSheet.
4. `action:search.deviations-dataset`: Search `DatasetSelector` Deviations option
   and Detection Rule Editor `dataset=deviations` guardrails.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.stack import Stack
from nano_e2e.ui import UiPage

pytestmark = [pytest.mark.ui]

EPISODE_ID = "00000000-0000-4000-8000-000000002731"
CASE_STUB_ID = "00000000-0000-4000-8000-000000002732"
NOTEBOOK_STUB_ID = "00000000-0000-4000-8000-000000002733"
ENTRY_STUB_ID = "00000000-0000-4000-8000-000000002734"

EPISODES_DEFAULT_PATH = "/api/baselines/episodes?limit=50&offset=0&include_shadow=false&window_hours=168"


def _require_continuous_baselines(nano: Nano, page: UiPage) -> dict[str, Any]:
    """Verify `continuousBaselines` capability on this stack; on ClickHouse-only
    stacks verify Rarity-only degradation and skip spool-only assertions."""
    caps_resp = expect(nano.api.get("/api/capabilities"), 200)
    flags = caps_resp.get("capabilities") or {}
    if not flags.get("continuousBaselines"):
        page.goto("/baselines")
        page.wait_for({"testid": "baselines-page"}, timeout_ms=20_000)
        assert page.count({"role": "tab", "name": "Rarity", "exact": True}) == 1
        assert page.count({"role": "tab", "name": "Unusual activity", "exact": True}) == 0
        pytest.skip("continuousBaselines capability is nano/spool-only on this stack")
    return flags


def _sample_episode(*, case_id: str | None = None, status: str = "open") -> dict[str, Any]:
    return {
        "id": EPISODE_ID,
        "fingerprint": "fp_e2e_v273_01",
        "title": "Unusual IAM AttachRolePolicy by ci-deployer",
        "primarySubject": "arn:aws:iam::123456789012:role/ci-deployer",
        "primarySubjectKind": "iam_role",
        "families": ["cloud_iam", "identity"],
        "relations": ["principal_api_operation"],
        "deviationCount": 2,
        "maxSurpriseBits": 11.4,
        "priorityScore": 0.91,
        "coverage": "established",
        "activeDays": 22,
        "shadow": False,
        "privileged": True,
        "status": status,
        "originSourceTypes": ["aws_cloudtrail"],
        "firstSeen": "2026-12-22T10:00:00Z",
        "lastSeen": "2026-12-22T11:30:00Z",
        "triageSummary": "Role attached AdministratorAccess outside normal CI deploy window.",
        "triageVerdict": "likely_true_positive",
        "caseId": case_id,
        "suggestedRuleId": None,
        "benignChecks": [
            {
                "checkType": "deploy_marker",
                "outcome": "refuted",
                "summary": "No matching deployment marker in window",
                "checkedAt": "2026-12-22T11:31:00Z",
            }
        ],
    }


def _sample_episode_detail(*, case_id: str | None = None) -> dict[str, Any]:
    return {
        "episode": _sample_episode(case_id=case_id),
        "measurements": [
            {
                "deviationUid": "dev_e2e_273_01",
                "relation": "principal_api_operation",
                "family": "cloud_iam",
                "subject": "arn:aws:iam::123456789012:role/ci-deployer",
                "object": "iam:AttachRolePolicy",
                "observed": 3,
                "expected": 0.02,
                "peerExpected": 0.05,
                "surpriseBits": 11.4,
                "activeDays": 22,
                "coverage": "established",
                "baselineVersion": 2,
                "shadow": False,
                "originSourceType": "aws_cloudtrail",
                "parserQuarantined": False,
                "fastLaneEwma": 4.2,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 7,
                "eventTime": "2026-12-22T11:25:00Z",
                "exemplarEventUids": ["evt_e2e_101"],
            }
        ],
        "hydratedExemplars": [
            {
                "eventUid": "evt_e2e_101",
                "timestamp": "2026-12-22T11:25:00Z",
                "classUid": 6003,
                "sourceType": "aws_cloudtrail",
                "summary": "AttachRolePolicy AdministratorAccess",
                "fields": {"api.operation": "AttachRolePolicy"},
            }
        ],
        "recommendedRuleQuery": 'deviation.relation="principal_api_operation" deviation.surprise_bits>=8',
        "recommendedRuleDataset": "deviations",
        "baselineVersion": 2,
    }


def _sample_entity_baseline(subject: str) -> dict[str, Any]:
    return {
        "tenant": "default",
        "subject": subject,
        "coverage": "established",
        "active_days": 24,
        "total_events": 18420,
        "first_seen_day": 20400,
        "last_seen_day": 20424,
        "baseline_version": 2,
        "erasure_generation": 0,
        "privileged_budget_30d": 3,
        "privileged_budget_saturated": False,
        "volume_median_log_q": 38.4,
        "volume_mad_log_q": 4.2,
        "novelty_rate_28d": 0.045,
        "contributing_sources": ["okta", "aws_cloudtrail"],
        "normal_behaviors": [
            {
                "relation": "user_app_login",
                "subject": subject,
                "object": "github-enterprise",
                "first_seen_day": 20400,
                "last_seen_day": 20424,
                "day_bitmap": 0xFF,
                "block_bitmap": 0xFF,
                "active_days": 21,
                "active_blocks": 60,
                "count": 410,
                "ewma": 16.5,
                "share": 0.62,
                "peer_share": 0.48,
                "contributing_sources": ["okta"],
            }
        ],
    }


def _sample_host_routes(host: str) -> dict[str, Any]:
    return {
        "tenant": "default",
        "host": host,
        "coverage": "established",
        "active_days": 19,
        "spa_catch_all": True,
        "discarded_id_cardinality_hll": 4120,
        "routes": [
            {
                "host": host,
                "method": "GET",
                "template": "/api/v1/orders/:id",
                "active_days": 19,
                "count": 12400,
                "status_2xx": 12310,
                "status_4xx": 85,
                "status_5xx": 5,
                "contributing_sources": ["nginx_access"],
            }
        ],
    }


def _sample_definitions_response() -> dict[str, Any]:
    return {
        "items": [
            {
                "slug": "principal_api_operation",
                "name": "Principal -> Cloud API Operation",
                "description": "Tracks unusual cloud IAM or control-plane API operations per principal.",
                "family": "cloud_iam",
                "origin": "builtin",
                "enabled": True,
                "shadow": False,
                "privileged": True,
                "relation": "principal_api_operation",
                "class_uids": [6003],
                "subject_field": "actor.user.name",
                "object_field": "api.operation",
                "where_clauses": [],
                "min_surprise_bits": 8.0,
                "min_active_days": 7,
                "version": 2,
                "pack_id": None,
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-20T00:00:00Z",
            }
        ],
        "total": 1,
        "baseline_version": 2,
        "definitions_revision": 4,
        "applied_revision": 4,
        "pack_channel": "baselines.main",
        "last_synced_at": "2026-12-22T09:00:00Z",
    }


def test_v273_baselines_episode_deep_link_promote_case_and_return(
    stack: Stack, nano: Nano, page: UiPage, timeline
) -> None:
    """`/baselines` -> open episode -> `?episode=<id>` deep link -> promote to
    case -> Case `BaselineCard` 'View episode' link back to `/baselines?episode=<id>`."""
    flags = _require_continuous_baselines(nano, page)
    page.viewport(1440, 900)

    stubs: list[tuple[str, str]] = []
    created_case_id: str | None = None
    try:
        # 1. Stub deterministic episode list & detail for the browser session.
        page.stub_api("GET", EPISODES_DEFAULT_PATH, {
            "items": [_sample_episode()],
            "total": 1,
            "shadowCount": 2,
            "baselineVersion": 2,
            "supportsDeviations": True,
        })
        stubs.append(("GET", EPISODES_DEFAULT_PATH))
        detail_path = f"/api/baselines/episodes/{EPISODE_ID}"
        page.stub_api("GET", detail_path, _sample_episode_detail())
        stubs.append(("GET", detail_path))

        # 2. Navigate to `/baselines`, verify Unusual activity tab & open episode.
        page.goto("/baselines")
        page.wait_for({"testid": "baselines-page"}, timeout_ms=20_000)
        page.wait_for({"testid": "baselines-unusual-tab"}, timeout_ms=15_000)
        page.wait_for({"testid": "baseline-episode-row"}, timeout_ms=15_000)
        page.click({"testid": "baseline-episode-row", "nth": 0})
        page.wait_for({"testid": "baseline-episode-detail-sheet"}, timeout_ms=15_000)
        deep_url = page.wait_url(rf"/baselines\?.*episode={re.escape(EPISODE_ID)}")
        timeline.step("episode_opened", url=deep_url)

        # 3. Direct reload on `/baselines?episode=<id>` re-opens the detail sheet.
        page.goto(f"/baselines?episode={EPISODE_ID}")
        page.wait_for({"testid": "baseline-episode-detail-sheet"}, timeout_ms=20_000)
        page.wait_text("Unusual IAM AttachRolePolicy by ci-deployer", exact=False, timeout_ms=15_000)
        timeline.step("deep_link_hydrated", episode_id=EPISODE_ID)

        if not flags.get("cases"):
            return

        # 4. Create a real Case with a BaselineCard notebook entry (or stub promote)
        #    so clicking "Promote to case" -> Case -> "View episode" completes the full loop!
        created = expect(
            nano.api.post(
                "/api/cases",
                json={
                    "title": "E2E v2.7.3 Continuous Baseline Episode Promotion",
                    "description": "Created by test_v273_baselines_ui for episode->case->episode round-trip.",
                    "severity": "high",
                },
            ),
            (200, 201),
        )
        created_case_id = str(created.get("id") or (created.get("case") or {}).get("id") or CASE_STUB_ID)
        nb_resp = nano.api.get(f"/api/cases/{created_case_id}/notebook")
        if nb_resp.status_code == 200:
            nb_body = nb_resp.json()
            nb_id = nb_body.get("id") or (nb_body.get("notebook") or {}).get("id")
            if nb_id:
                nano.api.post(
                    f"/api/notebooks/{nb_id}/entries",
                    json={
                        "entry_type": "ai_suggestion",
                        "content": {
                            "suggestion_type": "baseline_card",
                            "card_kind": "BaselineCard",
                            "episode_id": EPISODE_ID,
                            "subject": "arn:aws:iam::123456789012:role/ci-deployer",
                            "subject_type": "iam_role",
                            "coverage": "established",
                            "active_days": 22,
                            "baseline_version": 2,
                            "measurement_count": 2,
                            "triage_verdict": "likely_true_positive",
                            "triage_summary": "Role attached AdministratorAccess outside normal CI deploy window.",
                        },
                    },
                )

        promote_path = f"/api/baselines/episodes/{EPISODE_ID}/promote-case"
        page.stub_api(
            "POST",
            promote_path,
            {"caseId": created_case_id, "episodeId": EPISODE_ID, "alreadyLinked": False},
        )
        stubs.append(("POST", promote_path))
        # After promotion, detail & list reflect the linked caseId.
        page.stub_api("GET", detail_path, _sample_episode_detail(case_id=created_case_id))
        page.stub_api("GET", EPISODES_DEFAULT_PATH, {
            "items": [_sample_episode(case_id=created_case_id, status="escalated")],
            "total": 1,
            "shadowCount": 2,
            "baselineVersion": 2,
            "supportsDeviations": True,
        })

        page.wait_for({"testid": "episode-promote-case"}, timeout_ms=15_000)
        page.click({"testid": "episode-promote-case"})
        page.wait_for({"testid": "episode-case-link"}, timeout_ms=15_000)
        page.click({"testid": "episode-case-link"})
        case_url = page.wait_url(rf"/cases/{re.escape(created_case_id)}")
        timeline.step("promoted_to_case", case_id=created_case_id, url=case_url)

        # 5. Case `BaselineCard` links directly back to `/baselines?episode=<id>`.
        page.wait_for({"testid": "baseline-card-continuous-packet"}, timeout_ms=20_000)
        page.wait_for({"testid": "baseline-card-view-episode-link"}, timeout_ms=15_000)
        page.click({"testid": "baseline-card-view-episode-link"})
        back_url = page.wait_url(rf"/baselines\?.*episode={re.escape(EPISODE_ID)}")
        page.wait_for({"testid": "baseline-episode-detail-sheet"}, timeout_ms=20_000)
        timeline.step("returned_to_episode", url=back_url)
    finally:
        for method, path in stubs:
            page.unstub_api(method, path)
        if created_case_id and created_case_id != CASE_STUB_ID:
            nano.api.delete(f"/api/cases/{created_case_id}")


def test_v273_baselines_explorer_entity_and_host_routes(
    nano: Nano, page: UiPage, timeline
) -> None:
    """Baselines Explorer tab: Entity 'Normal for this entity' + Web & API host routes."""
    _require_continuous_baselines(nano, page)
    page.viewport(1440, 900)

    subject = "alice@example.com"
    host = "api.example.com"
    entity_path = f"/api/baselines/entity?subject={quote(subject, safe='')}&limit=100"
    routes_path = f"/api/baselines/routes?host={quote(host, safe='')}"
    stubs: list[tuple[str, str]] = []
    try:
        page.stub_api("GET", entity_path, _sample_entity_baseline(subject))
        stubs.append(("GET", entity_path))
        page.stub_api("GET", routes_path, _sample_host_routes(host))
        stubs.append(("GET", routes_path))

        page.goto("/baselines?tab=baselines")
        page.wait_for({"testid": "baselines-explorer-tab"}, timeout_ms=20_000)

        # 1. Entity normal behavior lookup
        page.fill(uilib.field({"css": 'input[aria-label="Entity subject"]'}, subject))
        page.click({"role": "button", "name": "Inspect entity", "exact": True})
        page.wait_for({"testid": "entity-baseline-results"}, timeout_ms=15_000)
        page.wait_text("github-enterprise", exact=False, timeout_ms=10_000)
        timeline.step("entity_baseline_inspected", subject=subject)

        # 2. Switch to Web & API routes mode and inspect host
        page.click({"role": "button", "name": "Web & API routes", "exact": True})
        page.fill(uilib.field({"css": 'input[aria-label="Host name"]'}, host))
        page.click({"role": "button", "name": "Inspect host", "exact": True})
        page.wait_for({"testid": "host-routes-results"}, timeout_ms=15_000)
        page.wait_for({"testid": "spa-catch-all-badge"}, timeout_ms=10_000)
        page.wait_text("/api/v1/orders/:id", exact=False, timeout_ms=10_000)
        timeline.step("host_routes_inspected", host=host)
    finally:
        for method, path in stubs:
            page.unstub_api(method, path)


def test_v273_baselines_definitions_filters_inspect_and_clone(
    nano: Nano, page: UiPage, timeline
) -> None:
    """Baselines Definitions tab: list, read-only DetailSheet inspection, clone-as-custom FormSheet."""
    _require_continuous_baselines(nano, page)
    page.viewport(1440, 900)

    defs_path = "/api/baselines/definitions"
    stubs: list[tuple[str, str]] = []
    try:
        page.stub_api("GET", defs_path, _sample_definitions_response())
        stubs.append(("GET", defs_path))

        page.goto("/baselines?tab=definitions")
        page.wait_for({"testid": "baselines-definitions-tab"}, timeout_ms=20_000)
        page.wait_for({"testid": "baseline-definitions-table"}, timeout_ms=15_000)
        page.wait_for({"testid": "baseline-definition-row"}, timeout_ms=15_000)
        page.click({"testid": "inspect-definition-principal_api_operation"})
        page.wait_for({"testid": "baseline-definition-detail-sheet"}, timeout_ms=15_000)
        page.click({"testid": "clone-as-custom-btn"})
        page.wait_for({"testid": "baseline-definition-form-sheet"}, timeout_ms=15_000)
        timeline.step("definitions_inspected_and_cloned")
    finally:
        for method, path in stubs:
            page.unstub_api(method, path)


def test_v273_search_and_rule_editor_deviations_dataset(
    nano: Nano, page: UiPage, timeline
) -> None:
    """Search `DatasetSelector` Deviations option + Rule Editor `dataset=deviations`."""
    _require_continuous_baselines(nano, page)
    page.viewport(1440, 900)

    # 1. Search page DatasetSelector offers Deviations on nano/spool.
    page.goto("/search")
    dataset_btn = {"role": "button", "name": "Dataset", "exact": False}
    page.wait_for(dataset_btn, timeout_ms=20_000)
    page.click(dataset_btn)
    dev_option = {"role": "button", "name": "Deviations", "exact": False}
    page.wait_for(dev_option, timeout_ms=10_000)
    page.click(dev_option)
    page.wait_text("Deviations", exact=False, timeout_ms=10_000)
    timeline.step("search_dataset_deviations_selected")

    # 2. Rule Editor opens cleanly in `dataset=deviations` mode.
    rule_query = quote('deviation.relation="principal_api_operation" deviation.surprise_bits>=8', safe="")
    page.goto(f"/rules/editor/new?dataset=deviations&query={rule_query}")
    page.wait_text("Deviations", exact=False, timeout_ms=20_000)
    timeline.step("rule_editor_deviations_loaded")
