"""v2.6.2 nano/etch Parser Change Impact & Proposals Review Queue UI coverage.

Exercises `/settings/etch`:
1. Breaking Change Policy radio controls, eligible surface checkboxes, and the
   Parser Change Proposals & Impact Queue filter tabs, including policy save
   persistence and clean restore.
2. EtchProposalSheet end-to-end review lifecycle (field diff badges, Generate &
   Validate migrations, Approve & Promote, and Rollback parser & queries) using
   session-scoped `page.stub_api` fixtures so layout invariants and UI state
   transitions are measured deterministically on any stack.
"""

from __future__ import annotations

from typing import Any

import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.ui import UiPage

pytestmark = [pytest.mark.ui]

PROPOSAL_ID = "00000000-0000-4000-8000-000000002621"
ITEM_BREAKING_ID = "00000000-0000-4000-8000-000000002622"
ITEM_BENEFICIAL_ID = "00000000-0000-4000-8000-000000002623"


def _sample_proposal(status: str = "pending_review", promoted_revision: int | None = None) -> dict[str, Any]:
    return {
        "id": PROPOSAL_ID,
        "tenant_id": "default",
        "parser_name": "okta_system_ocsf",
        "source_type": "okta_system",
        "trigger_kind": "auto_heal_drift",
        "status": status,
        "prior_revision": 3,
        "promoted_revision": promoted_revision,
        "change_reason": "Repaired schema drift: promoted unmapped.actor_email to actor.user.email_addr",
        "field_diff": {
            "added_fields": ["actor.user.email_addr"],
            "removed_fields": ["unmapped.actor_email"],
            "moved_fields": [
                {
                    "old_path": "unmapped.actor_email",
                    "new_path": "actor.user.email_addr",
                    "confidence": 0.98,
                    "sample_matches": 14,
                }
            ],
            "type_changes": [],
            "class_uid_changes": [
                {
                    "old_class_uid": 0,
                    "new_class_uid": 3002,
                    "is_base_event_recovery": True,
                }
            ],
            "samples_compared": 14,
        },
        "breaking_count": 1,
        "beneficial_count": 1,
        "pivt_summary": "1 detection rule references removed field unmapped.actor_email; verified rewrite ready.",
        "reviewed_by": None,
        "reviewed_at": None,
        "promoted_at": "2026-12-14T08:10:00Z" if promoted_revision is not None else None,
        "rolled_back_at": "2026-12-14T08:20:00Z" if status == "rolled_back" else None,
        "created_at": "2026-12-14T08:00:00Z",
        "updated_at": "2026-12-14T08:05:00Z",
    }


def _breaking_item(*, validated: bool = False, apply_status: str = "pending") -> dict[str, Any]:
    return {
        "id": ITEM_BREAKING_ID,
        "proposal_id": PROPOSAL_ID,
        "object_type": "detection_rule",
        "object_id": "00000000-0000-4000-8000-000000009001",
        "sub_object_id": "",
        "object_name": "Okta Admin MFA Bypass",
        "owner_id": None,
        "impact_severity": "breaking",
        "affected_fields": ["unmapped.actor_email"],
        "original_query": 'metadata.log_source="okta_system" unmapped.actor_email="admin@corp.io"',
        "proposed_query": (
            'metadata.log_source="okta_system" actor.user.email_addr="admin@corp.io"'
            if validated
            else None
        ),
        "rewrite_source": "deterministic_ast" if validated else None,
        "rewrite_rationale": (
            "Rewrote unmapped.actor_email to promoted OCSF field actor.user.email_addr."
            if validated
            else None
        ),
        "validation_status": "passed" if validated else "unvalidated",
        "validation_report": (
            {
                "parse_ok": True,
                "removed_fields_cleared": True,
                "live_exec_ok": True,
                "live_exec_ms": 14,
                "live_row_count": 3,
                "sample_check_ok": True,
                "realtime_compat_ok": True,
                "projection_ok": True,
                "errors": [],
                "warnings": [],
            }
            if validated
            else None
        ),
        "apply_status": apply_status,
        "applied_at": "2026-12-14T08:10:00Z" if apply_status == "applied" else None,
        "apply_error": None,
    }


def _beneficial_item() -> dict[str, Any]:
    return {
        "id": ITEM_BENEFICIAL_ID,
        "proposal_id": PROPOSAL_ID,
        "object_type": "dashboard",
        "object_id": "00000000-0000-4000-8000-000000009002",
        "sub_object_id": "panel_auth",
        "object_name": "Identity Overview",
        "owner_id": None,
        "impact_severity": "beneficial",
        "affected_fields": ["actor.user.email_addr"],
        "original_query": "class_uid=3002 | stats count by actor.user.email_addr",
        "proposed_query": None,
        "rewrite_source": None,
        "rewrite_rationale": None,
        "validation_status": "skipped",
        "validation_report": None,
        "apply_status": "pending",
        "applied_at": None,
        "apply_error": None,
    }


def test_v262_etch_impact_policy_and_proposals_queue_ui(
    page: UiPage,
    nano: Nano,
    timeline,
) -> None:
    """`/settings/etch` renders Breaking Change Policy, persists updates, and switches proposal queue filters."""
    orig = expect(nano.api.get("/api/settings/etch-auto-heal"), 200)
    try:
        page.viewport(1440, 900)
        page.goto("/settings/etch")
        page.wait_for({"testid": "etch-impact-policy-group"}, timeout_ms=20_000)
        page.wait_for({"testid": "etch-proposals-queue-group"}, timeout_ms=20_000)
        page.wait_for({"testid": "etch-pending-review-count"}, timeout_ms=15_000)

        for policy in ("review_required", "pivt_auto_migrate", "auto_promote_notify"):
            page.wait_for({"testid": f"etch-policy-radio-{policy}"}, timeout_ms=10_000)

        # Switch proposal queue filters cleanly without layout violations.
        for filt in ("auto_migrated", "all", "pending_review"):
            btn = {"testid": f"etch-proposals-filter-{filt}"}
            page.click(btn)
            page.wait_attr(btn, "aria-pressed", "true", timeout_ms=10_000)

        if orig.get("env_override") != "disabled_by_env" and orig.get("enabled", True):
            orig_policy = orig.get("impact_policy") or "review_required"
            alt_policy = "auto_promote_notify" if orig_policy != "auto_promote_notify" else "review_required"
            page.click({"testid": f"etch-policy-radio-{alt_policy}"})
            page.click({"testid": "etch-save-button"})
            page.wait_text("Settings saved", exact=False, timeout_ms=15_000)

            page.reload()
            page.wait_for({"testid": f"etch-policy-radio-{alt_policy}"}, timeout_ms=20_000)
            persisted = expect(nano.api.get("/api/settings/etch-auto-heal"), 200)
            assert persisted.get("impact_policy") == alt_policy, persisted
        timeline.step("etch_impact_policy_and_queue_ok")
    finally:
        if orig.get("env_override") != "disabled_by_env":
            expect(
                nano.api.put(
                    "/api/settings/etch-auto-heal",
                    json={
                        "enabled": orig.get("enabled", True),
                        "use_ai_provider": orig.get("use_ai_provider", False),
                        "max_heals_per_day": orig.get("max_heals_per_day", 20),
                        "min_quarantine_samples": orig.get("min_quarantine_samples", 10),
                        "impact_policy": orig.get("impact_policy", "review_required"),
                        "pivt_auto_migrate": orig.get("pivt_auto_migrate", False),
                        "migrate_surfaces": orig.get(
                            "migrate_surfaces",
                            ["detection_rule", "hunt", "dashboard", "saved_search", "report"],
                        ),
                    },
                ),
                200,
            )


def test_v262_etch_proposal_sheet_diff_migrate_approve_and_rollback_ui(
    page: UiPage,
    timeline,
) -> None:
    """EtchProposalSheet renders field diff, migrates & validates breaking items, approves, and rolls back."""
    list_path = "/api/parsers/forge/proposals?status=pending_review&limit=50"
    detail_path = f"/api/parsers/forge/proposals/{PROPOSAL_ID}"
    migrate_path = f"/api/parsers/forge/proposals/{PROPOSAL_ID}/migrate"
    approve_path = f"/api/parsers/forge/proposals/{PROPOSAL_ID}/approve"
    rollback_path = f"/api/parsers/forge/proposals/{PROPOSAL_ID}/rollback"

    pending_proposal = _sample_proposal("pending_review", None)
    promoted_proposal = _sample_proposal("promoted_after_review", 4)
    rolled_back_proposal = _sample_proposal("rolled_back", 4)

    page.viewport(1440, 900)
    page.goto("/settings/etch")
    page.wait_for({"testid": "etch-proposals-queue-group"}, timeout_ms=20_000)

    try:
        page.stub_api(
            "GET",
            list_path,
            {"proposals": [pending_proposal], "total": 1, "pending_review_count": 1},
        )
        page.stub_api(
            "GET",
            detail_path,
            {"proposal": pending_proposal, "items": [_breaking_item(validated=False), _beneficial_item()]},
        )
        page.stub_api(
            "POST",
            migrate_path,
            {
                "proposal": pending_proposal,
                "items": [_breaking_item(validated=True), _beneficial_item()],
                "all_breaking_validated": True,
            },
        )
        page.stub_api(
            "POST",
            approve_path,
            {
                "proposal": promoted_proposal,
                "items": [_breaking_item(validated=True, apply_status="applied"), _beneficial_item()],
                "promoted": True,
                "promoted_revision": 4,
            },
        )
        page.stub_api(
            "POST",
            rollback_path,
            {
                "proposal": rolled_back_proposal,
                "items": [_breaking_item(validated=True, apply_status="rolled_back"), _beneficial_item()],
                "rolled_back_items": 1,
                "items_failed": 0,
                "parser_rolled_back": True,
            },
        )

        page.reload()
        row = {"testid": f"etch-proposal-row-{PROPOSAL_ID}"}
        page.wait_for(row, timeout_ms=20_000)
        assert "okta_system_ocsf" in " ".join(page.texts(row))

        # Open EtchProposalSheet and verify diff + impacted items + blocked Approve gate.
        page.click({"testid": f"etch-inspect-proposal-{PROPOSAL_ID}"})
        sheet = {"testid": "etch-proposal-detail-sheet"}
        page.wait_for(sheet, timeout_ms=15_000)
        page.wait_for({"testid": "etch-proposal-pivt-summary", "within": sheet}, timeout_ms=10_000)
        sheet_text = " ".join(page.texts(sheet))
        assert "+actor.user.email_addr" in sheet_text, sheet_text
        assert "-unmapped.actor_email" in sheet_text, sheet_text
        assert "Okta Admin MFA Bypass" in sheet_text, sheet_text
        assert page.attr({"testid": "etch-proposal-approve-btn", "within": sheet}, "disabled") is not None

        # Run Generate & Validate -> PASS pills render and Approve becomes enabled.
        page.click({"testid": "etch-proposal-migrate-btn", "within": sheet})
        page.wait_text("Validation: PASS", exact=False, timeout_ms=15_000)
        assert page.attr({"testid": "etch-proposal-approve-btn", "within": sheet}, "disabled") is None

        # Approve & Promote -> transitions to promoted_after_review and exposes Rollback.
        page.click({"testid": "etch-proposal-approve-btn", "within": sheet})
        rollback_btn = {"testid": "etch-proposal-rollback-btn", "within": sheet}
        page.wait_for(rollback_btn, timeout_ms=15_000)

        # Rollback parser & queries -> confirm dialog -> Rolled back state.
        page.click(rollback_btn)
        reason_input = {"testid": "etch-rollback-reason-input"}
        page.wait_for(reason_input, timeout_ms=10_000)
        page.fill(uilib.field(reason_input, "E2E rollback verification"))
        page.click({"role": "button", "name": "Roll back", "exact": True})
        page.wait_text("Proposal rolled back", exact=False, timeout_ms=15_000)
        page.screenshot("v262-etch-proposal-sheet.png", full_page=False)
        timeline.step("etch_proposal_sheet_lifecycle_ok")
    finally:
        for method, path in (
            ("GET", list_path),
            ("GET", detail_path),
            ("POST", migrate_path),
            ("POST", approve_path),
            ("POST", rollback_path),
        ):
            page.unstub_api(method, path)
