"""Browser E2E tests for Unified Customer Git Integration settings (/settings/git, NAN-6442)."""

from __future__ import annotations

import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.stack import Stack

pytestmark = pytest.mark.existing_target


def test_settings_git_integration_page_and_crud(
    stack: Stack, page: uilib.UiPage, nano: Nano
) -> None:
    """/settings/git renders cleanly and creates/deletes a customer Git integration."""
    with page.op("open /settings/git"):
        page.goto("/settings/git")
        page.wait_text("Git Integration", exact=False, timeout_ms=20_000)

    # Verify API CRUD round-trip with masked credentials (never echoed back)
    created = expect(
        nano.api.post(
            "/api/git/integrations",
            json={
                "name": "e2e-gitops-test",
                "owner": "acme-e2e",
                "repo": "siem-gitops-e2e",
                "base_branch": "main",
                "auth_mode": "pat",
                "sync_mode": "strict",
                "enabled": False,
                "pat_token": "e2e_dummy_token_never_returned",
            },
        ),
        200,
    ).json()
    integration_id = created["id"]
    assert created["has_credentials"] is True
    assert "e2e_dummy_token_never_returned" not in str(created)

    try:
        with page.op("reload /settings/git with integration"):
            page.goto("/settings/git")
            page.wait_text("acme-e2e/siem-gitops-e2e", exact=False, timeout_ms=20_000)
    finally:
        expect(nano.api.delete(f"/api/git/integrations/{integration_id}"), 204)
