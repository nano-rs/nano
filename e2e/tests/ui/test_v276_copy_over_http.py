"""Copy buttons work on plain http (NAN-6262).

Browsers hide the Clipboard API outside a secure context, so on a LAN address
without TLS a Copy button that calls it directly does nothing. The page is
loaded as such an origin sees it (`insecure_context`) and an API key, shown
only once, is copied from its reveal card: the clipboard must hold that key,
and the button may say "Copied" only because it does.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from typing import Any

import pytest

from nano_e2e import rbac_matrix as rm
from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.rbac import role_browser
from nano_e2e.stack import Stack

ADMIN_ROLE = rm.builtin_roles()["Admin"]
CARD = {"testid": "api-key-reveal-card"}


@pytest.fixture
def admin(stack: Stack, ui: uilib.Driver, artifact_dir, request) -> Iterator[tuple[uilib.UiPage, Nano, Any]]:
    with role_browser(stack, ui, artifact_dir, "copy-http", [ADMIN_ROLE], request) as session:
        yield session


def test_v276_copy_works_without_the_clipboard_api(admin, ui: uilib.Driver, timeline) -> None:
    page, client, _ = admin
    name = f"e2e-copy-http-{secrets.token_hex(3)}"
    page.insecure_context()
    page.goto("/settings/access-control?tab=api-keys")
    page.click({"css": 'button[title="New API key"]'})
    page.fill(uilib.field({"placeholder": "e.g. ci-deploy-robot"}, name))
    page.click({"role": "button", "name": uilib.rx(r"^Custom")})
    page.fill(uilib.field({"placeholder": "Filter scopes…"}, "search:"))
    page.click({"role": "checkbox", "name": uilib.rx(r"^search:view\b")})
    page.click({"role": "button", "name": "Create key", "exact": True})
    page.wait_for(CARD)
    key = page.texts({"testid": "api-key-reveal"})[0].strip()
    ui.register_secret(key)
    listed = expect(client.api.get("/api/api-keys"), 200)
    items = listed.get("api_keys", listed.get("keys", listed)) if isinstance(listed, dict) else listed
    row = next(k for k in items if k.get("name") == name)
    try:
        page.click({"role": "button", "name": "Copy", "exact": True, "within": CARD})
        page.wait_for({"role": "button", "name": "Copied", "exact": True, "within": CARD})
        # Never print the key in an assertion message.
        assert page.clipboard() == key or pytest.fail("the clipboard does not hold the key", pytrace=False)
        timeline.step("copied without the Clipboard API")
    finally:
        expect(client.api.delete(f"/api/api-keys/{row['id']}"), 200, 204, 404)
