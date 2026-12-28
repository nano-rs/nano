"""The shared searchable picker on a real page (NAN-6271).

A log source's timezone is picked with the keyboard only: Enter opens the
list, typing filters it, Enter picks, focus returns to the button, and the saved
source holds the zone. Escape closes the list without a change.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from nano_e2e import rbac_matrix as rm
from nano_e2e import ui as uilib
from nano_e2e.client import Nano, expect
from nano_e2e.rbac import role_browser
from nano_e2e.runid import route_key as make_route_key
from nano_e2e.stack import Stack

ADMIN_ROLE = rm.builtin_roles()["Admin"]
ZONE = "America/New_York"
OPTION = {"css": "[role=option]"}


@pytest.fixture
def page(stack: Stack, ui: uilib.Driver, artifact_dir, request) -> Iterator[uilib.UiPage]:
    with role_browser(stack, ui, artifact_dir, "shared-parts", [ADMIN_ROLE], request) as (page, _, _):
        yield page


@pytest.fixture
def source_id(nano: Nano, request) -> Iterator[str]:
    rk = make_route_key(request.node.nodeid, "tz")
    sid = nano.create_draft_source(name=rk, route_key=rk, parser_vrl="")["id"]
    yield sid
    assert nano.api.delete(f"/api/log-sources/{sid}").status_code in (200, 204, 404)


def _picker(zone: str) -> dict:
    return {"role": "combobox", "name": uilib.rx(rf"^Timezone: {zone}")}


def test_v276_timezone_is_picked_with_the_keyboard(page: uilib.UiPage, nano: Nano, source_id: str) -> None:
    page.goto(f"/ingestion/log-sources/{source_id}?tab=config")
    page.click({"role": "button", "name": "Edit", "exact": True})
    page.wait_for(_picker("UTC"))
    box = {"css": 'input[aria-label="Search timezones"]'}
    box_focused = {"css": 'input[aria-label="Search timezones"]:focus'}

    page.press_key(_picker("UTC"), "Enter")
    page.wait_for(OPTION)
    page.press_key({"css": ":focus"}, "Escape")
    page.wait_for(OPTION, gone=True)
    page.wait_for(_picker("UTC"))

    page.wait_for({"css": 'button[role=combobox][aria-label^="Timezone: UTC"]:focus'})

    page.press_key(_picker("UTC"), "Enter")
    page.wait_for(box_focused)
    page.wait_for(OPTION)
    page.fill(uilib.field(box, "new_york"))
    page.wait_for({"css": f'[role=option][data-value="{ZONE}"]'})
    assert page.count(OPTION) == 1, page.texts(OPTION)
    page.press_key({"css": ":focus"}, "Enter")
    page.wait_for(OPTION, gone=True)
    page.wait_for(_picker(ZONE))
    page.wait_for({"css": f'button[role=combobox][aria-label="Timezone: {ZONE}"]:focus'})

    page.click({"role": "button", "name": uilib.rx(r"^Save")})
    page.wait_for({"testid": "log-source-timezone", "text": ZONE})
    assert expect(nano.api.get(f"/api/log-sources/{source_id}?tab=config"), 200)["timezone"] == ZONE
    assert page.page_errors() == []
