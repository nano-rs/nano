"""Search's three pop-ups are real dialogs (NAN-6265).

Save query, Saved queries and Search jobs were plain divs: a screen reader was
not told a dialog had opened, and Tab walked into the page behind it. For each
one: it is a named dialog, focus goes in and stays in while tabbing, Escape
closes it, and focus returns to the button that opened it.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from nano_e2e import deep
from nano_e2e import rbac_matrix as rm
from nano_e2e import ui as uilib
from nano_e2e.rbac import role_browser
from nano_e2e.stack import Stack

TABS = 14
ADMIN_ROLE = rm.builtin_roles()["Admin"]
TOOLTIP = {"css": "[data-radix-popper-content-wrapper]"}


@pytest.fixture
def page(stack: Stack, ui: uilib.Driver, artifact_dir, request) -> Iterator[uilib.UiPage]:
    with role_browser(stack, ui, artifact_dir, "search-dialogs", [ADMIN_ROLE], request) as (page, _, _):
        yield page


def _focused(testid: str) -> dict[str, str]:
    return {"css": f'[data-testid="{testid}"] :focus'}


@pytest.mark.parametrize(
    ("button", "title", "testid"),
    [
        ("Save", "Save query", "save-query-dialog"),
        ("Saved queries", "Saved queries", "saved-queries-palette"),
        ("Jobs", "Search jobs", "search-jobs-dialog"),
    ],
)
def test_v276_search_dialog_keeps_focus(page: uilib.UiPage, button: str, title: str, testid: str) -> None:
    deep.search(page, None, "class_uid=3002")
    name = uilib.rx(r"^(Search jobs|Jobs)") if button == "Jobs" else button
    opener = {"role": "button", "name": name, "exact": button != "Jobs"}
    page.click(opener)
    dialog = {"role": "dialog", "name": uilib.rx(title)}
    page.wait_for(dialog)
    page.wait_for(_focused(testid))
    for _ in range(TABS):
        page.press_key({"css": ":focus"}, "Tab")
        assert page.count(_focused(testid)) == 1, f"Tab left the {title} dialog"
    if page.texts({"css": ":focus"})[0].strip() == title:
        # On the glossary term in the title: its tooltip would take the Escape.
        page.press_key({"css": ":focus"}, "Tab")
    page.wait_for(TOOLTIP, gone=True)
    page.press_key({"css": ":focus"}, "Escape")
    page.wait_for(dialog, gone=True)
    text = page.texts({"css": "button:focus"})
    assert text and text[0].strip().startswith(button), f"focus went to {text!r}, not back to {button}"
    assert page.page_errors() == []
