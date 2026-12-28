"""Nano Pipe pipelines workspace (NAN-4919), every step driven in the real browser
and cross-checked against the log-source / pipe-preview / release APIs:

1. `test_pipeline_build_preview_publish_rollback` — Filter (drop) -> Save draft ->
   Paste sample -> Run preview -> Publish v1/v2 -> History Rollback.
2. `test_pipeline_all_publishable_steps_ui` — exercises EVERY publishable step kind
   and sub-mode in the Add Step menu through real UI controls (Parse JSON, Field
   operations [rename, remove, set, batch], Mask or hash [replace, hash sha256/md5,
   partial], Filter [keep, drop], Sample [ratio, groupBy, exempt], Lookup [inline
   rows/match/outputs], Advanced VRL [CodeMirror editor], plus legacy Rename/Remove/
   Set/Redact shorthands), step list controls (disable/enable, duplicate, delete),
   and publishes the full chained multi-step pipeline end-to-end.
3. `test_pipeline_preview_only_steps_ui` — exercises ALL 4 stateful / multi-event
   step kinds (Split events, Combine or summarize, Dedupe, Route) through real UI
   controls, verifies exact preview transformations in UI + `/pipe-preview`, and
   verifies fail-closed rejection on NanoStore deployments (or clean publish when
   supported by the target deployment).

Draft preview needs NANO_PIPE_PREVIEW_ENABLED (the e2e app env and NanoStore
Compose/dev launcher enable it).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from typing import Any

import httpx
import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano
from nano_e2e.client import expect as api_expect
from nano_e2e.runid import route_key
from nano_e2e.ui import field, rx
from nano_e2e.waits import eventually

pytestmark = pytest.mark.existing_target

# Steps run on RAW events, before parsing: a pasted line is `{message: <line>}`.
LINES = ["keep me", "heartbeat-ping", "heartbeat-ping"]
EVENTS = [{"message": line} for line in LINES]
FIRST, SECOND = '.message == "heartbeat-ping"', '.message == "noise-ping"'

OUTCOMES_BOX = {"role": "listbox", "name": "Preview input outcomes"}
OUTCOME_ROWS = {"role": "option", "within": OUTCOMES_BOX}
PREVIEW_SUMMARY = {"testid": "preview-summary"}


def _source(nano: Nano, sid: str) -> dict[str, Any]:
    return api_expect(nano.api.get(f"/api/log-sources/{sid}"), 200)


def _versions(nano: Nano, sid: str) -> list[dict[str, Any]]:
    body = api_expect(nano.api.get(f"/api/log-sources/{sid}/versions"), 200)
    return body if isinstance(body, list) else body.get("versions", [])


def _predicate(page: uilib.UiPage) -> dict[str, Any]:
    return {"role": "textbox", "name": rx("^Predicate")}


def _textbox(label: str) -> dict[str, Any]:
    return {"role": "textbox", "name": rx(f"^{re.escape(label)}")}


def _spinbutton(label: str) -> dict[str, Any]:
    # driver.mjs maps `<input type="number">` to role="textbox".
    return {"role": "textbox", "name": rx(f"^{re.escape(label)}")}


def _combobox(label: str) -> dict[str, Any]:
    return {"role": "combobox", "name": rx(f"^{re.escape(label)}")}


def _save(page: uilib.UiPage) -> None:
    page.click({"role": "button", "name": "Save draft"})
    page.wait_text("Draft saved", exact=False, timeout_ms=30_000)


def _save_and_get_draft(nano: Nano, page: uilib.UiPage, sid: str, prev_updated_at: str = "") -> tuple[str, str]:
    _save(page)

    def _fetch() -> tuple[str, str]:
        src = _source(nano, sid)
        return (src.get("parser_vrl") or "", str(src.get("updated_at") or ""))

    return eventually(
        _fetch,
        timeout=30,
        desc="draft saved to API",
        ok=lambda pair: bool(pair[0].strip()) and (not prev_updated_at or pair[1] != prev_updated_at),
    )


def _add_step(page: uilib.UiPage, menu_label: str) -> None:
    # Wait for any closing Radix DropdownMenu overlay to finish unmounting before
    # reopening "Add step" (back-to-back step additions otherwise land on the closing menu).
    menu = {"role": "menu"}
    if page.count(menu):
        page.wait_for(menu, gone=True, timeout_ms=10_000)
    page.click({"role": "button", "name": "Add step"}, timeout_ms=30_000)
    page.wait_for(menu, timeout_ms=10_000)
    page.click({"role": "menuitem", "name": rx(f"^{re.escape(menu_label)}(\\s*preview only)?$")})
    page.wait_for(menu, gone=True, timeout_ms=10_000)


def _delete_step(page: uilib.UiPage, step_name: str) -> None:
    btn = {"role": "button", "name": f"Delete {step_name}"}
    if not page.count(btn):
        # Click the step row first so auto-collapse expands its action bar.
        page.click({"role": "option", "name": rx(re.escape(step_name)), "within": {"role": "listbox", "name": "Processing steps"}})
    page.click(btn)


def _paste_events(page: uilib.UiPage, raw_objects: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Paste JSON objects as one-per-line raw strings (pastedSampleEvents wraps each line in {message})."""
    lines = [json.dumps(obj, separators=(",", ":")) for obj in raw_objects]
    page.click({"role": "button", "name": "Paste sample"})
    page.fill(field({"role": "textbox", "name": "Raw events to paste"}, "\n".join(lines)))
    page.click({"role": "button", "name": "Use as input"})
    return [{"message": line} for line in lines]


def _run_preview_and_verify(
    nano: Nano,
    page: uilib.UiPage,
    sid: str,
    draft_vrl: str,
    raw_events: list[dict[str, str]],
    *,
    expect_in: int,
    expect_out: int | None = None,
    expect_dropped: int | None = None,
    expect_errors: int = 0,
) -> dict[str, Any]:
    """Click Run preview in the UI, assert UI summary/outcomes match POST /pipe-preview, and return API payload."""
    page.click({"role": "button", "name": "Run preview"})
    # Wait for the stale notice (if any) to clear and for the expected input outcome rows to render.
    page.wait_text("Preview out of date", exact=False, gone=True, timeout_ms=30_000)
    rows = eventually(
        lambda: page.texts(OUTCOME_ROWS),
        timeout=60,
        interval=0.5,
        desc="preview outcomes rendered",
        ok=lambda r: len(r) == expect_in,
    )
    summary_text = " ".join(page.texts(PREVIEW_SUMMARY))
    api = api_expect(
        nano.api.post(f"/api/log-sources/{sid}/pipe-preview", json={"parser_vrl": draft_vrl, "events": raw_events}),
        200,
    )
    s = api["summary"]
    assert s["input_events"] == expect_in, (s, api)
    assert s["error_events"] == expect_errors, (s, api)
    if expect_out is not None:
        assert s["output_events"] == expect_out, (s, api)
    if expect_dropped is not None:
        assert s["dropped_events"] == expect_dropped, (s, api)

    assert f"{s['input_events']} in → {s['output_events']} out" in summary_text, (summary_text, s)
    if expect_errors == 0:
        assert "errors" not in summary_text, (summary_text, s)
    if s["dropped_events"] > 0:
        assert f"{s['dropped_events']} dropped" in summary_text, (summary_text, s)

    ui_zero_out = sum(1 for r in rows if r.rstrip().endswith("0 out"))
    api_zero_out = sum(1 for ev in api.get("results", []) if not ev.get("outputs"))
    assert ui_zero_out == api_zero_out, (rows, api["results"])
    return api


def _all_outputs(api_preview: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ev in api_preview.get("results", []):
        for o in ev.get("outputs", []):
            out.append(o)
    return out


def _publish(page: uilib.UiPage) -> None:
    page.click({"role": "button", "name": "Review release"}, timeout_ms=30_000)
    dlg = {"role": "dialog"}
    ack = {"role": "checkbox", "name": "Acknowledge preview-only steps", "within": dlg}
    if page.count(ack):
        page.click(ack)
    page.click({"role": "button", "name": "Publish release", "within": dlg})
    page.wait_for(dlg, gone=True, timeout_ms=90_000)


def _preview_only_map(caps: dict[str, Any]) -> dict[str, str]:
    return {
        entry["kind"]: entry.get("reason", "")
        for entry in caps.get("preview_only_kinds", [])
        if isinstance(entry, dict) and entry.get("kind")
    }


def _clear_default_parser_step(page: uilib.UiPage) -> None:
    if page.count({"role": "option", "name": rx("Existing parser"), "within": {"role": "listbox", "name": "Processing steps"}}):
        _delete_step(page, "Existing parser")


def test_pipeline_build_preview_publish_rollback(nano: Nano, page: uilib.UiPage, request, timeline) -> None:
    rk = route_key(request.node.nodeid, "pipe")
    src = nano.create_draft_source(name=rk, route_key=rk)
    sid = src["id"]
    try:
        caps = api_expect(nano.api.get(f"/api/log-sources/{sid}/pipe-capabilities"), 200)
        timeline.step("capabilities", preview=caps["preview_enabled"], kinds=caps["step_kinds"])
        assert caps["preview_enabled"], "draft preview is off on this stack (NANO_PIPE_PREVIEW_ENABLED)"

        page.goto(f"/ingestion/pipelines/{sid}")
        page.click({"role": "button", "name": "Add step"}, timeout_ms=30_000)
        page.click({"role": "menuitem", "name": "Filter", "exact": True})
        page.fill(field(_predicate(page), FIRST))
        _save(page)
        draft = eventually(
            lambda: _source(nano, sid)["parser_vrl"], timeout=30, desc="draft stored", ok=lambda v: bool(v.strip())
        )
        timeline.step("saved", head=draft.splitlines()[0][:120])
        assert draft.startswith("# nano-pipe-v2") and "heartbeat-ping" in draft, draft[:300]

        # Preview in the page == the preview API on the same draft + events.
        page.click({"role": "button", "name": "Paste sample"})
        page.fill(field({"role": "textbox", "name": "Raw events to paste"}, "\n".join(LINES)))
        page.click({"role": "button", "name": "Use as input"})
        page.click({"role": "button", "name": "Run preview"})
        outcomes = {"role": "option", "within": {"role": "listbox", "name": "Preview input outcomes"}}
        rows = eventually(
            lambda: page.texts(outcomes), timeout=60, interval=1, desc="preview outcomes", ok=lambda r: len(r) == 3
        )
        ui_dropped = sum(1 for r in rows if r.rstrip().endswith("0 out"))
        api = api_expect(
            nano.api.post(f"/api/log-sources/{sid}/pipe-preview", json={"parser_vrl": draft, "events": EVENTS}), 200
        )
        timeline.step("preview", ui=rows, api=api["summary"])
        assert api["summary"]["input_events"] == 3 and api["summary"]["dropped_events"] == 2, api["summary"]
        assert ui_dropped == api["summary"]["dropped_events"], (rows, api["summary"])

        # Publish v_a (FIRST), then v_b (SECOND); roll back to v_a.
        before = len(_versions(nano, sid))
        _publish(page)
        v = eventually(lambda: _versions(nano, sid), timeout=60, desc="first release", ok=lambda vs: len(vs) == before + 1)
        first_rev = max(int(x["version_number"]) for x in v)
        page.fill(field(_predicate(page), SECOND))
        _save(page)
        _publish(page)
        eventually(lambda: _versions(nano, sid), timeout=60, desc="second release", ok=lambda vs: len(vs) == before + 2)
        assert "noise-ping" in _source(nano, sid)["parser_vrl"]
        timeline.step("published twice", first=first_rev)

        page.click({"role": "button", "name": "History"})
        hist = {"role": "dialog", "name": rx("Version history")}
        row = {"role": "row", "has": f"v{first_rev}", "within": hist}
        page.click({"role": "button", "name": "Rollback", "within": row})
        page.click({"role": "button", "name": rx("^(Replace and )?[Rr]oll back$"), "within": {"role": "alertdialog"}})
        eventually(
            lambda: _source(nano, sid)["parser_vrl"],
            timeout=90,
            interval=2,
            desc="rolled back parser active",
            ok=lambda p: "heartbeat-ping" in p and "noise-ping" not in p,
        )
        vs = _versions(nano, sid)
        timeline.step("rolled back", versions=len(vs))
        assert len(vs) == before + 3, "a rollback records a new active version"
    finally:
        nano.delete_source(sid)


def test_pipeline_all_publishable_steps_ui(nano: Nano, page: uilib.UiPage, request, timeline) -> None:
    """Exercise every publishable log-chopping step kind & sub-mode in the real UI,
    verify transformed outputs in preview, then publish the full chained pipeline."""
    rk = route_key(request.node.nodeid, "pipe-all")
    src = nano.create_draft_source(name=rk, route_key=rk)
    sid = src["id"]
    try:
        caps = api_expect(nano.api.get(f"/api/log-sources/{sid}/pipe-capabilities"), 200)
        assert caps["preview_enabled"], "draft preview is off on this stack (NANO_PIPE_PREVIEW_ENABLED)"
        preview_only = _preview_only_map(caps)
        timeline.step("capabilities", kinds=caps["step_kinds"], preview_only=sorted(preview_only))

        page.goto(f"/ingestion/pipelines/{sid}")
        _clear_default_parser_step(page)

        sample_objs = [
            {
                "kind": "keep",
                "priority": "high",
                "sample_key": "acct-alpha",
                "src_ip": "10.0.0.1",
                "old_field": "moved-val",
                "drop_me": "bye-field",
                "batch_tmp": "gone-batch",
                "secret_token": "tok_live_supersecret",
                "user": {"email": "alice@example.com"},
                "api_key": "key12345699",
                "legacy_in": "leg-val",
                "legacy_drop": "leg-gone",
                "legacy_secret": "leg-sec-999",
            },
            {
                "kind": "keep",
                "priority": "normal",
                "sample_key": "acct-beta",
                "src_ip": "10.0.0.99",
                "old_field": "moved-2",
                "drop_me": "bye-2",
                "batch_tmp": "gone-2",
                "secret_token": "tok_live_other",
                "user": {"email": "bob@example.com"},
                "api_key": "key98765411",
                "legacy_in": "leg-val-2",
                "legacy_drop": "leg-gone-2",
                "legacy_secret": "leg-sec-111",
            },
            {
                "kind": "noise",
                "priority": "low",
                "sample_key": "acct-noise",
                "src_ip": "10.0.0.2",
                "old_field": "ignored",
                "drop_me": "ignored",
                "batch_tmp": "ignored",
                "secret_token": "tok_noise",
                "user": {"email": "noise@example.com"},
                "api_key": "key00000000",
                "legacy_in": "leg-noise",
                "legacy_drop": "leg-noise",
                "legacy_secret": "leg-noise",
            },
        ]
        raw_events = _paste_events(page, sample_objs)
        updated_at = ""

        # 1. Parse (JSON on `message`)
        _add_step(page, "Parse")
        page.choose(_combobox("Format"), "JSON", exact=True)
        page.fill(field(_textbox("Input field"), "message"))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3, expect_dropped=0)
        outs = _all_outputs(res)
        assert outs[0]["old_field"] == "moved-val" and outs[0]["user"]["email"] == "alice@example.com", outs[0]
        # Switch inspector to OUT JSON and confirm parsed field renders in the browser
        page.click({"role": "button", "name": "Out", "exact": True})
        page.wait_text("moved-val", exact=False, timeout_ms=10_000)
        timeline.step("parse_json_ok")

        # 2. Field operations: rename -> remove -> set -> batch (all 4 sub-modes!)
        _add_step(page, "Field operations")
        page.fill(field(_textbox("Step name"), "Fields Rename"))
        page.choose(_combobox("Operation"), "Rename", exact=True)
        page.fill(field(_textbox("Field path"), "old_field"), field(_textbox("Target field"), "renamed_field"))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        outs = _all_outputs(res)
        assert outs[0].get("renamed_field") == "moved-val" and "old_field" not in outs[0], outs[0]

        _add_step(page, "Field operations")
        page.fill(field(_textbox("Step name"), "Fields Remove"))
        page.choose(_combobox("Operation"), "Remove", exact=True)
        page.fill(field(_textbox("Field path"), "drop_me"))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert "drop_me" not in _all_outputs(res)[0]

        _add_step(page, "Field operations")
        page.fill(field(_textbox("Step name"), "Fields Set"))
        page.choose(_combobox("Operation"), "Static value", exact=True)
        page.fill(field(_textbox("Field path"), "env_tag"), field(_textbox("JSON value"), '"prod"'))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert _all_outputs(res)[0].get("env_tag") == "prod"

        _add_step(page, "Field operations")
        page.fill(field(_textbox("Step name"), "Fields Batch"))
        page.choose(_combobox("Operation"), "Multiple operations", exact=True)
        batch_ops = json.dumps([
            {"operation": "set", "field": "tier", "value": "gold"},
            {"operation": "remove", "field": "batch_tmp"},
        ])
        page.fill(field(_textbox("Field operations"), batch_ops))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        out0 = _all_outputs(res)[0]
        assert out0.get("tier") == "gold" and "batch_tmp" not in out0, out0
        timeline.step("field_operations_all_4_ok")

        # 3. Mask or hash: replace, hash (md5 + sha256), partial (all 3 modes + both algos!)
        _add_step(page, "Mask or hash")
        page.fill(field(_textbox("Step name"), "Mask Replace"))
        page.fill(field(_textbox("Fields"), "secret_token"))
        page.choose(_combobox("Operation"), "Redact", exact=True)
        page.fill(field(_textbox("Replacement"), "[REDACTED]"))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert _all_outputs(res)[0].get("secret_token") == "[REDACTED]"

        _add_step(page, "Mask or hash")
        page.fill(field(_textbox("Step name"), "Mask Hash"))
        page.fill(field(_textbox("Fields"), "user.email"))
        page.choose(_combobox("Operation"), "Hash", exact=True)
        page.choose(_combobox("Hash algorithm"), "MD5", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        md5_val = _all_outputs(res)[0]["user"]["email"]
        assert len(md5_val) == 32 and md5_val != "alice@example.com", md5_val

        page.choose(_combobox("Hash algorithm"), "SHA-256", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        sha_val = _all_outputs(res)[0]["user"]["email"]
        assert len(sha_val) == 64 and sha_val != "alice@example.com", sha_val

        _add_step(page, "Mask or hash")
        page.fill(field(_textbox("Step name"), "Mask Partial"))
        page.fill(field(_textbox("Fields"), "api_key"))
        page.choose(_combobox("Operation"), "Partial mask", exact=True)
        page.fill(
            field(_spinbutton("Visible leading characters"), "3"),
            field(_spinbutton("Visible trailing characters"), "2"),
            field(_textbox("Replacement"), "*"),
        )
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert _all_outputs(res)[0].get("api_key") == "key******99", _all_outputs(res)[0]
        timeline.step("mask_all_modes_ok")

        # 4. Lookup (inline snapshot table)
        _add_step(page, "Lookup")
        page.fill(
            field(_textbox("Step name"), "Asset Lookup"),
            field(_textbox("Lookup name"), "assets"),
            field(_textbox("Lookup version"), "1"),
            field(_textbox("Lookup snapshot rows"), json.dumps([{"key": "10.0.0.1", "value": "prod-gw"}])),
            field(_textbox("Match fields"), json.dumps({"key": "src_ip"})),
            field(_textbox("Output mappings"), json.dumps({"value": "unmapped.asset_role"})),
        )
        page.choose(_combobox("Missing match"), "Leave unchanged", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        outs = _all_outputs(res)
        assert outs[0].get("unmapped", {}).get("asset_role") == "prod-gw", outs[0]
        assert "asset_role" not in outs[1].get("unmapped", {}), outs[1]
        timeline.step("lookup_ok")

        # 5. Legacy shorthands (Rename field, Remove field, Set field, Redact fields)
        _add_step(page, "Rename field")
        page.fill(field(_textbox("Field path"), "legacy_in"), field(_textbox("Target field"), "legacy_out"))
        _add_step(page, "Remove field")
        page.fill(field(_textbox("Field path"), "legacy_drop"))
        _add_step(page, "Set field")
        page.fill(field(_textbox("Field path"), "legacy_flag"), field(_textbox("JSON value"), "true"))
        _add_step(page, "Redact fields")
        page.fill(field(_textbox("Fields"), "legacy_secret"), field(_textbox("Replacement"), "[HIDDEN]"))
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        out0 = _all_outputs(res)[0]
        assert out0.get("legacy_out") == "leg-val" and "legacy_in" not in out0, out0
        assert "legacy_drop" not in out0, out0
        assert out0.get("legacy_flag") is True, out0
        assert out0.get("legacy_secret") == "[HIDDEN]", out0
        timeline.step("legacy_shorthands_all_4_ok")

        # 6. Advanced VRL (CodeMirror VrlEditor) + Step list Duplicate/Disable/Delete controls
        _add_step(page, "Advanced VRL")
        page.fill(field(_textbox("Step name"), "Custom VRL"))
        page.editor_fill({"css": ".cm-content"}, '.vrl_checked = "yes"')
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert _all_outputs(res)[0].get("vrl_checked") == "yes"

        # Toggle disable -> verify step stops mutating -> re-enable
        page.click({"role": "checkbox", "name": "Enable Custom VRL"})
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_out=3)
        assert "vrl_checked" not in _all_outputs(res)[0]
        page.click({"role": "checkbox", "name": "Enable Custom VRL"})
        # Duplicate + Delete copy
        page.click({"role": "button", "name": "Duplicate Custom VRL"})
        page.wait_text("Custom VRL copy", exact=False, timeout_ms=10_000)
        _delete_step(page, "Custom VRL copy")
        timeline.step("advanced_vrl_and_controls_ok")

        # 7. Filter: test BOTH `keep` and `drop` actions
        _add_step(page, "Filter")
        page.fill(field(_textbox("Step name"), "Noise Filter"))
        page.fill(field(_predicate(page), '.kind != "noise"'))
        page.choose(_combobox("Matching events"), "Keep only", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(
            nano, page, sid, draft, raw_events, expect_in=3, expect_out=2, expect_dropped=1
        )
        assert all(o.get("kind") != "noise" for o in _all_outputs(res))

        page.fill(field(_predicate(page), '.kind == "noise"'))
        page.choose(_combobox("Matching events"), "Drop", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        _run_preview_and_verify(
            nano, page, sid, draft, raw_events, expect_in=3, expect_out=2, expect_dropped=1
        )
        timeline.step("filter_keep_and_drop_ok")

        # 8. Sample (ratio + consistent key + always-keep exempt condition)
        _add_step(page, "Sample")
        page.fill(
            field(_textbox("Step name"), "Traffic Sampler"),
            field(_spinbutton("Keep 1 in every N events"), "100"),
            field(_textbox("Consistent sampling key"), "sample_key"),
            field(_textbox("Always keep condition"), '.priority == "high"'),
        )
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, raw_events, expect_in=3, expect_errors=0)
        outs = _all_outputs(res)
        assert any(o.get("priority") == "high" and o.get("vrl_checked") == "yes" for o in outs), outs
        timeline.step("sample_ok", out_count=len(outs))

        # 9. Publish the entire 14-step chained pipeline through Review release -> Publish release!
        before_versions = len(_versions(nano, sid))
        _publish(page)
        eventually(
            lambda: _versions(nano, sid),
            timeout=60,
            desc="chained multi-step pipeline published",
            ok=lambda vs: len(vs) == before_versions + 1,
        )
        timeline.step("chained_publish_ok", total_versions=len(_versions(nano, sid)))

        # 10. Live nano/spool wire verification when local ingest endpoint is reachable
        ingest_url = os.environ.get("E2E_TARGET_NANOSTORE_INGEST_URL", "http://127.0.0.1:18080")
        try:
            health = httpx.get(f"{ingest_url}/health", timeout=2.0)
            spool_live = health.status_code == 200 and bool(preview_only)
        except Exception:
            spool_live = False

        if spool_live:
            cred_id, raw_tok = nano.issue_token(sid, f"{rk}-tok")
            try:
                ndjson = "\n".join([
                    json.dumps({"message": json.dumps(sample_objs[0], separators=(",", ":"))}),
                    json.dumps({"message": json.dumps(sample_objs[2], separators=(",", ":"))}),
                ])
                resp = eventually(
                    lambda: httpx.post(
                        f"{ingest_url}/ingest",
                        content=ndjson,
                        headers={
                            "Content-Type": "application/x-ndjson",
                            "Authorization": f"Bearer {raw_tok}",
                            "X-Source-Type": rk,
                        },
                        timeout=10.0,
                    ),
                    timeout=20,
                    interval=1,
                    desc="nano/spool ingest token active",
                    ok=lambda r: r.status_code == 200,
                )
                body = resp.json()
                timeline.step("spool_live_ingest", response=body)
                assert body.get("accepted") == 1, body
                assert body.get("pipeline_dropped_events") == 1, body
                assert body.get("unknown_quarantined", 0) == 0, body
            finally:
                nano.revoke_token(cred_id)
    finally:
        nano.delete_source(sid)


def test_pipeline_preview_only_steps_ui(nano: Nano, page: uilib.UiPage, request, timeline) -> None:
    """Exercise all 4 stateful / multi-event step kinds (Split events, Combine or
    summarize, Dedupe, Route) in the browser UI, verify exact preview transforms,
    and verify fail-closed publish on deployments where they are preview-only."""
    rk = route_key(request.node.nodeid, "pipe-adv")
    src = nano.create_draft_source(name=rk, route_key=rk)
    sid = src["id"]
    try:
        caps = api_expect(nano.api.get(f"/api/log-sources/{sid}/pipe-capabilities"), 200)
        assert caps["preview_enabled"], "draft preview is off on this stack (NANO_PIPE_PREVIEW_ENABLED)"
        preview_only = _preview_only_map(caps)
        timeline.step("capabilities", preview_only=sorted(preview_only))

        page.goto(f"/ingestion/pipelines/{sid}")
        _clear_default_parser_step(page)

        # Base Parse step so each of the 4 steps runs on clean structured JSON fields
        _add_step(page, "Parse")
        page.choose(_combobox("Format"), "JSON", exact=True)
        page.fill(field(_textbox("Input field"), "message"))
        _, updated_at = _save_and_get_draft(nano, page, sid)

        def _assert_publish_policy(step_kind: str) -> None:
            if step_kind not in preview_only:
                return
            page.wait_text("Preview only on this deployment", exact=False, timeout_ms=10_000)
            before = len(_versions(nano, sid))
            page.click({"role": "button", "name": "Review release"}, timeout_ms=30_000)
            dlg = {"role": "dialog"}
            page.wait_text("Steps this deployment cannot publish", exact=False, timeout_ms=20_000)
            page.click({"role": "checkbox", "name": "Acknowledge preview-only steps", "within": dlg})
            page.click({"role": "button", "name": "Publish release", "within": dlg})
            page.wait_text("Release was not published", exact=False, timeout_ms=30_000)
            page.click({"role": "button", "name": "Back to editor", "within": dlg})
            page.wait_for(dlg, gone=True, timeout_ms=15_000)
            assert len(_versions(nano, sid)) == before, f"{step_kind} must fail closed on publish"

        # 1. Split events (1 input array -> 3 outputs preserving host context)
        split_events = _paste_events(page, [{"host": "web-01", "items": ["alpha", "beta", "gamma"]}])
        _add_step(page, "Split events")
        page.fill(
            field(_textbox("Array field"), ".items"),
            field(_textbox("Output field"), ".item"),
            field(_textbox("Retained context fields"), "host"),
            field(_spinbutton("Maximum outputs per input"), "10"),
        )
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(
            nano, page, sid, draft, split_events, expect_in=1, expect_out=3, expect_dropped=0
        )
        outs = _all_outputs(res)
        assert [o.get("item") for o in outs] == ["alpha", "beta", "gamma"], outs
        assert all(o.get("host") == "web-01" for o in outs), outs
        # Verify multi-output selector renders in the UI
        assert page.count({"role": "combobox", "name": "Output event"}) == 1
        _assert_publish_policy("split")
        _delete_step(page, "Split events")
        timeline.step("split_ok", preview_only="split" in preview_only)

        # 2. Combine or summarize (3 events sharing src_ip -> 1 reduced summary with count=3 & bytes sum=60)
        combine_events = _paste_events(page, [
            {"src_ip": "10.0.0.5", "bytes": 10},
            {"src_ip": "10.0.0.5", "bytes": 20},
            {"src_ip": "10.0.0.5", "bytes": 30},
        ])
        _add_step(page, "Combine or summarize")
        page.fill(
            field(_textbox("Group keys"), "src_ip"),
            field(_textbox("Count field"), "unmapped.event_count"),
            field(_textbox("Merge rules"), json.dumps({"bytes": "sum"})),
            field(_spinbutton("Maximum events per group"), "10"),
            field(_spinbutton("Flush timeout"), "5"),
        )
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(nano, page, sid, draft, combine_events, expect_in=3, expect_out=1)
        outs = _all_outputs(res)
        assert len(outs) == 1 and outs[0].get("unmapped", {}).get("event_count") == 3, outs
        assert outs[0].get("bytes") == 60, outs
        _assert_publish_policy("combine")
        _delete_step(page, "Combine or summarize")
        timeline.step("combine_ok", preview_only="combine" in preview_only)

        # 3. Dedupe (3 events with 1 duplicate -> 2 outputs, 1 dropped)
        dedupe_events = _paste_events(page, [
            {"dedupe_key": "evt-dup", "seq": 1},
            {"dedupe_key": "evt-dup", "seq": 2},
            {"dedupe_key": "evt-unique", "seq": 3},
        ])
        _add_step(page, "Dedupe")
        page.fill(
            field(_textbox("Comparison fields"), "dedupe_key"),
            field(_spinbutton("Maximum cached events"), "100"),
        )
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(
            nano, page, sid, draft, dedupe_events, expect_in=3, expect_out=2, expect_dropped=1
        )
        outs = _all_outputs(res)
        assert [o.get("dedupe_key") for o in outs] == ["evt-dup", "evt-unique"], outs
        _assert_publish_policy("dedupe")
        _delete_step(page, "Dedupe")
        timeline.step("dedupe_ok", preview_only="dedupe" in preview_only)

        # 4. Route (first match: branch `alerts` for .level == "error", unmatched dropped)
        route_events = _paste_events(page, [
            {"level": "error", "msg": "auth burst"},
            {"level": "info", "msg": "health ok"},
        ])
        _add_step(page, "Route")
        page.choose(_combobox("Matching behavior"), "First match", exact=True)
        page.fill(
            field({"role": "textbox", "name": "Branch 1 label"}, "alerts"),
            field({"role": "textbox", "name": "Branch 1 predicate"}, '.level == "error"'),
            field(_textbox("Branch label field"), "unmapped.pipe_route"),
        )
        page.choose(_combobox("Unmatched events"), "Drop", exact=True)
        draft, updated_at = _save_and_get_draft(nano, page, sid, updated_at)
        res = _run_preview_and_verify(
            nano, page, sid, draft, route_events, expect_in=2, expect_out=1, expect_dropped=1
        )
        outs = _all_outputs(res)
        assert len(outs) == 1 and outs[0].get("unmapped", {}).get("pipe_route") == "alerts", outs
        _assert_publish_policy("route")
        _delete_step(page, "Route")
        timeline.step("route_ok", preview_only="route" in preview_only)
    finally:
        nano.delete_source(sid)


def test_pipeline_live_tap_spool_ui(nano: Nano, page: uilib.UiPage, request, timeline) -> None:
    """Exercise Pipelines Live Tap in the real browser against nano/spool ingest:
    start capture -> ship live HTTP events -> observe captured events in `Tapped events`
    listbox -> click `Preview these events` -> run Draft preview on captured live events."""
    rk = route_key(request.node.nodeid, "pipetap")
    tag = secrets.token_hex(3)
    src = nano.create_draft_source(name=rk, route_key=rk)
    sid = src["id"]
    cred_id: str | None = None

    try:
        caps = api_expect(nano.api.get(f"/api/log-sources/{sid}/pipe-capabilities"), 200)
        if not caps.get("live_tap_enabled"):
            pytest.skip("live tap is not enabled on this stack")

        endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
        ingest_url = endpoint["nano_https_url"]
        cred_id, ingest_token = nano.issue_token(sid, name=f"pipe-tap-{tag}")
        page.driver.register_secret(ingest_token)

        page.goto(f"/ingestion/pipelines/{sid}")
        page.wait_for({"role": "tab", "name": rx("^Live tap")}, timeout_ms=30_000)
        page.click({"role": "tab", "name": rx("^Live tap")})

        # Short window + small event cap so live tap completes quickly once events arrive.
        page.fill(
            field(_spinbutton("Window"), "15"),
            field(_spinbutton("Events"), "2"),
        )
        page.click({"role": "button", "name": "Start live tap", "exact": True})
        page.wait_for({"testid": "tap-remaining"}, timeout_ms=30_000)

        tap_failures = ("No events during the window", "Live tap unavailable", "Tap failed")
        deadline = time.monotonic() + 45
        sent = 0
        while True:
            if page.count({"text": "Tap completed", "exact": False}):
                break
            ended = [t for t in tap_failures if page.count({"text": t, "exact": False})]
            assert not ended, f"live tap ended with {ended[0]!r} after {sent} events sent"
            assert time.monotonic() < deadline, f"live tap did not complete within 45s ({sent} events sent)"
            r = httpx.post(
                ingest_url,
                json={"message": f"live-tap-marker-{tag}-{sent}", "user": f"tap_user_{tag}", "seq": sent},
                headers={"Authorization": f"Bearer {ingest_token}", "X-Source-Type": rk},
                timeout=10,
            )
            assert r.status_code == 200, r.text
            sent += 1
            time.sleep(0.8)

        tapped_box = {"role": "listbox", "name": "Tapped events"}
        assert page.count(tapped_box) == 1
        tapped_rows = page.texts({"role": "option", "within": tapped_box})
        assert len(tapped_rows) >= 1, tapped_rows
        assert any(tag in row for row in tapped_rows), tapped_rows

        # Hand tapped live events straight into Draft preview.
        page.click({"role": "button", "name": "Preview these events", "exact": True})
        page.wait_for(OUTCOMES_BOX, timeout_ms=30_000)
        preview_rows = eventually(
            lambda: page.texts(OUTCOME_ROWS),
            timeout=30,
            interval=0.5,
            desc="tapped events rendered in Draft preview",
            ok=lambda rows: len(rows) >= 1,
        )
        page.screenshot("pipelines-live-tap-preview.png", full_page=False)
        timeline.step("live_tap_ok", sent=sent, tapped=len(tapped_rows), previewed=len(preview_rows))
    finally:
        if cred_id:
            nano.api.post(f"/api/ingest-tokens/{cred_id}/revoke")
        nano.delete_source(sid)
