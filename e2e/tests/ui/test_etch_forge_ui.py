"""End-to-end browser tests for `nano/etch` (OCSF Forge autonomous 5-Gate
parser synthesis, live Claude Haiku 4.5 synthesis, unknown-source quarantine
self-heal, dynamic profiler profiles, revisions, disable/enable, and delete).

All scenarios are marked `existing_target` so they run against a live local
nano/spool stack (`scripts/e2e.sh run ui --target existing -- -k ...`) as well
as deployed environments.

1. `test_etch_offline_profile_forge_validate_promote_revisions_and_search_ui`:
   - Verifies legacy `/ingestion/log-sources/repositories?view=forge` redirects to `/ingestion/log-sources?workbench=1` -> `ocsf-forge-panel`
   - Opens `Profiles` drawer (`forge-profiles-trigger`) & tests `Reload Local`
   - Switches workbench to `Offline deterministic`
   - Enters unique source hint + structured auth JSON samples
   - Clicks `Profile` -> `Forge` (5-Gate Pass) -> `Validate` (Validation Passed)
   - Opens `Agent bundle` drawer (`forge-agent-bundle-btn`) and verifies clean render
   - Clicks `Promote Draft` (`Direct promoted` + ArcSwap hot-swap)
   - Opens `Revisions` drawer (`forge-revision-row-v1` + `View YAML`)
   - Toggles `Disable` -> `Disabled` -> `Enable` -> `Active`
   - Ships a live event over `:18080/ingest` -> verifies `accepted: 1`,
     `unknown_quarantined: 0`, and OCSF event searchable in Search UI (`/search`)
   - Deletes the parser through the UI `Delete` confirmation dialog.

2. `test_etch_haiku_live_synth_and_quarantine_self_heal_ui`:
   - Requires an active LLM provider on `/api/parsers/forge/status`
     (e.g. `melod:anthropic/claude-haiku-4-5`; skips cleanly when running
     in pure offline-only mode)
   - Sends unseen proprietary security events with a unique schema fingerprint
     to `:18080/ingest` and asserts `unknown_quarantined >= 1`
   - Opens `/ingestion/log-sources?workbench=1`, clicks `Refresh`, locates
     the quarantined fingerprint in `forge-quarantine-table`, and clicks
     1-click `Forge <fingerprint>` with `Active provider` selected
   - Verifies live Claude Haiku 4.5 synthesizes an OCSF 1.10.0 parser passing
     all 5 Gates (`5-Gate Pass`)
   - Clicks `Promote Draft` (`Direct promoted`), re-sends the same unseen log
     format with a fresh user marker, asserts `accepted: 1, unknown_quarantined: 0`,
     and verifies the Haiku-parsed event is searchable in Search UI (`/search`).
"""

from __future__ import annotations

import json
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


def _forge_status(nano: Nano) -> dict[str, Any]:
    return api_expect(nano.api.get("/api/parsers/forge/status"), 200)


def _close_sheet(page: uilib.UiPage) -> None:
    dlg = {"role": "dialog"}
    if not page.count(dlg):
        return
    close_btn = {"role": "button", "name": rx("^Close$"), "within": dlg}
    if page.count(close_btn):
        page.click(close_btn)
    else:
        page.chord("Escape")
    page.wait_for(dlg, gone=True, timeout_ms=15_000)


def _find_quarantined_fp(nano: Nano, needle: str) -> str | None:
    st = _forge_status(nano)
    for entry in st.get("quarantined_entries") or []:
        lines = entry.get("sample_lines") or []
        if any(needle in line for line in lines) or needle in str(entry.get("source_hint") or ""):
            return str(entry["fingerprint"])
    return None


def _cleanup_source_and_token(nano: Nano, sid: str | None, cred_id: str | None) -> None:
    if cred_id:
        nano.api.post(f"/api/ingest-tokens/{cred_id}/revoke")
    if sid:
        nano.api.delete(f"/api/log-sources/{sid}")


# ---------------------------------------------------------------------------
# 1. Offline deterministic full lifecycle + profiles + revisions + delete
# ---------------------------------------------------------------------------


def test_etch_offline_profile_forge_validate_promote_revisions_and_search_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    tag = secrets.token_hex(3)
    source_hint = f"e2e_etch_off_{tag}"
    rk = route_key(request.node.nodeid, f"etchoff{tag}")
    live_user = f"etch_off_usr_{tag}"
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # Unique key prefix prevents accidental auto-detect match by built-in vendor parsers.
    key_prefix = f"eo{tag}"
    samples = [
        json.dumps(
            {
                f"{key_prefix}_schema": "v1",
                "timestamp": now_iso,
                "event_type": "user_login",
                "username": "alice_seed",
                "src_ip": "198.51.100.11",
                "dst_host": "idp-edge-01",
                "auth_result": "success",
                "message": "User alice_seed logged in via SSO",
            },
            separators=(",", ":"),
        ),
        json.dumps(
            {
                f"{key_prefix}_schema": "v1",
                "timestamp": now_iso,
                "event_type": "user_login",
                "username": "bob_seed",
                "src_ip": "198.51.100.12",
                "dst_host": "idp-edge-02",
                "auth_result": "failure",
                "message": "User bob_seed failed MFA challenge",
            },
            separators=(",", ":"),
        ),
        json.dumps(
            {
                f"{key_prefix}_schema": "v1",
                "timestamp": now_iso,
                "event_type": "user_login",
                "username": "carol_seed",
                "src_ip": "198.51.100.13",
                "dst_host": "idp-edge-01",
                "auth_result": "success",
                "message": "User carol_seed logged in via WebAuthn",
            },
            separators=(",", ":"),
        ),
    ]

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    ingest_url = endpoint["nano_https_url"]

    promoted_parser_name: str | None = None
    sid: str | None = None
    cred_id: str | None = None

    try:
        src = nano.create_draft_source(name=rk, route_key=source_hint)
        sid = src["id"]
        cred_id, ingest_token = nano.issue_token(sid, name=f"etch-off-{tag}")
        page.driver.register_secret(ingest_token)

        # Verify legacy `?view=forge` bookmark redirects cleanly to the fleet Etch workbench on Log Sources (NAN-6185).
        page.goto("/ingestion/log-sources/repositories?view=forge")
        page.wait_for({"testid": "ocsf-forge-panel"}, timeout_ms=30_000)
        page.wait_for({"testid": "forge-kpi-grid"}, timeout_ms=20_000)
        page.wait_for({"testid": "forge-drift-section"}, timeout_ms=20_000)
        assert page.count({"testid": "forge-active-provider"}) == 1

        # --- Profiles drawer & Reload Local ---
        page.click({"testid": "forge-profiles-trigger"})
        page.wait_text("Forge Profiler Profiles", exact=False, timeout_ms=15_000)
        page.wait_text("Active Profiles", exact=False, timeout_ms=15_000)
        page.click({"role": "button", "name": "Reload Local", "exact": True})
        page.wait_text("Forge profiles reloaded", exact=False, timeout_ms=20_000)
        _close_sheet(page)
        timeline.step("profiles_drawer_reloaded")

        # --- Switch to Offline deterministic & enter unique source hint + samples ---
        page.click({"role": "button", "name": "Offline deterministic", "exact": True})
        page.fill(field({"role": "textbox", "name": "Source hint"}, source_hint))
        page.fill(field({"role": "textbox", "name": "Raw log samples"}, "\n".join(samples)))

        # --- Stage 1: Profile ---
        page.click({"role": "button", "name": "Profile", "exact": True})
        page.wait_for({"testid": "forge-profile-result"}, timeout_ms=30_000)
        profile_text = " ".join(page.texts({"testid": "forge-profile-result"}))
        assert "Format:" in profile_text and "Sub-clusters:" in profile_text, profile_text

        # --- Stage 2: Forge (offline deterministic draft) ---
        page.click({"role": "button", "name": "Forge", "exact": True})
        page.wait_for({"testid": "forge-synth-result"}, timeout_ms=45_000)
        synth_text = " ".join(page.texts({"testid": "forge-synth-result"}))
        strip_text = " ".join(page.texts({"testid": "forge-verification-strip"}))
        assert "5-Gate Pass" in strip_text, (synth_text, strip_text)
        assert "G1 Compile" in strip_text and "G5 Coverage" in strip_text, strip_text
        yaml_val = page.value({"role": "textbox", "name": "Parser YAML"})
        assert "name:" in yaml_val and "class_uid" in yaml_val, yaml_val[:300]

        # Extract the synthesized parser name (e.g. `e2e_etch_off_<tag>_ocsf`).
        m_name = re.search(r"^\s*name:\s*([A-Za-z0-9_.-]+)", yaml_val, re.MULTILINE)
        assert m_name, f"could not extract parser name from YAML:\n{yaml_val[:400]}"
        promoted_parser_name = m_name.group(1)
        timeline.step("offline_forged", parser=promoted_parser_name, synth=synth_text[:160])

        # --- Stage 3: Validate ---
        page.click({"role": "button", "name": "Validate", "exact": True})
        page.wait_for({"testid": "forge-validate-result"}, timeout_ms=30_000)
        val_text = " ".join(page.texts({"testid": "forge-validate-result"}))
        assert "Validation Passed" in val_text, val_text

        # --- Stage 4: Agent bundle drawer ---
        page.click({"testid": "forge-agent-bundle-btn"})
        page.wait_for({"role": "dialog"}, timeout_ms=15_000)
        _close_sheet(page)

        # --- Stage 5: Promote Draft (zero redundant LLM call, live ArcSwap) ---
        page.click({"role": "button", "name": "Promote Draft", "exact": True})
        page.wait_for({"testid": "forge-promote-result"}, timeout_ms=45_000)
        promote_text = " ".join(page.texts({"testid": "forge-promote-result"}))
        assert "Direct promoted" in promote_text, promote_text
        timeline.step("offline_promoted", parser=promoted_parser_name, promote=promote_text[:160])

        # --- Stage 6: Persisted Inventory — Revisions + Disable/Enable ---
        inv = {"testid": "forge-inventory-section"}
        row = {"role": "row", "has": promoted_parser_name, "within": inv}
        page.wait_for(row, timeout_ms=20_000)

        page.click({"role": "button", "name": "Revisions", "within": row})
        page.wait_for({"testid": "forge-revisions-sheet"}, timeout_ms=20_000)
        rev1 = {"testid": "forge-revision-row-v1"}
        page.wait_for(rev1, timeout_ms=20_000)
        page.click({"role": "button", "name": "View YAML", "exact": True, "within": rev1})
        page.wait_text("Hide YAML", exact=False, timeout_ms=10_000)
        _close_sheet(page)

        page.click({"role": "button", "name": "Disable", "within": row})
        eventually(
            lambda: " ".join(page.texts(row)),
            timeout=20,
            desc="parser marked Disabled",
            ok=lambda t: "Disabled" in t,
        )
        page.click({"role": "button", "name": "Enable", "within": row})
        eventually(
            lambda: " ".join(page.texts(row)),
            timeout=20,
            desc="parser re-enabled",
            ok=lambda t: "Active" in t,
        )
        timeline.step("inventory_revisions_and_toggle_ok", parser=promoted_parser_name)

        # --- Stage 7: Live wire ingest to nano/spool -> verify parsed & searchable ---
        live_payload = {
            f"{key_prefix}_schema": "v1",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": "user_login",
            "username": live_user,
            "src_ip": "198.51.100.77",
            "dst_host": "idp-edge-live",
            "auth_result": "success",
            "message": f"User {live_user} authenticated after nano/etch promotion",
        }
        res = httpx.post(
            ingest_url,
            json=live_payload,
            headers={"Authorization": f"Bearer {ingest_token}", "X-Source-Type": source_hint},
            timeout=10,
        )
        assert res.status_code == 200, res.text
        ingest_body = res.json()
        assert ingest_body.get("accepted", 0) >= 1, ingest_body
        assert ingest_body.get("unknown_quarantined", 0) == 0, ingest_body

        rows = eventually(
            lambda: nano.rows(f'"{live_user}"', limit=20),
            timeout=30,
            interval=1.5,
            desc="offline-forged event searchable in nano/spool",
            ok=lambda r: len(r) >= 1,
        )
        assert any(int(r.get("class_uid") or 0) > 0 for r in rows), rows[:2]

        # Verify in Search UI
        uilib.run_search(page, f'"{live_user}"')
        assert uilib.results_count(page) >= 1
        page.screenshot("etch-offline-promoted-search.png", full_page=False)

        # --- Stage 8: Delete forged parser via UI confirmation dialog ---
        page.goto("/ingestion/log-sources?workbench=1")
        page.wait_for(row, timeout_ms=30_000)
        page.click({"role": "button", "name": f"Delete {promoted_parser_name}", "within": row})
        page.click({"role": "button", "name": "Delete Parser", "exact": True})
        page.wait_for(row, gone=True, timeout_ms=20_000)
        timeline.step("ui_delete_parser_ok", parser=promoted_parser_name)
    finally:
        if promoted_parser_name:
            nano.api.delete(f"/api/parsers/forge/{promoted_parser_name}")
        _cleanup_source_and_token(nano, sid, cred_id)


# ---------------------------------------------------------------------------
# 2. Live Claude Haiku 4.5 synthesis + Unknown Quarantine -> 1-Click Forge
# ---------------------------------------------------------------------------


def test_etch_haiku_live_synth_and_quarantine_self_heal_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    st = _forge_status(nano)
    active_backend = str(st.get("active_backend") or "")
    if not active_backend or active_backend.startswith("offline"):
        pytest.skip(f"Active LLM synthesis provider not configured (active_backend={active_backend!r})")

    tag = secrets.token_hex(3)
    source_hint = f"e2e_etch_hq_{tag}"
    rk = route_key(request.node.nodeid, f"etchhq{tag}")
    key_prefix = f"hq{tag}"
    needle = f"lease_hq_{tag}"
    healed_user = f"vault_healed_{tag}"

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    ingest_url = endpoint["nano_https_url"]

    promoted_parser_name: str | None = None
    sid: str | None = None
    cred_id: str | None = None

    try:
        src = nano.create_draft_source(name=rk, route_key=source_hint)
        sid = src["id"]
        cred_id, ingest_token = nano.issue_token(sid, name=f"etch-hq-{tag}")
        page.driver.register_secret(ingest_token)

        # --- Step 1: Ship 3 unseen proprietary events -> MUST land in unknown quarantine ---
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        seed_events = [
            {
                f"{key_prefix}_vault_ver": "v4",
                f"{key_prefix}_ts": now_iso,
                f"{key_prefix}_lease": f"{needle}_{i}",
                f"{key_prefix}_actor": f"svc_vault_{i}",
                f"{key_prefix}_client_ip": f"198.51.100.{51 + i}",
                f"{key_prefix}_target_host": f"kms-node-0{i + 1}",
                f"{key_prefix}_op": "TOKEN_AUTH",
                f"{key_prefix}_outcome": "ALLOW" if i % 2 == 0 else "DENY",
            }
            for i in range(3)
        ]
        res_q = httpx.post(
            ingest_url,
            content="\n".join(json.dumps(e, separators=(",", ":")) for e in seed_events),
            headers={
                "Authorization": f"Bearer {ingest_token}",
                "Content-Type": "application/x-ndjson",
                "X-Source-Type": source_hint,
            },
            timeout=10,
        )
        assert res_q.status_code == 200, res_q.text
        q_body = res_q.json()
        assert q_body.get("accepted", 0) == 3, q_body
        assert q_body.get("unknown_quarantined", 0) == 3, f"expected unseen format to quarantine, got {q_body}"

        fp = eventually(
            lambda: _find_quarantined_fp(nano, needle),
            timeout=20,
            interval=0.5,
            desc="quarantined fingerprint visible in forge/status",
        )
        timeline.step("quarantined_unseen_format", fp=fp, backend=active_backend)

        # --- Step 2: Open nano/etch UI -> Quarantine table -> 1-click Forge via Active Provider (Haiku 4.5) ---
        page.goto("/ingestion/log-sources?workbench=1")
        page.wait_for({"testid": "ocsf-forge-panel"}, timeout_ms=30_000)

        provider_text = " ".join(page.texts({"testid": "forge-active-provider"}))
        assert "Offline" not in provider_text, f"expected live LLM provider badge, got: {provider_text}"

        page.click({"role": "button", "name": "Refresh", "exact": True})
        page.wait_for({"testid": "forge-quarantine-table"}, timeout_ms=20_000)

        # Ensure Active provider mode is selected before clicking 1-click Forge on the fingerprint row.
        page.click({"role": "button", "name": "Active provider", "exact": True})
        forge_fp_btn = {"role": "button", "name": f"Forge {fp}"}
        page.wait_for(forge_fp_btn, timeout_ms=20_000)
        page.click(forge_fp_btn)

        # Live Haiku 4.5 synthesis + 5-Gate verification can take 5–45s.
        page.wait_for({"testid": "forge-synth-result"}, timeout_ms=120_000)
        synth_text = " ".join(page.texts({"testid": "forge-synth-result"}))
        strip_text = " ".join(page.texts({"testid": "forge-verification-strip"}))
        assert "5-Gate Pass" in strip_text, (synth_text, strip_text)
        # Verify the active LLM backend (e.g., melod:anthropic/claude-haiku-4-5) actually ran.
        assert "backend=melod:" in synth_text or "haiku" in synth_text.lower() or "anthropic" in synth_text.lower(), synth_text

        yaml_val = page.value({"role": "textbox", "name": "Parser YAML"})
        m_name = re.search(r"^\s*name:\s*([A-Za-z0-9_.-]+)", yaml_val, re.MULTILINE)
        assert m_name, f"missing parser name in Haiku YAML:\n{yaml_val[:400]}"
        promoted_parser_name = m_name.group(1)
        timeline.step("haiku_synth_passed_5_gates", parser=promoted_parser_name, synth=synth_text[:200])

        # --- Step 3: Promote Draft directly (live ArcSwap hot-swap, zero extra LLM call) ---
        page.click({"role": "button", "name": "Promote Draft", "exact": True})
        page.wait_for({"testid": "forge-promote-result"}, timeout_ms=45_000)
        promote_text = " ".join(page.texts({"testid": "forge-promote-result"}))
        assert "Direct promoted" in promote_text, promote_text
        page.screenshot("etch-haiku-promoted.png", full_page=False)

        # --- Step 4: Re-send exact same proprietary log shape -> zero quarantine + searchable OCSF ---
        healed_event = {
            f"{key_prefix}_vault_ver": "v4",
            f"{key_prefix}_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            f"{key_prefix}_lease": f"{needle}_healed",
            f"{key_prefix}_actor": healed_user,
            f"{key_prefix}_client_ip": "198.51.100.88",
            f"{key_prefix}_target_host": "kms-node-healed",
            f"{key_prefix}_op": "TOKEN_AUTH",
            f"{key_prefix}_outcome": "ALLOW",
        }
        res_healed = eventually(
            lambda: httpx.post(
                ingest_url,
                json=healed_event,
                headers={"Authorization": f"Bearer {ingest_token}", "X-Source-Type": source_hint},
                timeout=10,
            ),
            timeout=20,
            interval=1,
            desc="re-ingested event accepted with 0 quarantined after Haiku promotion",
            ok=lambda r: r.status_code == 200 and r.json().get("unknown_quarantined") == 0,
        )
        assert res_healed.json().get("accepted", 0) >= 1, res_healed.json()

        rows = eventually(
            lambda: nano.rows(f'"{healed_user}"', limit=20),
            timeout=30,
            interval=1.5,
            desc="Haiku-parsed event searchable in nano/spool",
            ok=lambda r: len(r) >= 1,
        )
        assert any(int(r.get("class_uid") or 0) > 0 for r in rows), rows[:2]

        uilib.run_search(page, f'"{healed_user}"')
        assert uilib.results_count(page) >= 1
        page.screenshot("etch-haiku-healed-search.png", full_page=False)
        timeline.step("haiku_quarantine_self_heal_verified", parser=promoted_parser_name, rows=len(rows))
    finally:
        if promoted_parser_name:
            nano.api.delete(f"/api/parsers/forge/{promoted_parser_name}")
        _cleanup_source_and_token(nano, sid, cred_id)


# ---------------------------------------------------------------------------
# 3. Schema-Drift Detection -> Dry Repair -> Repair & Promote -> Rollback
# ---------------------------------------------------------------------------


def test_etch_schema_drift_repair_and_rollback_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    """Induce real schema drift against a promoted nano/etch parser, verify
    `drift-badge-{parser}` flips to `Drifted`, run `Dry Repair` and
    `Repair & Promote` in the UI, and roll back via `forge-revisions-sheet`."""
    tag = secrets.token_hex(3)
    source_hint = f"e2e_etch_drift_{tag}"
    rk = route_key(request.node.nodeid, f"drift{tag}")
    key_prefix = f"dr{tag}"
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    v1_samples = [
        json.dumps(
            {
                f"{key_prefix}_v": "1",
                "timestamp": now_iso,
                "event_type": "user_login",
                "username": f"drift_seed_{i}",
                "src_ip": f"198.51.100.{10 + i}",
                "dst_host": f"auth-gw-0{i + 1}",
                "auth_result": "success",
                "message": f"Baseline auth event {i}",
            },
            separators=(",", ":"),
        )
        for i in range(3)
    ]

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    ingest_url = endpoint["nano_https_url"]

    promoted_parser_name: str | None = None
    sid: str | None = None
    cred_id: str | None = None

    try:
        src = nano.create_draft_source(name=rk, route_key=source_hint)
        sid = src["id"]
        cred_id, ingest_token = nano.issue_token(sid, name=f"etch-drift-{tag}")
        page.driver.register_secret(ingest_token)

        # Step 1: Forge & directly promote v1 parser via UI (Offline deterministic for speed/stability)
        page.goto("/ingestion/log-sources?workbench=1")
        page.wait_for({"testid": "ocsf-forge-panel"}, timeout_ms=30_000)
        page.click({"role": "button", "name": "Offline deterministic", "exact": True})
        page.fill(field({"role": "textbox", "name": "Source hint"}, source_hint))
        page.fill(field({"role": "textbox", "name": "Raw log samples"}, "\n".join(v1_samples)))
        page.click({"role": "button", "name": "Forge", "exact": True})
        page.wait_for({"testid": "forge-synth-result"}, timeout_ms=45_000)

        yaml_val = page.value({"role": "textbox", "name": "Parser YAML"})
        m_name = re.search(r"^\s*name:\s*([A-Za-z0-9_.-]+)", yaml_val, re.MULTILINE)
        assert m_name, yaml_val[:300]
        promoted_parser_name = m_name.group(1)

        page.click({"role": "button", "name": "Promote Draft", "exact": True})
        page.wait_for({"testid": "forge-promote-result"}, timeout_ms=45_000)
        assert "Direct promoted" in " ".join(page.texts({"testid": "forge-promote-result"}))
        timeline.step("drift_v1_promoted", parser=promoted_parser_name)

        # Step 2: Check drift policy (min_events) and ship a single fast NDJSON burst
        # carrying novel unmapped keys so drift ratio spikes well above threshold.
        st = _forge_status(nano)
        policy = st.get("drift_policy") or {}
        min_events = max(int(policy.get("min_events", 100)), 100)
        burst_count = min_events + 25
        drifted_lines = [
            json.dumps(
                {
                    f"{key_prefix}_v": "2",
                    "timestamp": now_iso,
                    "event_type": "user_login",
                    "username": f"drift_usr_{i}",
                    "src_ip": "198.51.100.91",
                    "dst_host": "auth-gw-v2",
                    "auth_result": "success",
                    "message": f"Drifted schema auth event {i}",
                    f"novel_geo_country_{tag}": "US",
                    f"novel_device_trust_{tag}": "managed_high",
                },
                separators=(",", ":"),
            )
            for i in range(burst_count)
        ]
        res_burst = httpx.post(
            ingest_url,
            content="\n".join(drifted_lines),
            headers={
                "Authorization": f"Bearer {ingest_token}",
                "Content-Type": "application/x-ndjson",
                "X-Source-Type": source_hint,
            },
            timeout=20,
        )
        assert res_burst.status_code == 200, res_burst.text

        # Wait until drift_telemetry flags this parser as drifted with buffered samples.
        def _drift_snap() -> dict[str, Any] | None:
            for snap in _forge_status(nano).get("drift_telemetry") or []:
                if snap.get("parser_name") == promoted_parser_name:
                    return snap
            return None

        snap = eventually(
            _drift_snap,
            timeout=20,
            interval=0.5,
            desc=f"drift telemetry flags {promoted_parser_name} as drifted",
            ok=lambda s: bool(s) and bool(s.get("is_drifted")) and len(s.get("unmapped_key_spike_samples") or []) >= 1,
        )
        timeline.step(
            "drift_detected",
            events=snap.get("total_events"),
            spike=snap.get("unmapped_spike_ratio"),
            novel_keys=snap.get("novel_unmapped_keys"),
        )

        # Step 3: Refresh UI -> verify `drift-badge-{parser}` says `Drifted` -> Dry Repair -> Repair & Promote
        page.click({"role": "button", "name": "Refresh", "exact": True})
        badge = {"testid": f"drift-badge-{promoted_parser_name}"}
        page.wait_for(badge, timeout_ms=20_000)
        eventually(
            lambda: " ".join(page.texts(badge)).lower(),
            timeout=15,
            desc="drift badge renders Drifted",
            ok=lambda t: "drifted" in t,
        )

        drift_sec = {"testid": "forge-drift-section"}
        drift_row = {"role": "row", "has": promoted_parser_name, "within": drift_sec}
        page.click({"role": "button", "name": "Dry Repair", "exact": True, "within": drift_row})
        page.wait_for({"testid": "forge-repair-result"}, timeout_ms=45_000)
        dry_text = " ".join(page.texts({"testid": "forge-repair-result"}))
        assert promoted_parser_name in dry_text, dry_text
        timeline.step("dry_repair_ok", result=dry_text[:160])

        page.click({"role": "button", "name": "Repair & Promote", "exact": True, "within": drift_row})
        eventually(
            lambda: " ".join(page.texts({"testid": "forge-repair-result"})),
            timeout=45,
            interval=1,
            desc="Repair & Promote completed",
            ok=lambda t: "v2 promoted" in t or "v1 kept live" in t,
        )
        repair_text = " ".join(page.texts({"testid": "forge-repair-result"}))
        page.screenshot("etch-drift-repair-result.png", full_page=False)
        timeline.step("repair_and_promote_finished", result=repair_text[:180])

        # Step 4: If v2 promoted, verify Revisions drawer + 1-click Rollback back to v1!
        # (Even if golden guard kept v1 live, promote a harmless comment v2 so rollback UI is always verified.)
        inv = {"testid": "forge-inventory-section"}
        inv_row = {"role": "row", "has": promoted_parser_name, "within": inv}
        if "v2 promoted" not in repair_text:
            page.fill(field({"role": "textbox", "name": "Parser YAML"}, f"# drift e2e rev2 {tag}\n{yaml_val}"))
            page.click({"role": "button", "name": "Promote Draft", "exact": True})
            page.wait_for({"testid": "forge-promote-result"}, timeout_ms=30_000)
            assert "Direct promoted" in " ".join(page.texts({"testid": "forge-promote-result"}))

        page.click({"role": "button", "name": "Revisions", "within": inv_row})
        page.wait_for({"testid": "forge-revisions-sheet"}, timeout_ms=20_000)
        rev1 = {"testid": "forge-revision-row-v1"}
        rev2 = {"testid": "forge-revision-row-v2"}
        page.wait_for(rev2, timeout_ms=20_000)
        page.wait_for(rev1, timeout_ms=20_000)
        page.click({"role": "button", "name": "Rollback", "exact": True, "within": rev1})
        page.wait_text(f"Rolled back {promoted_parser_name} to v1", exact=False, timeout_ms=30_000)
        page.wait_for({"testid": "forge-revision-row-v3"}, timeout_ms=20_000)
        page.screenshot("etch-revisions-rollback.png", full_page=False)
        _close_sheet(page)
        timeline.step("revision_rollback_to_v1_ok", parser=promoted_parser_name)
    finally:
        if promoted_parser_name:
            nano.api.delete(f"/api/parsers/forge/{promoted_parser_name}")
        _cleanup_source_and_token(nano, sid, cred_id)
