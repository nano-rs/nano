"""Interactive view truncation banner & opt-in async full scan (NAN-6510, open-core).

Covers the "Run full scan (async)" action inside interactive view truncation
banners (`| asset`, `| baseline`, `| lateral`, `| retro`, `| cloud`):
- Verifies against the live backend API that synchronous `POST /api/search`
  rejects `deep_scan: true` with HTTP 400 (DoS boundary).
- Runs a real `| retro` search via `deep.search(...)` while stubbing the
  phase-2 `POST /api/search/retro` response as truncated at interactive caps,
  verifying `retro-truncation-banner` and `run-full-scan-btn`.
- Clicks "Run full scan (async)" (`POST /api/search` with `async_mode: true,
  deep_scan: true`), polls `GET /api/search/jobs/{job_id}`, hydrates the
  embedded `_retro_response` (`deep_scan: true`) in-place, and verifies the
  terminal `deep-scan-ceiling-badge` with no infinite retry button.
"""

from __future__ import annotations

from typing import Any

from nano_e2e import deep
from nano_e2e import ui as uilib
from nano_e2e.client import Nano
from nano_e2e.personas import login_persona
from nano_e2e.stack import Stack


TRUNCATED_RETRO_RESPONSE: dict[str, Any] = {
    "submode": "summary",
    "axis": "indicator",
    "total_hosts": 50,
    "partial": True,
    "rows_truncated": True,
    "warnings": [
        {
            "severity": "warning",
            "code": "RETRO_SCAN_TRUNCATED",
            "message": "Retro IOC scan hit the 100000-row interactive budget.",
            "suggestion": "Narrow the time range or run a full async scan.",
        }
    ],
    "indicator": {
        "type": "ip",
        "value": "198.51.100.77",
        "source": "query",
        "campaign": None,
        "confidence": 0,
        "hits": 12,
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-14T00:00:00Z",
        "matched_fields": [["dst_endpoint.ip", 12]],
        "distinct_hosts": 2,
        "total_hosts": 50,
        "verdict": "rare",
        "top_entities": [{"id": "web-01", "hits": 12, "kind": "asset"}],
    },
}

DEEP_SCAN_JOB_ID = "sjob_e2e_deep_scan_001"

DEEP_SCAN_EMBEDDED_RETRO: dict[str, Any] = {
    **TRUNCATED_RETRO_RESPONSE,
    "deep_scan": True,
    "warnings": [
        {
            "severity": "warning",
            "code": "RETRO_SCAN_TRUNCATED",
            "message": "Retro IOC full scan reached the 500000-row safety ceiling.",
        }
    ],
    "indicator": {
        **TRUNCATED_RETRO_RESPONSE["indicator"],
        "hits": 42,
        "matched_fields": [["dst_endpoint.ip", 42]],
    },
}

DEEP_SCAN_COMPLETED_JOB: dict[str, Any] = {
    "job_id": DEEP_SCAN_JOB_ID,
    "status": "completed",
    "result": {
        "results": [
            {
                "_display_type": "retro",
                "_retro_submode": "summary",
                "_retro_axis": "indicator",
                "_retro_indicator": "198.51.100.77",
                "_retro_response": DEEP_SCAN_EMBEDDED_RETRO,
            }
        ],
        "total_count": 42,
        "execution_time_ms": 380,
        "fields": [],
        "display_type": "retro",
        "truncated": True,
        "deep_scan": True,
        "warnings": DEEP_SCAN_EMBEDDED_RETRO["warnings"],
    },
}


def test_v279_interactive_view_deep_scan_banner_flow(
    stack: Stack, nano: Nano, ui: uilib.Driver, artifact_dir, timeline
) -> None:
    with login_persona(
        stack, nano, ui, artifact_dir, "v279-deep-scan-analyst", ("search:view", "search:execute")
    ) as analyst:
        # 1. Live API DoS boundary check: sync POST /api/search must reject deep_scan: true.
        sync_resp = analyst.client.api.post(
            "/api/search",
            json={
                "query": 'ioc="198.51.100.77" | retro',
                "time_range": {
                    "start": "2026-12-01T00:00:00Z",
                    "end": "2026-12-14T00:00:00Z",
                },
                "async_mode": False,
                "deep_scan": True,
            },
        )
        assert sync_resp.status_code == 400, (
            f"sync POST /api/search with deep_scan=true must return 400, got {sync_resp.status_code}: {sync_resp.text[:300]}"
        )
        timeline.step("sync_deep_scan_rejected_400")

        # 2. Real `/search` run of `| retro` with truncated phase-2 `/api/search/retro`:
        #    verify inline truncation banner and "Run full scan (async)" button.
        page = analyst.page
        page.viewport(1440, 900)
        page.stub_api("POST", "/api/search/retro", TRUNCATED_RETRO_RESPONSE)
        deep.search(page, None, 'ioc="198.51.100.77" | retro')

        banner = {"testid": "retro-truncation-banner"}
        run_btn = {"testid": "run-full-scan-btn"}
        page.wait_for(banner, timeout_ms=15_000)
        page.wait_for(run_btn, timeout_ms=10_000)
        timeline.step("interactive_truncation_banner_visible")

        # 3. Click "Run full scan (async)" -> dispatches async POST /api/search (202)
        #    + polls GET /api/search/jobs/{id} -> hydrates embedded deep-scan payload
        #    and renders terminal ceiling badge with no retry button.
        page.stub_api(
            "POST",
            "/api/search",
            {"job_id": DEEP_SCAN_JOB_ID, "status": "queued"},
            status=202,
        )
        page.stub_api("GET", f"/api/search/jobs/{DEEP_SCAN_JOB_ID}", DEEP_SCAN_COMPLETED_JOB)

        page.click(run_btn)
        ceiling_badge = {"testid": "deep-scan-ceiling-badge"}
        page.wait_for(ceiling_badge, timeout_ms=15_000)
        assert page.count(run_btn) == 0, (
            "run-full-scan button must not re-appear after deep-scan ceiling is reached"
        )
        assert page.page_errors() == []
        timeline.step("deep_scan_hydrated_and_ceiling_reached")
