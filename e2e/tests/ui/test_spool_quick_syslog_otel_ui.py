"""End-to-end browser tests for nano/spool Quick Connect auto-parse, live Syslog
(UDP + TCP) wire ingest, and native OTLP Observability (services, traces,
metrics, and logs backed by nano/spool `otel_store`).

All scenarios are marked `existing_target` so they run cleanly against a live
local nano/spool stack (`scripts/e2e.sh run ui --target existing -- -k ...`)
as well as deployed environments.

1. `test_quick_connect_auto_parse_and_search_ui`:
   - Opens `/ingestion/log-sources/new?mode=quick` (`QuickConnectFlow.tsx`).
   - Names a fresh log source, selects HTTP JSON, clicks `Save & issue key`.
   - Ships 3 unseen structured auth JSON events directly to `:18080/ingest`.
   - Waits for `quick-live-panel` + `quick-checklist` to detect live intake,
     run live `nano/etch` auto-parse (`quick-verification-strip`), and promote
     (automatically via active AI provider or via 1-click `Promote draft`).
   - Verifies `quick-search-parsed-link` and confirms the parsed OCSF events
     render in `/search`.

2. `test_live_syslog_udp_tcp_ingest_and_search_ui`:
   - Sends real RFC 5424 syslog frames over loopback UDP AND TCP to the live
     nano/spool syslog listener (`127.0.0.1:15514` by default, override via
     `NANO_E2E_SYSLOG_ADDR`).
   - Verifies BOTH UDP and TCP syslog events land in nano/spool and appear in
     the Search UI (`/search`).

3. `test_spool_otlp_observability_traces_metrics_logs_ui`:
   - Issues a temporary ingest token and ships native OTLP HTTP/JSON traces
     (root + child spans), gauge metrics, and logs directly to nano/spool
     (`:18080/otlp/v1/{traces,metrics,logs}`).
   - Walks `/observability/services`, `/observability/traces` -> clicks trace
     -> `/trace/:traceId` waterfall (verifying both root and child spans),
     `/trace/00000000000000000000000000000000` honest empty state,
     `/observability/metrics` (gauge chart), and `/search` (OTLP log).
"""

from __future__ import annotations

import json
import os
import secrets
import socket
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


def _cleanup_source_and_tokens(nano: Nano, slug_or_name: str, source_id: str | None = None) -> None:
    ids: set[str] = set()
    names: set[str] = {slug_or_name}
    if source_id:
        ids.add(source_id)
    for src in api_expect(nano.api.get("/api/log-sources"), 200):
        if src.get("id") in ids or slug_or_name in (src.get("match_values") or []) or src.get("name") == slug_or_name:
            ids.add(src["id"])
            if src.get("name"):
                names.add(src["name"])
    tokens = api_expect(nano.api.get("/api/ingest-tokens"), 200)
    items = tokens if isinstance(tokens, list) else tokens.get("tokens", tokens.get("credentials", []))
    for tok in items:
        if (tok.get("source_id") in ids or tok.get("source_name") in names) and tok.get("state") != "revoked":
            nano.api.post(f"/api/ingest-tokens/{tok['credential_id']}/revoke")
    for sid in ids:
        nano.api.delete(f"/api/log-sources/{sid}")


def _tcp_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# 1. Quick Connect 3-Step Flow -> Live Ingest -> Auto-Parse -> Search UI
# ---------------------------------------------------------------------------


def test_quick_connect_auto_parse_and_search_ui(
    nano: Nano, page: uilib.UiPage, timeline
) -> None:
    tag = secrets.token_hex(3)
    display_name = f"Quick Spool {tag}"
    slug = f"quick_spool_{tag}"
    key_prefix = f"qs{tag}"
    user_marker = f"quick_usr_{tag}"

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    ingest_url = endpoint["nano_https_url"]

    try:
        page.goto("/ingestion/log-sources/new?mode=quick")
        page.wait_for({"testid": "quick-connect-flow"}, timeout_ms=30_000)

        page.fill(field({"css": "#quick-source-name"}, display_name))
        page.fill(field({"testid": "quick-source-slug"}, slug))
        page.click({"testid": "quick-transport-nano_https"})
        page.click({"testid": "quick-connect-save-btn"})

        # Step 2: read one-time ingest token issued by Quick Connect.
        page.wait_for({"testid": "one-time-token"}, timeout_ms=30_000)
        token = page.value({"css": 'input[aria-label="Ingest token"]'})
        page.driver.register_secret(token)
        assert token.startswith("nit_"), "unexpected ingest token prefix"
        timeline.step("quick_connect_token_issued", slug=slug)

        # Ship 3 realistic unseen JSON auth events so Quick Connect auto-parse triggers.
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for i in range(3):
            payload = {
                f"{key_prefix}_ver": "v1",
                "timestamp": now_iso,
                "event_type": "sso_login",
                "username": f"{user_marker}_{i}",
                "src_ip": f"198.51.100.{61 + i}",
                "dst_host": f"quick-idp-0{i + 1}",
                "result": "success",
                "message": f"Quick connect login for {user_marker}_{i}",
            }
            r = eventually(
                lambda p=payload: httpx.post(
                    ingest_url,
                    json=p,
                    headers={"Authorization": f"Bearer {token}", "X-Source-Type": slug},
                    timeout=10,
                ),
                timeout=20,
                interval=1,
                desc="Quick Connect HTTP JSON ingest accepted",
                ok=lambda resp: resp.status_code == 200,
            )
            assert r.status_code == 200, r.text

        # Step 3: Live checklist detects events + runs nano/etch auto-parse.
        # Wait until either Haiku AI upgrade finishes and auto-promotes (`quick-live-actions`),
        # OR offline deterministic draft settles with an enabled `quick-promote-draft-btn`.
        page.wait_for({"testid": "quick-live-panel"}, timeout_ms=30_000)

        def _autoparse_settled() -> bool:
            if page.count({"testid": "quick-live-actions"}) > 0:
                return True
            if page.count({"testid": "quick-ai-upgrading-badge"}) > 0:
                return False
            btn = {"testid": "quick-promote-draft-btn"}
            return page.count(btn) > 0 and page.attr(btn, "disabled") is None

        eventually(
            _autoparse_settled,
            timeout=120,
            interval=1.5,
            desc="Quick Connect auto-parse promoted or ready to promote",
        )

        # If deterministic draft paused before promotion, promote via 1-click button.
        if not page.count({"testid": "quick-live-actions"}) and page.count({"testid": "quick-promote-draft-btn"}):
            page.click({"testid": "quick-promote-draft-btn"})

        page.wait_for({"testid": "quick-live-actions"}, timeout_ms=60_000)
        page.wait_for({"testid": "quick-search-parsed-link"}, timeout_ms=30_000)
        page.screenshot("quick-connect-autoparse-live.png", full_page=False)
        timeline.step("quick_connect_autoparse_promoted", slug=slug)

        # Ship one post-promotion event and verify parsed OCSF fields in Search UI.
        post_user = f"{user_marker}_post"
        r_post = httpx.post(
            ingest_url,
            json={
                f"{key_prefix}_ver": "v1",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event_type": "sso_login",
                "username": post_user,
                "src_ip": "198.51.100.79",
                "dst_host": "quick-idp-post",
                "result": "success",
                "message": f"Post-promote quick login for {post_user}",
            },
            headers={"Authorization": f"Bearer {token}", "X-Source-Type": slug},
            timeout=10,
        )
        assert r_post.status_code == 200, r_post.text

        eventually(
            lambda: nano.rows(f'"{post_user}"', limit=10),
            timeout=30,
            interval=1.5,
            desc="Quick Connect post-promote event searchable",
            ok=lambda rows: len(rows) >= 1 and any(int(r.get("class_uid") or 0) > 0 for r in rows),
        )
        uilib.run_search(page, f'"{post_user}"')
        assert uilib.results_count(page) >= 1
        page.screenshot("quick-connect-search.png", full_page=False)
    finally:
        nano.api.delete(f"/api/parsers/forge/{slug}_ocsf")
        _cleanup_source_and_tokens(nano, slug)


# ---------------------------------------------------------------------------
# 2. Live Syslog UDP + TCP Wire Ingest (:15514) -> Search UI
# ---------------------------------------------------------------------------


def test_live_syslog_udp_tcp_ingest_and_search_ui(
    nano: Nano, page: uilib.UiPage, timeline
) -> None:
    raw_addr = os.environ.get("NANO_E2E_SYSLOG_ADDR", "127.0.0.1:15514").strip()
    host, _, port_s = raw_addr.rpartition(":")
    host = host or "127.0.0.1"
    port = int(port_s)
    if not _tcp_port_open(host, port):
        pytest.skip(f"Syslog listener {host}:{port} is not reachable on this stack")

    tag = secrets.token_hex(4)
    udp_marker = f"e2e_syslog_udp_{tag}"
    tcp_marker = f"e2e_syslog_tcp_{tag}"
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # Send RFC 5424 syslog over UDP
    udp_frame = f"<34>1 {ts} fw-edge-udp sshd 4242 - - Accepted publickey for {udp_marker} from 198.51.100.21 port 51234 ssh2\n"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
        udp_sock.sendto(udp_frame.encode("utf-8"), (host, port))

    # Send RFC 5424 syslog over TCP (newline-framed)
    tcp_frame = f"<34>1 {ts} fw-edge-tcp sshd 4243 - - Accepted publickey for {tcp_marker} from 198.51.100.22 port 51235 ssh2\n"
    with socket.create_connection((host, port), timeout=5.0) as tcp_sock:
        tcp_sock.sendall(tcp_frame.encode("utf-8"))

    timeline.step("syslog_frames_sent", addr=f"{host}:{port}", udp=udp_marker, tcp=tcp_marker)

    # Confirm both UDP and TCP syslog events land in nano/spool and render in Search UI.
    for label, marker in (("udp", udp_marker), ("tcp", tcp_marker)):
        rows = eventually(
            lambda m=marker: nano.rows(f'"{m}"', limit=10),
            timeout=30,
            interval=1.5,
            desc=f"syslog {label} event indexed in nano/spool",
            ok=lambda rs: len(rs) >= 1,
        )
        timeline.step(f"syslog_{label}_indexed", count=len(rows))

    uilib.run_search(page, f'"{udp_marker}" OR "{tcp_marker}"')
    eventually(
        lambda: uilib.results_count(page),
        timeout=20,
        interval=1,
        desc="both UDP and TCP syslog events visible in Search UI",
        ok=lambda n: n >= 2,
    )
    page.screenshot("syslog-udp-tcp-search.png", full_page=False)


# ---------------------------------------------------------------------------
# 3. Native nano/spool OTLP Observability (Services, Traces, Metrics, Logs)
# ---------------------------------------------------------------------------


def test_spool_otlp_observability_traces_metrics_logs_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    rk = route_key(request.node.nodeid, "otlpui")
    tag = secrets.token_hex(4)
    service = f"nano-spool-svc-{tag}"
    trace_id = secrets.token_hex(16)
    root_span_id = secrets.token_hex(8)
    child_span_id = secrets.token_hex(8)
    metric_name = f"nano.e2e.spool_gauge_{tag}"
    log_marker = f"otlp_spool_log_{tag}"

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    traces_url = endpoint["otlp_traces_url"]
    metrics_url = endpoint["otlp_metrics_url"]
    logs_url = endpoint["otlp_logs_url"]

    src = nano.create_draft_source(name=rk, route_key=rk)
    sid = src["id"]
    cred_id: str | None = None

    try:
        cred_id, token = nano.issue_token(sid, name=f"otlp-ui-{tag}")
        page.driver.register_secret(token)
        headers = {"Authorization": f"Bearer {token}", "X-Source-Type": rk}

        now_ns = int(time.time() * 1e9)
        start_root = str(now_ns - 25_000_000)
        end_root = str(now_ns)
        start_child = str(now_ns - 20_000_000)
        end_child = str(now_ns - 5_000_000)

        # 1. Ship OTLP HTTP/JSON traces (root + child span)
        traces_payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": service}},
                            {"key": "deployment.environment", "value": {"stringValue": "e2e-spool"}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "nano.e2e.tracer", "version": "1.0.0"},
                            "spans": [
                                {
                                    "traceId": trace_id,
                                    "spanId": root_span_id,
                                    "name": f"{log_marker}-root",
                                    "kind": 2,
                                    "startTimeUnixNano": start_root,
                                    "endTimeUnixNano": end_root,
                                    "status": {"code": 1},
                                },
                                {
                                    "traceId": trace_id,
                                    "spanId": child_span_id,
                                    "parentSpanId": root_span_id,
                                    "name": f"{log_marker}-child",
                                    "kind": 3,
                                    "startTimeUnixNano": start_child,
                                    "endTimeUnixNano": end_child,
                                    "status": {"code": 1},
                                },
                            ],
                        }
                    ],
                }
            ]
        }
        r_tr = eventually(
            lambda: httpx.post(traces_url, json=traces_payload, headers=headers, timeout=10),
            timeout=20,
            interval=1,
            desc="OTLP traces accepted",
            ok=lambda r: r.status_code == 200,
        )
        assert r_tr.status_code == 200, r_tr.text

        # 2. Ship OTLP HTTP/JSON gauge metric (2 samples)
        metrics_payload = {
            "resourceMetrics": [
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
                    "scopeMetrics": [
                        {
                            "scope": {"name": "nano.e2e.meter"},
                            "metrics": [
                                {
                                    "name": metric_name,
                                    "description": "nano/spool E2E gauge",
                                    "unit": "ms",
                                    "gauge": {
                                        "dataPoints": [
                                            {"timeUnixNano": str(now_ns - 60_000_000_000), "asDouble": 4.2},
                                            {"timeUnixNano": str(now_ns), "asDouble": 7.8},
                                        ]
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        r_met = httpx.post(metrics_url, json=metrics_payload, headers=headers, timeout=10)
        assert r_met.status_code == 200, r_met.text

        # 3. Ship OTLP HTTP/JSON log record linked to the trace
        logs_payload = {
            "resourceLogs": [
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
                    "scopeLogs": [
                        {
                            "logRecords": [
                                {
                                    "timeUnixNano": str(now_ns),
                                    "severityText": "INFO",
                                    "traceId": trace_id,
                                    "spanId": root_span_id,
                                    "body": {"stringValue": f"{log_marker} request completed"},
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        r_log = httpx.post(logs_url, json=logs_payload, headers=headers, timeout=10)
        assert r_log.status_code == 200, r_log.text

        # Confirm trace & log are visible through search APIs before walking UI.
        eventually(
            lambda: api_expect(
                nano.search_http.get(
                    f"/api/search/trace/{trace_id}", headers={"x-nano-cache-bypass": "1"}
                ),
                200,
            ).get("span_count", 0),
            timeout=30,
            interval=1.5,
            desc="OTLP trace spans indexed in nano/spool",
            ok=lambda n: n == 2,
        )
        eventually(
            lambda: nano.rows(f'"{log_marker}"', limit=5),
            timeout=30,
            interval=1.5,
            desc="OTLP log indexed in nano/spool",
            ok=lambda rows: len(rows) >= 1,
        )
        timeline.step("otlp_spool_data_indexed", trace_id=trace_id, service=service, metric=metric_name)

        # UI 1: Services list
        page.goto("/observability/services")
        page.wait_text(service, exact=False, timeout_ms=45_000)
        page.screenshot("spool-otlp-services.png", full_page=False)

        # UI 2: Traces list -> click trace -> Distributed trace waterfall
        page.goto("/observability/traces")
        page.wait_text(trace_id, exact=False, timeout_ms=45_000)
        page.click({"text": trace_id, "exact": True})
        page.wait_text("Distributed trace", exact=False, timeout_ms=30_000)
        page.wait_text(f"{log_marker}-root", exact=False, timeout_ms=20_000)
        page.wait_text(f"{log_marker}-child", exact=False, timeout_ms=20_000)
        page.screenshot("spool-otlp-trace-waterfall.png", full_page=False)

        # UI 3: Unknown trace renders honest empty state
        page.goto("/trace/00000000000000000000000000000000")
        page.wait_text("No spans found for this trace.", exact=False, timeout_ms=30_000)

        # UI 4: Metrics explorer renders our gauge metric from nano/spool otel_store
        page.goto("/observability/metrics")
        page.wait_text("Metrics explorer", exact=False, timeout_ms=30_000)
        picker_trigger = {"role": "button", "name": rx(r"metric|Select|nano\.|^[a-z]")}
        # Open the metric selector dropdown if Metric name textbox isn't already visible.
        picker_input = {"role": "textbox", "name": "Metric name"}
        if not page.count(picker_input):
            # Click whichever metric combobox/button triggers the picker popover.
            if page.count({"role": "combobox"}):
                page.click({"role": "combobox"})
            else:
                page.click(picker_trigger)
        page.wait_for(picker_input, timeout_ms=15_000)
        page.fill(field(picker_input, metric_name))
        page.click({"text": metric_name, "exact": True})
        page.wait_text(metric_name, exact=False, timeout_ms=20_000)
        page.wait_text("No samples for this metric in the selected range.", exact=False, gone=True, timeout_ms=30_000)
        page.screenshot("spool-otlp-metrics.png", full_page=False)

        # UI 5: OTLP log visible in Search UI
        uilib.run_search(page, f'"{log_marker}"')
        assert uilib.results_count(page) >= 1
        page.screenshot("spool-otlp-log-search.png", full_page=False)
    finally:
        if cred_id:
            nano.api.post(f"/api/ingest-tokens/{cred_id}/revoke")
        nano.delete_source(sid)
