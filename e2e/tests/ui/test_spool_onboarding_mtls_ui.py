"""End-to-end browser tests for nano/spool onboarding, Vector Native mTLS PKI,
native transport safety warnings, live wire ingest -> Search UI, and Storage
Settings (`?tab=nanostore`).

All scenarios are marked `existing_target` so they run cleanly against a live
local nano/spool stack (`scripts/e2e.sh run ui --target existing -- -k ...`)
as well as deployed environments.

1. `test_vector_mtls_credentials_full_lifecycle_ui`:
   `/ingestion/log-sources/credentials` -> Vector mTLS tab -> listener active
   status -> Generate cert -> copy PEM bundle from UI -> REAL Python mutual-TLS
   handshake to `:6000` -> Renew (verify BOTH old & new leaves accepted during
   zero-downtime same-CA rollover) -> Revoke (verify immediate TLS rejection on
   `:6000`) -> Sign existing OpenSSL ECDSA P-256 CSR (private key stays local,
   no key returned in UI, real mTLS handshake succeeds) -> Sync nodes.
2. `test_onboarding_wizard_native_transports_ui`:
   `/ingestion/log-sources/new` -> Syslog anti-internet-exposure CIDR warning
   + rsyslog/syslog-ng tabs -> Vector Native inline mTLS certificate minting +
   live `vector.toml` update.
3. `test_onboarding_wizard_live_ingest_forge_vrl_and_search_ui`:
   `/ingestion/log-sources/new` -> Custom source -> HTTP JSON -> UI token
   issuance (`nit_*`) -> live wire ingest across HTTP JSON, Splunk HEC, and
   OTLP HTTP -> FirstEventPanel live detection & auto-parse -> Parse step bad
   VRL blocked at Review gate -> inline OCSF 1.10.0 Forge (`Forge OCSF 1.10.0`)
   -> Validate -> Publish source -> post-publish event searchable by OCSF
   fields in Search UI (`/search`).
4. `test_storage_settings_spool_tab_ui`:
   `/settings/storage?tab=nanostore` loads cleanly and switches to/from
   PostgreSQL tab with zero layout/console errors.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from nano_e2e import ui as uilib
from nano_e2e.client import Nano
from nano_e2e.client import expect as api_expect
from nano_e2e.runid import route_key
from nano_e2e.ui import field, rx
from nano_e2e.waits import eventually

pytestmark = pytest.mark.existing_target

# A VRL compile error on line 2: unhandled fallible call (E103).
BAD_VRL = '.class_uid = 3002\n.actor.user.name = upcase(.user)\n'

GOOD_VRL_TEMPLATE = """
parsed, _err = parse_json(string(.message) ?? "")
. = merge(., object(parsed) ?? {})
del(.action)
del(.timestamp)
.class_uid = 3002
.category_uid = 3
.activity_id = 1
.type_uid = 300201
.severity_id = 1
.time = to_unix_timestamp(now(), unit: "milliseconds")
.metadata.version = "1.10.0"
.metadata.product.name = "nano-spool-e2e"
.metadata.product.vendor_name = "nano"
.metadata.log_source = "{rk}"
u = to_string(del(.user)) ?? "unknown"
.actor.user.name = u
.user.name = u
.src_endpoint.ip = to_string(del(.ip)) ?? null
.dst_endpoint.hostname = to_string(del(.host)) ?? null
.service.name = "nano-spool-auth"
""".strip()


def _parse_host_port(listen_addr: str) -> tuple[str, int]:
    """Parse `host:port` (or `:port` -> 127.0.0.1:port) from vector-native status."""
    raw = listen_addr.strip()
    if raw.startswith(":"):
        return ("127.0.0.1", int(raw[1:]))
    host, _, port_s = raw.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    if host == "0.0.0.0":
        host = "127.0.0.1"
    return (host, int(port_s))


def _mtls_handshake(host: str, port: int, ca_path: Path, crt_path: Path, key_path: Path, timeout: float = 5.0) -> None:
    """Perform a real TLS 1.2/1.3 mutual-TLS handshake against the Vector native listener.

    Under TLS 1.3, server-side client-certificate rejection often arrives as a
    post-handshake TLS alert right after `do_handshake()`, so we perform a brief
    peek/read to make sure the peer actually accepted our client certificate
    instead of sending `unknown_ca` / `certificate_required`.
    """
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    # Python 3.13+ enables VERIFY_X509_STRICT by default, which rejects dev server
    # certs signed by a local CA that omit X.509v3 Authority Key Identifier.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    ctx.check_hostname = False
    ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            tls_sock.settimeout(0.6)
            try:
                # If the server rejected our client cert in TLS 1.3, reading yields
                # ssl.SSLError (TLSV1_ALERT_UNKNOWN_CA / CERTIFICATE_REQUIRED) or EOF.
                data = tls_sock.recv(1)
                if data == b"":
                    raise ssl.SSLError("peer closed connection immediately after handshake")
            except TimeoutError:
                # Peer kept the authenticated mTLS socket open waiting for Vector frames.
                return


def _assert_mtls_rejected(host: str, port: int, ca_path: Path, crt_path: Path, key_path: Path) -> None:
    """Assert the listener rejects a revoked client certificate."""
    with pytest.raises((ssl.SSLError, ConnectionResetError, BrokenPipeError, OSError)):
        _mtls_handshake(host, port, ca_path, crt_path, key_path, timeout=4.0)


def _write_secret_file(path: Path, content: str) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def _generate_ecdsa_csr(tmp_path: Path, cn: str) -> tuple[Path, str]:
    """Generate a local ECDSA P-256 private key and PEM CSR via openssl."""
    key_path = tmp_path / f"{cn}-local.key"
    csr_path = tmp_path / f"{cn}.csr"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    os.chmod(key_path, 0o600)
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(key_path), "-subj", f"/CN={cn}", "-out", str(csr_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return key_path, csr_path.read_text(encoding="utf-8")


def _find_source_by_route(nano: Nano, rk: str) -> dict[str, Any] | None:
    sources = api_expect(nano.api.get("/api/log-sources"), 200)
    for src in sources:
        if rk in (src.get("match_values") or []) or src.get("name") == rk:
            return src
    return None


def _cleanup_sources_and_tokens(nano: Nano, route_keys: list[str], source_ids: list[str] | None = None) -> None:
    ids = set(source_ids or [])
    sources = api_expect(nano.api.get("/api/log-sources"), 200)
    names_to_clean: set[str] = set()
    for src in sources:
        if src.get("id") in ids or any(rk in (src.get("match_values") or []) or src.get("name") == rk for rk in route_keys):
            ids.add(src["id"])
            if src.get("name"):
                names_to_clean.add(src["name"])
    tokens = api_expect(nano.api.get("/api/ingest-tokens"), 200)
    items = tokens if isinstance(tokens, list) else tokens.get("tokens", tokens.get("credentials", []))
    for tok in items:
        if (tok.get("source_id") in ids or tok.get("source_name") in names_to_clean) and tok.get("state") != "revoked":
            nano.api.post(f"/api/ingest-tokens/{tok['credential_id']}/revoke")
    for sid in ids:
        nano.api.delete(f"/api/log-sources/{sid}")


def _revoke_vector_certs_by_name(nano: Nano, names: list[str]) -> None:
    if not names:
        return
    resp = nano.api.get("/api/vector-native/certs")
    if resp.status_code != 200:
        return
    for cert in resp.json().get("certs", []):
        if cert.get("name") in names and cert.get("status") != "revoked":
            nano.api.post(f"/api/vector-native/certs/{cert['id']}/revoke")


def _issue_wizard_token(page: uilib.UiPage, label: str) -> str:
    page.fill(field({"css": "#ingest-credential-label"}, label))
    page.click({"role": "button", "name": rx("^Issue")})
    page.wait_for({"testid": "one-time-token"}, timeout_ms=30_000)
    token = page.value({"css": 'input[aria-label="Ingest token"]'})
    page.driver.register_secret(token)
    assert token.startswith("nit_"), "unexpected ingest token prefix"
    return token


def _wait_sheet_closed(page: uilib.UiPage) -> None:
    dlg = {"role": "dialog"}
    if page.count(dlg):
        page.wait_for(dlg, gone=True, timeout_ms=15_000)


def _open_fresh_wizard(page: uilib.UiPage) -> None:
    """Open `/ingestion/log-sources/new` and dismiss any prior autosaved resume prompt."""
    page.goto("/ingestion/log-sources/new")
    page.wait_for({"testid": "add-feed-linear"}, timeout_ms=30_000)
    if page.count({"testid": "add-feed-restoring"}):
        page.wait_for({"testid": "add-feed-restoring"}, gone=True, timeout_ms=15_000)
    # Wait until either the source catalog OR the resume prompt finishes rendering.
    eventually(
        lambda: page.count({"testid": "choose-custom-source"}) > 0
        or page.count({"testid": "add-feed-resume-start-over"}) > 0,
        timeout=15,
        interval=0.25,
        desc="AddFeed catalog or resume prompt rendered",
    )
    if page.count({"testid": "add-feed-resume-start-over"}):
        page.click({"testid": "add-feed-resume-start-over"})
        confirm = {"role": "alertdialog"}
        if page.count(confirm):
            page.click({"role": "button", "name": "Start over", "exact": True, "within": confirm})
            page.wait_for(confirm, gone=True, timeout_ms=15_000)
        page.wait_for({"testid": "choose-custom-source"}, timeout_ms=15_000)


# ---------------------------------------------------------------------------
# 1. Vector Native mTLS PKI full UI lifecycle + real :6000 TLS handshakes
# ---------------------------------------------------------------------------


def test_vector_mtls_credentials_full_lifecycle_ui(
    nano: Nano, page: uilib.UiPage, tmp_path: Path, timeline
) -> None:
    status = api_expect(nano.api.get("/api/vector-native/status"), 200)
    if not status.get("enabled"):
        pytest.skip("Vector native (:6000) mTLS listener is disabled on this stack")

    listen_addr = status["listen_addr"]
    host, port = _parse_host_port(listen_addr)
    has_server_ca = bool(status.get("server_ca_pem"))
    tag = secrets.token_hex(3)
    gen_name = f"e2e-mtls-{tag}"
    csr_name = f"e2e-csr-{tag}"
    created_names = [gen_name, csr_name]

    try:
        page.goto("/ingestion/log-sources/credentials")
        page.wait_for({"testid": "credentials-tab-vector-mtls"}, timeout_ms=30_000)
        page.click({"testid": "credentials-tab-vector-mtls"})
        page.wait_for({"testid": "vector-mtls-panel"}, timeout_ms=30_000)

        badge_text = " ".join(page.texts({"testid": "vector-mtls-listener-badge"}))
        assert f"Active on {listen_addr}" in badge_text, badge_text

        # --- Step A: Generate client certificate in UI ---
        page.click({"testid": "vector-mtls-new-btn"})
        page.wait_for({"testid": "vector-mtls-name-field"}, timeout_ms=15_000)
        page.fill(field({"testid": "vector-mtls-name-field"}, gen_name))
        page.click({"testid": "vector-mtls-submit-btn"})
        page.wait_for({"testid": "vector-mtls-issued-bundle"}, timeout_ms=30_000)

        bundle_text = " ".join(page.texts({"testid": "vector-mtls-issued-bundle"}))
        assert "Private key is shown once and never stored by nano" in bundle_text, bundle_text
        assert page.count({"testid": "vector-mtls-file-ca"}) == 1
        assert page.count({"testid": "vector-mtls-file-crt"}) == 1
        assert page.count({"testid": "vector-mtls-file-key"}) == 1
        sync_text = " ".join(page.texts({"testid": "vector-mtls-sync-badge"}))
        assert "Synced to" in sync_text, sync_text

        # Copy PEM material through the real UI copy buttons.
        page.click({"testid": "vector-mtls-copy-crt"})
        crt1_pem = page.clipboard()
        assert "BEGIN CERTIFICATE" in crt1_pem
        page.click({"testid": "vector-mtls-copy-key"})
        key1_pem = page.clipboard()
        page.driver.register_secret(key1_pem)
        assert "BEGIN PRIVATE KEY" in key1_pem or "BEGIN EC PRIVATE KEY" in key1_pem

        ca_path: Path | None = None
        if has_server_ca:
            page.click({"testid": "vector-mtls-copy-ca"})
            ca_pem = page.clipboard()
            assert "BEGIN CERTIFICATE" in ca_pem
            ca_path = _write_secret_file(tmp_path / "ca.crt", ca_pem)

        crt1_path = _write_secret_file(tmp_path / f"{gen_name}-v1.crt", crt1_pem)
        key1_path = _write_secret_file(tmp_path / f"{gen_name}-v1.key", key1_pem)

        if ca_path is not None:
            eventually(
                lambda: (_mtls_handshake(host, port, ca_path, crt1_path, key1_path), True)[1],
                timeout=15,
                interval=0.5,
                desc="generated mTLS cert handshake on :6000",
            )
            timeline.step("mtls_generated_handshake_ok", sender=gen_name, addr=listen_addr)

        page.click({"role": "button", "name": "Done", "exact": True})
        _wait_sheet_closed(page)
        row_sel = {"testid": f"vector-mtls-row-{gen_name}"}
        page.wait_for(row_sel, timeout_ms=20_000)
        row_text = " ".join(page.texts(row_sel))
        assert "Active" in row_text and "Generated" in row_text, row_text

        # --- Step B: Renew cert (zero-downtime same-CA rollover) ---
        page.click({"testid": f"vector-mtls-renew-{gen_name}"})
        page.wait_for({"testid": "vector-mtls-confirm-renew-btn"}, timeout_ms=15_000)
        page.click({"testid": "vector-mtls-confirm-renew-btn"})
        page.wait_for({"testid": "vector-mtls-issued-bundle"}, timeout_ms=30_000)

        page.click({"testid": "vector-mtls-copy-crt"})
        crt2_pem = page.clipboard()
        assert "BEGIN CERTIFICATE" in crt2_pem and crt2_pem != crt1_pem
        page.click({"testid": "vector-mtls-copy-key"})
        key2_pem = page.clipboard()
        page.driver.register_secret(key2_pem)
        crt2_path = _write_secret_file(tmp_path / f"{gen_name}-v2.crt", crt2_pem)
        key2_path = _write_secret_file(tmp_path / f"{gen_name}-v2.key", key2_pem)

        if ca_path is not None:
            # Both the new leaf AND the previous leaf MUST succeed during rollover.
            _mtls_handshake(host, port, ca_path, crt2_path, key2_path)
            _mtls_handshake(host, port, ca_path, crt1_path, key1_path)
            timeline.step("mtls_renewed_dual_leaf_ok", sender=gen_name)

        page.click({"role": "button", "name": "Done", "exact": True})
        _wait_sheet_closed(page)
        eventually(
            lambda: " ".join(page.texts(row_sel)),
            timeout=15,
            desc="renewed count shown in table",
            ok=lambda t: "×1 renewed" in t,
        )

        # --- Step C: Revoke cert -> immediate rejection on :6000 ---
        page.click({"testid": f"vector-mtls-revoke-{gen_name}"})
        page.click({"role": "button", "name": "Revoke certificate", "exact": True})
        eventually(
            lambda: " ".join(page.texts(row_sel)),
            timeout=20,
            desc="revoked badge rendered",
            ok=lambda t: "Revoked" in t,
        )
        if ca_path is not None:
            eventually(
                lambda: (_assert_mtls_rejected(host, port, ca_path, crt2_path, key2_path), True)[1],
                timeout=15,
                interval=0.5,
                desc="revoked v2 leaf rejected on :6000",
            )
            _assert_mtls_rejected(host, port, ca_path, crt1_path, key1_path)
            timeline.step("mtls_revoked_rejected_ok", sender=gen_name)

        # --- Step D: Sign existing CSR (private key stays on sender) ---
        csr_key_path, csr_pem = _generate_ecdsa_csr(tmp_path, csr_name)
        page.driver.register_secret(csr_key_path.read_text(encoding="utf-8"))

        page.click({"testid": "vector-mtls-new-btn"})
        page.wait_for({"testid": "vector-mtls-name-field"}, timeout_ms=15_000)
        page.fill(field({"testid": "vector-mtls-name-field"}, csr_name))
        page.click({"testid": "vector-mtls-csr-toggle"})
        page.wait_for({"testid": "vector-mtls-csr-textarea"}, timeout_ms=10_000)
        page.fill(field({"testid": "vector-mtls-csr-textarea"}, csr_pem))
        page.click({"testid": "vector-mtls-submit-btn"})
        page.wait_for({"testid": "vector-mtls-issued-bundle"}, timeout_ms=30_000)

        csr_bundle_text = " ".join(page.texts({"testid": "vector-mtls-issued-bundle"}))
        assert "Signed from your CSR" in csr_bundle_text, csr_bundle_text
        assert page.count({"testid": "vector-mtls-file-key"}) == 0, "CSR mode must never return a private key"

        page.click({"testid": "vector-mtls-copy-crt"})
        csr_crt_pem = page.clipboard()
        assert "BEGIN CERTIFICATE" in csr_crt_pem
        csr_crt_path = _write_secret_file(tmp_path / f"{csr_name}.crt", csr_crt_pem)

        if ca_path is not None:
            eventually(
                lambda: (_mtls_handshake(host, port, ca_path, csr_crt_path, csr_key_path), True)[1],
                timeout=15,
                interval=0.5,
                desc="CSR-signed mTLS cert handshake on :6000",
            )
            timeline.step("mtls_csr_handshake_ok", sender=csr_name)

        page.click({"role": "button", "name": "Done", "exact": True})
        _wait_sheet_closed(page)
        csr_row_sel = {"testid": f"vector-mtls-row-{csr_name}"}
        page.wait_for(csr_row_sel, timeout_ms=20_000)
        assert "CSR" in " ".join(page.texts(csr_row_sel))

        # --- Step E: Manual Sync nodes button ---
        page.click({"testid": "vector-mtls-sync-btn"})
        page.wait_text("Vector mTLS client CAs synced", exact=False, timeout_ms=20_000)
        page.screenshot("vector-mtls-full-lifecycle.png", full_page=False)
    finally:
        _revoke_vector_certs_by_name(nano, created_names)


# ---------------------------------------------------------------------------
# 2. Onboarding Wizard: Syslog CIDR safety warning + Vector Native inline mTLS
# ---------------------------------------------------------------------------


def test_onboarding_wizard_native_transports_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    rk_sys = route_key(request.node.nodeid, "syslog")
    rk_vec = route_key(request.node.nodeid, "vec")
    inline_cert_name = f"e2e-wiz-{secrets.token_hex(3)}"
    created_rks = [rk_sys, rk_vec]

    try:
        # --- Part A: Syslog transport safety warning & rsyslog / syslog-ng tabs ---
        _open_fresh_wizard(page)
        page.click({"testid": "choose-custom-source"})
        page.fill(field({"css": "#add-source-name"}, f"Syslog Safety {rk_sys[-6:]}"))
        page.click({"testid": "source-continue"})
        page.fill(field({"testid": "feed-identifier"}, rk_sys))
        page.click({"testid": "details-continue"})
        page.click({"testid": "transport-syslog"})
        page.click({"testid": "transport-continue"})

        page.wait_for({"testid": "syslog-security-warning"}, timeout_ms=30_000)
        warn_text = " ".join(page.texts({"testid": "syslog-security-warning"}))
        assert "Private networks only — do not expose Syslog to the internet" in warn_text, warn_text
        assert "NANO_OCSF_SYSLOG_ALLOW_CIDRS" in warn_text, warn_text

        # Toggle rsyslog <-> syslog-ng tabs and verify snippets update.
        snippets = " ".join(page.texts({"testid": "native-transport-snippets"}))
        assert "omfwd" in snippets, snippets[:400]
        page.click({"role": "tab", "name": "syslog-ng", "exact": True})
        eventually(
            lambda: " ".join(page.texts({"testid": "native-transport-snippets"})),
            timeout=10,
            desc="syslog-ng snippet rendered",
            ok=lambda t: "syslog-ng" in t and f"d_nano_{rk_sys}" in t,
        )
        timeline.step("syslog_warning_and_tabs_ok", rk=rk_sys)

        # --- Part B: Vector Native inline mTLS cert minting inside AddFeed ---
        vn_status = api_expect(nano.api.get("/api/vector-native/status"), 200)
        _open_fresh_wizard(page)
        page.click({"testid": "choose-custom-source"})
        page.fill(field({"css": "#add-source-name"}, f"Vector Inline {rk_vec[-6:]}"))
        page.click({"testid": "source-continue"})
        page.fill(field({"testid": "feed-identifier"}, rk_vec))
        page.click({"testid": "details-continue"})
        page.click({"testid": "transport-vector_native"})
        page.click({"testid": "transport-continue"})

        page.wait_for({"testid": "vector-mtls-cert-guide"}, timeout_ms=30_000)
        page.fill(field({"testid": "addfeed-vector-mtls-name"}, inline_cert_name))
        page.click({"testid": "addfeed-vector-mtls-generate"})
        page.wait_for({"testid": "vector-mtls-issued-bundle"}, timeout_ms=30_000)

        # Register the one-time private key with artifact_guard so screenshots/logs stay clean.
        page.click({"testid": "vector-mtls-copy-key"})
        page.driver.register_secret(page.clipboard())

        # The inline vector.toml snippet must update to reference our newly minted cert.
        snippets_vec = " ".join(page.texts({"testid": "native-transport-snippets"}))
        assert f"{inline_cert_name}.crt" in snippets_vec, snippets_vec[:500]
        assert f"{inline_cert_name}.key" in snippets_vec, snippets_vec[:500]
        if vn_status.get("enabled"):
            assert "Synced to" in " ".join(page.texts({"testid": "vector-mtls-sync-badge"}))
        page.screenshot("onboarding-vector-inline-mtls.png", full_page=False)
        timeline.step("vector_inline_cert_mint_ok", cert=inline_cert_name)
    finally:
        _revoke_vector_certs_by_name(nano, [inline_cert_name])
        _cleanup_sources_and_tokens(nano, created_rks)


# ---------------------------------------------------------------------------
# 3. True End-to-End Log Onboarding -> Wire Ingest (HTTP/HEC/OTLP) ->
#    Bad VRL Gate + Inline OCSF Forge -> Publish -> Search UI
# ---------------------------------------------------------------------------


def test_onboarding_wizard_live_ingest_forge_vrl_and_search_ui(
    nano: Nano, page: uilib.UiPage, request, timeline
) -> None:
    rk = route_key(request.node.nodeid, "spool")
    tag = secrets.token_hex(3)
    user_live = f"spool_live_{tag}"
    user_post = f"spool_post_{tag}"
    forged_parsers_to_clean: set[str] = {f"{rk}_ocsf"}

    endpoint = api_expect(nano.api.get("/api/log-sources/ingest-endpoint"), 200)
    nano_https_url = endpoint["nano_https_url"]
    hec_event_url = endpoint["hec_event_url"]
    otlp_logs_url = endpoint["otlp_logs_url"]

    try:
        # Step 1-3: Catalog -> Custom source -> Details -> Transport (HTTP JSON)
        _open_fresh_wizard(page)
        page.click({"testid": "choose-custom-source"})
        page.fill(field({"css": "#add-source-name"}, f"Spool E2E {tag}"))
        page.click({"testid": "source-continue"})
        page.fill(field({"testid": "feed-identifier"}, rk))
        page.click({"testid": "details-continue"})
        page.click({"testid": "transport-nano_https"})
        page.click({"testid": "transport-continue"})
        page.wait_for({"testid": "issue-credential-panel"}, timeout_ms=30_000)

        # Step 4: Issue real nit_* ingest token in UI
        token = _issue_wizard_token(page, f"spool-e2e-{tag}")
        src = eventually(
            lambda: _find_source_by_route(nano, rk),
            timeout=30,
            desc="draft source persisted",
        )
        sid = src["id"]

        # Wire check 1: HTTP JSON ingest (3 structured auth events)
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        sample_obj = {
            "timestamp": now_iso,
            "user": user_live,
            "ip": "198.51.100.41",
            "host": "spool-auth-01",
            "action": "login_success",
            "status": "success",
            "message": f"User {user_live} authenticated from 198.51.100.41",
        }

        def _post_http() -> httpx.Response:
            return httpx.post(
                nano_https_url,
                json=sample_obj,
                headers={"Authorization": f"Bearer {token}", "X-Source-Type": rk},
                timeout=10,
            )

        res_http = eventually(
            _post_http,
            timeout=30,
            interval=1,
            desc="HTTP JSON ingest accepted on nano/spool",
            ok=lambda r: r.status_code == 200,
        )
        # Send 2 more samples so live auto-parse has >= 3 events.
        for i in range(2):
            extra = dict(sample_obj, ip=f"198.51.100.{42 + i}")
            r = httpx.post(
                nano_https_url,
                json=extra,
                headers={"Authorization": f"Bearer {token}", "X-Source-Type": rk},
                timeout=10,
            )
            assert r.status_code == 200, r.text

        # Wire check 2: Splunk HEC endpoint using the same nit_* token
        res_hec = httpx.post(
            hec_event_url,
            json={"sourcetype": rk, "event": dict(sample_obj, message=f"hec event {tag}")},
            headers={"Authorization": f"Splunk {token}"},
            timeout=10,
        )
        assert res_hec.status_code == 200, f"HEC ingest failed: {res_hec.status_code} {res_hec.text[:300]}"

        # Wire check 3: OTLP HTTP/JSON endpoint using the same nit_* token
        now_ns = str(int(time.time() * 1e9))
        otlp_payload = {
            "resourceLogs": [
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": rk}}]},
                    "scopeLogs": [
                        {
                            "logRecords": [
                                {
                                    "timeUnixNano": now_ns,
                                    "severityText": "INFO",
                                    "body": {"stringValue": f"otlp log {user_live} {tag}"},
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        res_otlp = httpx.post(
            otlp_logs_url,
            json=otlp_payload,
            headers={"Authorization": f"Bearer {token}", "X-Source-Type": rk},
            timeout=10,
        )
        assert res_otlp.status_code == 200, f"OTLP ingest failed: {res_otlp.status_code} {res_otlp.text[:300]}"
        timeline.step("wire_transports_ok", http=res_http.status_code, hec=res_hec.status_code, otlp=res_otlp.status_code)

        # Wait for FirstEventPanel to observe live events (and optionally finish auto-parse).
        page.wait_for({"testid": "first-event-panel"}, timeout_ms=30_000)
        eventually(
            lambda: page.count({"testid": "first-event-review-parser-btn"}) > 0
            or page.count({"testid": "first-event-counts"}) > 0,
            timeout=45,
            interval=1,
            desc="FirstEventPanel observed live events",
        )

        # Jump cleanly into Step 5 Parse (either via FirstEventPanel handoff or resume URL).
        page.goto(f"/ingestion/log-sources/new?source_id={sid}&stage=parse")
        page.wait_for({"testid": "parse-panes"}, timeout_ms=30_000)

        sample_line = json.dumps(sample_obj, separators=(",", ":"))
        sample_box = {"css": 'textarea[placeholder*="timestamp"]'}
        page.fill(field(sample_box, sample_line))

        # --- Parse Check A: Bad VRL must show compile error and block Review gate ---
        page.editor_fill({"css": ".cm-content"}, BAD_VRL)
        page.click({"role": "button", "name": "Validate", "exact": True})
        page.wait_text("VRL invalid", exact=False, timeout_ms=30_000)
        page.wait_text(rx(r"ln \d+:\d+"), exact=False, timeout_ms=30_000)

        page.click({"role": "button", "name": "Continue anyway · review", "exact": True})
        page.wait_for({"testid": "deploy-gate"}, timeout_ms=30_000)
        page.wait_attr({"testid": "gate-parser"}, "data-status", "block", timeout_ms=30_000)
        publish_btn = {"role": "button", "name": "Publish source", "exact": True}
        assert page.attr(publish_btn, "disabled") is not None, "Publish must stay disabled on VRL compile error"
        timeline.step("bad_vrl_blocked_at_review")

        # --- Parse Check B: Inline `Forge OCSF 1.10.0` button in AddFeed ---
        page.goto(f"/ingestion/log-sources/new?source_id={sid}&stage=parse")
        page.wait_for({"testid": "parse-panes"}, timeout_ms=30_000)
        page.fill(field(sample_box, sample_line))
        page.click({"testid": "forge-ocsf-btn"})
        page.wait_for({"testid": "add-feed-forge-result"}, timeout_ms=90_000)
        forge_banner = " ".join(page.texts({"testid": "add-feed-forge-result"}))
        assert "OCSF 1.10.0" in forge_banner and "5-Gate Pass" in forge_banner, forge_banner
        timeline.step("inline_forge_ocsf_passed", banner=forge_banner)

        # --- Parse Check C: Validate good VRL + Publish source ---
        good_vrl = GOOD_VRL_TEMPLATE.replace("{rk}", rk)
        page.editor_fill({"css": ".cm-content"}, good_vrl)
        page.click({"role": "button", "name": "Validate", "exact": True})
        page.wait_text("VRL syntax is valid", exact=False, timeout_ms=30_000)
        page.click({"role": "button", "name": "Continue · review", "exact": True})
        page.wait_for({"testid": "deploy-gate"}, timeout_ms=30_000)
        page.wait_attr({"testid": "gate-parser"}, "data-status", "ok", timeout_ms=30_000)
        page.wait_attr({"testid": "gate-tests"}, "data-status", "ok", timeout_ms=60_000)

        gate_rows = {"css": '[data-testid="deploy-gate"] [data-status]'}
        eventually(
            lambda: "pending" not in page.attrs(gate_rows, "data-status"),
            timeout=30,
            interval=0.5,
            desc="deploy gate checks settled",
        )
        warn_cb = {"role": "checkbox", "name": rx("^Publish anyway")}
        if page.count(warn_cb):
            page.click(warn_cb)
        eventually(
            lambda: page.attr(publish_btn, "disabled") is None,
            timeout=30,
            interval=0.5,
            desc="Publish source enabled",
        )
        page.click(publish_btn)
        page.wait_url(r"/ingestion/log-sources/", timeout_ms=60_000)

        published_src = eventually(
            lambda: _find_source_by_route(nano, rk),
            timeout=30,
            desc="source marked published",
            ok=lambda s: bool(s) and s.get("lifecycle_status") not in ("draft", None),
        )
        timeline.step("source_published", status=published_src.get("lifecycle_status"))

        # --- Step 6: Post-publish live ingest -> verify searchable in Search UI ---
        post_event = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user": user_post,
            "ip": "198.51.100.99",
            "host": "spool-auth-post",
            "action": "login_success",
            "status": "success",
            "message": f"post-publish auth {user_post}",
        }

        def _send_and_search() -> list[dict[str, Any]]:
            r = httpx.post(
                nano_https_url,
                json=post_event,
                headers={"Authorization": f"Bearer {token}", "X-Source-Type": rk},
                timeout=10,
            )
            assert r.status_code == 200, r.text
            return nano.rows(f'metadata.log_source="{rk}" "{user_post}"', limit=20)

        rows = eventually(
            _send_and_search,
            timeout=45,
            interval=2,
            desc="post-publish event searchable in nano/spool",
            ok=lambda r: len(r) >= 1,
        )
        flat = json.dumps(rows[0])
        assert user_post in flat, flat[:600]

        query = f'metadata.log_source="{rk}" "{user_post}"'
        uilib.run_search(page, query)
        assert uilib.results_count(page) >= 1
        page.screenshot("onboarding-spool-search-verified.png", full_page=False)
        timeline.step("search_ui_verified", rows=len(rows))
    finally:
        for pname in forged_parsers_to_clean:
            nano.api.delete(f"/api/parsers/forge/{pname}")
        _cleanup_sources_and_tokens(nano, [rk])


# ---------------------------------------------------------------------------
# 4. Storage Settings UI (`?tab=nanostore` + `?tab=postgres`)
# ---------------------------------------------------------------------------


def test_storage_settings_spool_tab_ui(page: uilib.UiPage) -> None:
    since = page.now_ms()
    page.goto("/settings/storage?tab=nanostore")
    page.wait_text("OCSF Logs", exact=False, timeout_ms=30_000)
    # Switch to PostgreSQL tab and back to verify both tabs render cleanly.
    page.click({"role": "tab", "name": rx("PostgreSQL|Postgres")})
    page.wait_text("Rules, alerts, dashboards", exact=False, timeout_ms=20_000)
    page.click({"role": "tab", "name": rx("OCSF Logs")})
    page.wait_url(r"/settings/storage\?tab=nanostore", timeout_ms=15_000)
    health = page.events_since(since)
    console = [
        c["text"][:300]
        for c in health["console"]
        if not c["text"].startswith("Failed to load resource")
        and "Encountered a script tag while rendering React component" not in c["text"]
    ]
    failed_net = [
        f"{n['status'] or n['failed']} {n['url']}"
        for n in health["network"]
        if not (n["failed"] and "ERR_ABORTED" in str(n["failed"]))
    ]
    assert not console, console
    assert not failed_net, failed_net
    page.screenshot("settings-storage-spool.png", full_page=False)
