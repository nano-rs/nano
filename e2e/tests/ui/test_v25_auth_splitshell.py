"""v2.5.0 AuthSplitShell, inline 9-theme switcher, OOTB SSO logos, MFA & setup (open-core).

Covers the unified auth surfaces shipped across v2.5.0-rc.14 / rc.15:
- `/login` two-column `AuthSplitShell` (sign-in card + hero telemetry pane),
  inline 9-theme switcher persistence across reload;
- OOTB vendor SSO brand logos (Microsoft / Google / Okta / JumpCloud / generic
  OIDC via session-scoped `stub_api` on `/api/auth/methods` &
  `/api/auth/oidc/providers`) plus remembered-default method round-trip;
- `returnTo` open-redirect sanitization (`//evil.com` never leaves origin);
- zero-flash MFA challenge flow in `AuthSplitShell` (real throwaway user with
  TOTP enrolled via `/api/auth/mfa/*`, verifying invalid code inline error and
  valid code sign-in without flashing "Signed in" before MFA);
- `/setup` redirect on initialized installs + `AuthSplitShell` form render when
  uninitialized;
- `/auth/callback/okta` `AuthSplitShell` error state render (or open-edition
  placeholder on open builds).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Any

import httpx

from nano_e2e import ui as uilib
from nano_e2e.client import Journal, Nano, expect
from nano_e2e.rbac import limited_user
from nano_e2e.stack import Stack
from nano_e2e.waits import eventually


OOTB_SSO_PROVIDERS = [
    {"slug": "microsoft", "name": "Microsoft Entra ID"},
    {"slug": "google", "name": "Google Workspace"},
    {"slug": "okta", "name": "Okta"},
    {"slug": "jumpcloud", "name": "JumpCloud"},
    {"slug": "custom-oidc", "name": "Custom OIDC"},
]


def _totp(secret_b32: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 SHA-1 TOTP matching nanosiem-core/src/auth/mfa.rs."""
    clean = secret_b32.replace(" ", "").upper()
    key = base64.b32decode(clean + "=" * (-len(clean) % 8))
    counter = int((at if at is not None else time.time()) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def _fresh_totp(secret_b32: str) -> str:
    if 30 - (time.time() % 30) < 3:
        eventually(
            lambda: 30 - (time.time() % 30),
            timeout=5,
            interval=0.5,
            desc="fresh TOTP window",
            ok=lambda rem: rem > 25,
        )
    return _totp(secret_b32)


def test_v25_login_splitshell_nine_themes_and_return_to_sanitization(
    stack: Stack, anon_page: uilib.UiPage, timeline
) -> None:
    anon_page.viewport(1440, 900)
    since = anon_page.now_ms()
    anon_page.goto("/login")
    anon_page.wait_for({"testid": "login-theme"}, timeout_ms=30_000)

    # Two-column AuthSplitShell: sign-in form on the left, hero aside on the right.
    hero = {"css": 'aside[aria-label="About nano"]'}
    anon_page.wait_for(hero, timeout_ms=15_000)
    assert anon_page.count({"text": "Every event, one place.", "exact": False, "within": hero}) >= 1
    assert anon_page.count({"text": "STATUS", "exact": True, "within": hero}) == 1
    assert anon_page.count({"text": "RELEASE", "exact": True, "within": hero}) == 1
    assert anon_page.count({"text": "TRANSPORT", "exact": True, "within": hero}) == 1

    # Inline 9-theme switcher inside the AuthSplitShell header persists across reload.
    theme_group = {"css": '[data-testid="login-theme"] [role="group"][aria-label="Theme"] button'}
    assert anon_page.count(theme_group) == 9, f"expected 9 theme swatches, got {anon_page.count(theme_group)}"
    amber = {"role": "button", "name": "Dark · Amber", "exact": True, "within": {"testid": "login-theme"}}
    anon_page.click(amber)
    anon_page.wait_attr(amber, "aria-pressed", "true", timeout_ms=10_000)
    anon_page.reload()
    anon_page.wait_for({"testid": "login-theme"}, timeout_ms=30_000)
    assert anon_page.attr(amber, "aria-pressed") == "true", "selected login theme did not persist across reload"

    # Switch back to Light and verify binary toggle + persistence too.
    light = {"role": "button", "name": "Light", "exact": True, "within": {"testid": "login-theme"}}
    anon_page.click(light)
    anon_page.wait_attr(light, "aria-pressed", "true", timeout_ms=10_000)
    anon_page.reload()
    anon_page.wait_for({"testid": "login-theme"}, timeout_ms=30_000)
    assert anon_page.attr(light, "aria-pressed") == "true"
    timeline.step("splitshell_theme_persisted")

    # Open-redirect sanitization: an off-origin returnTo (`//evil.com`) must never
    # redirect outside the app's origin after login.
    anon_page.goto("/login?returnTo=//evil.com")
    anon_page.wait_for({"css": "#login-email"}, timeout_ms=20_000)
    uilib.login(anon_page, stack.admin_email, stack.admin_password)
    assert "evil.com" not in anon_page.url, f"open redirect leaked to {anon_page.url}"
    assert "/login" not in anon_page.url
    events = anon_page.events_since(since)
    page_errs = [e["text"] for e in events["console"] if e["type"] == "pageerror"]
    assert page_errs == [], f"unexpected page errors on /login: {page_errs}"


def test_v25_login_sso_vendor_logos_and_remembered_default(
    stack: Stack, anon_page: uilib.UiPage, timeline
) -> None:
    anon_page.viewport(1440, 900)
    anon_page.stub_api("GET", "/api/auth/methods", {"localPassword": True})
    anon_page.stub_api("GET", "/api/auth/oidc/providers", OOTB_SSO_PROVIDERS)
    anon_page.goto("/login")
    anon_page.wait_for({"css": "#login-email"}, timeout_ms=30_000)

    if stack.edition == "open":
        # Open-core builds deliberately suppress the SSO surface even if providers exist.
        assert anon_page.count({"css": '[aria-label="Single sign-on providers"]'}) == 0
        timeline.step("open_edition_sso_hidden")
        return

    group = {"css": '[role="group"][aria-label="Single sign-on providers"]'}
    anon_page.wait_for(group, timeout_ms=20_000)
    for p in OOTB_SSO_PROVIDERS:
        btn = {"role": "button", "name": f"Continue with {p['name']}", "exact": True, "within": group}
        anon_page.wait_for(btn, timeout_ms=10_000)
    # Every vendor button renders its own SVG mark (4 coloured vendor marks + 1 generic stroke icon).
    assert anon_page.count({"css": '[aria-label="Single sign-on providers"] button svg'}) == len(OOTB_SSO_PROVIDERS)
    assert anon_page.count({"css": '[aria-label="Single sign-on providers"] svg path[fill="#F1511B"]'}) >= 1
    assert anon_page.count({"css": '[aria-label="Single sign-on providers"] svg path[fill="#4285F4"]'}) >= 1
    assert anon_page.count({"css": '[aria-label="Single sign-on providers"] svg path[fill="#007DC1"]'}) >= 1
    assert anon_page.count({"css": '[aria-label="Single sign-on providers"] svg path[fill="#32BBB5"]'}) >= 1
    timeline.step("ootb_sso_vendor_logos_rendered", count=len(OOTB_SSO_PROVIDERS))

    # Remembered-default method: tick checkbox, submit email -> reload opens "Welcome back" card.
    remember = {"css": "#login-remember-method"}
    anon_page.wait_for(remember, timeout_ms=10_000)
    anon_page.click(remember)
    anon_page.fill(uilib.field({"css": "#login-email"}, "analyst@example.invalid"))
    anon_page.click({"role": "button", "name": "Continue", "exact": True})
    anon_page.wait_text("Enter your password", exact=True, timeout_ms=15_000)

    anon_page.goto("/login")
    anon_page.wait_text("Welcome back", exact=True, timeout_ms=20_000)
    assert anon_page.count({"role": "button", "name": "Use a different method", "exact": True}) == 1
    anon_page.click({"role": "button", "name": "Clear default", "exact": True})
    anon_page.wait_text("Sign in to nano", exact=True, timeout_ms=15_000)
    timeline.step("remembered_default_cleared")


def test_v25_mfa_challenge_zero_flash_in_splitshell(
    stack: Stack, anon_page: uilib.UiPage, artifact_dir, timeline
) -> None:
    anon_page.viewport(1440, 900)
    with limited_user(
        stack, "v25-mfa", ["search:view"], Journal(artifact_dir / "v25-mfa-rbac.jsonl")
    ) as user:
        anon_page.driver.register_secret(user.password)
        # Enroll TOTP for the throwaway user via API so we exercise the real login -> MFA step.
        jwt = Nano(stack.api_url, stack.search_url, {}, Journal(None)).login(user.email, user.password)
        headers = {"Authorization": f"Bearer {jwt}"}
        setup_resp = expect(httpx.post(f"{stack.api_url}/api/auth/mfa/setup", headers=headers, timeout=30), 200)
        secret = str(setup_resp.get("secret") or setup_resp.get("totp_secret") or "")
        assert secret, f"MFA setup returned no secret: {sorted(setup_resp)}"
        anon_page.driver.register_secret(secret)
        expect(
            httpx.post(
                f"{stack.api_url}/api/auth/mfa/verify",
                headers=headers,
                json={"code": _fresh_totp(secret)},
                timeout=30,
            ),
            200,
        )

        # Sign in via the real two-step SplitShell UI: email -> password -> MFA challenge.
        anon_page.goto("/login")
        anon_page.wait_for({"css": "#login-email"}, timeout_ms=30_000)
        anon_page.fill(uilib.field({"css": "#login-email"}, user.email))
        anon_page.click({"role": "button", "name": "Continue", "exact": True})
        anon_page.wait_for({"css": "#login-password"}, timeout_ms=15_000)
        anon_page.fill(uilib.field({"css": "#login-password"}, user.password, secret=True))
        anon_page.click({"role": "button", "name": "Sign in", "exact": True})

        # Must stay inside AuthSplitShell on `/login` and land straight on Two-step verification.
        anon_page.wait_text("Two-step verification", exact=True, timeout_ms=20_000)
        assert "/login" in anon_page.url
        assert anon_page.count({"testid": "login-theme"}) == 1
        assert not anon_page.contains("Signed in"), "MFA step must never flash 'Signed in'"

        # Invalid TOTP code shows inline error inside SplitShell without leaving MFA step.
        code_input = {"css": "#login-mfa-code"}
        wrong = "000000" if _totp(secret) != "000000" else "111111"
        anon_page.fill(uilib.field(code_input, wrong))
        anon_page.click({"role": "button", "name": "Verify", "exact": True})
        anon_page.wait_for({"css": "#login-mfa-error"}, timeout_ms=15_000)

        # Valid TOTP completes sign-in and leaves `/login`.
        anon_page.fill(uilib.field(code_input, _fresh_totp(secret)))
        anon_page.click({"role": "button", "name": "Verify", "exact": True})
        anon_page.wait_url(r"^(?!.*/login).*$", timeout_ms=30_000)
        timeline.step("mfa_splitshell_verified")


def test_v25_setup_and_auth_callback_splitshell_states(
    stack: Stack, anon_page: uilib.UiPage, timeline
) -> None:
    anon_page.viewport(1440, 900)

    # 1. On an already-initialized stack, `/setup` redirects cleanly to `/login`.
    anon_page.goto("/setup")
    anon_page.wait_url(r"/login", timeout_ms=30_000)
    timeline.step("setup_initialized_redirected")

    # 2. When `/api/setup/status` reports uninitialized, `/setup` renders inside AuthSplitShell.
    anon_page.stub_api(
        "GET",
        "/api/setup/status",
        {"initialized": False, "has_users": False, "setup_token_required": False},
    )
    anon_page.goto("/setup")
    anon_page.wait_for({"testid": "setup-theme"}, timeout_ms=30_000)
    anon_page.wait_text("Set up your admin account", exact=True, timeout_ms=15_000)
    assert anon_page.count({"css": 'aside[aria-label="About nano"]'}) == 1
    assert anon_page.count({"role": "button", "name": "Create Admin Account", "exact": True}) == 1
    anon_page.unstub_api("GET", "/api/setup/status")
    timeline.step("setup_splitshell_rendered")

    # 3. `/auth/callback/okta` error state inside AuthSplitShell (enterprise) or open stub.
    anon_page.goto("/auth/callback/okta?error=access_denied&error_description=User+cancelled+sign+in")
    if stack.edition == "enterprise":
        anon_page.wait_for({"testid": "auth-callback-theme"}, timeout_ms=30_000)
        anon_page.wait_text("Sign in failed", exact=True, timeout_ms=15_000)
        anon_page.wait_text("User cancelled sign in", exact=False, timeout_ms=10_000)
        anon_page.click({"role": "button", "name": "Return to Sign In", "exact": True})
        anon_page.wait_url(r"/login", timeout_ms=15_000)
    else:
        anon_page.wait_text("Available in nano paid plans", exact=False, timeout_ms=30_000)
    assert anon_page.page_errors() == []
    timeline.step("auth_callback_error_verified", edition=stack.edition)
