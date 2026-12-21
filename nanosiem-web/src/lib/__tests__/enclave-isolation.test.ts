// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MSSP_BANNER_STORAGE_SUFFIX,
  MSSP_EXTEND_INTENT_KEY,
  broadcastEnclaveSessionEnded,
  consumeMsspEndIntent,
  consumeMsspExtendIntent,
  enclaveChannelName,
  enclaveLockName,
  enclaveStorageKey,
  exchangeEnclavePivotAndNavigate,
  extractComplianceTagsFromEnclaveTags,
  getEnclaveBasePath,
  getEnclaveSessionContext,
  getEnclaveSlug,
  getInMemoryPivotToken,
  isValidCrossEnclaveTarget,
  isValidEnclaveSlug,
  loadEnclaveBannerContext,
  navigateAcrossEnclaveBoundary,
  persistEnclaveBannerContext,
  registerEnclaveCleanup,
  registerEnclaveQueryClient,
  registerEnclaveSseCloser,
  resetEnclaveClientState,
  resolveEnclaveUrl,
  saveMsspExtendIntent,
  setEnclaveSessionContext,
  setInMemoryPivotToken,
} from '../enclave-isolation';
import { EnclaveContextBanner } from '@/components/enclave/EnclaveContextBanner';
import { AuthProvider, useAuth } from '@/contexts/AuthContext';
import { authenticatedFetch } from '@/lib/authenticated-fetch';
import { sessionCredentials } from '@/lib/session-credentials';
import {
  clearAccessToken,
  getAccessToken,
  isCookieOnlySession,
  persistDemoSession,
  restoreDemoSession,
  setAccessToken,
} from '@/lib/auth-token';
import { snapshotForServer, withLocalSamples } from '@/lib/add-feed-session';
import { vrlDraftKey } from '@/hooks/use-vrl-draft-guard';

function setMetaBasePath(content: string | null) {
  document.querySelectorAll('meta[name="nano-base-path"]').forEach((el) => el.remove());
  if (content !== null) {
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'nano-base-path');
    meta.setAttribute('content', content);
    document.head.appendChild(meta);
  }
}

beforeEach(() => {
  setMetaBasePath(null);
  window.history.replaceState(null, '', '/');
  sessionStorage.clear();
  localStorage.clear();
  resetEnclaveClientState({ clearAllEnclaveSessionStorage: true });
});

  afterEach(() => {
  cleanup();
  clearAccessToken();
  setMetaBasePath(null);
  window.history.replaceState(null, '', '/');
  sessionStorage.clear();
  localStorage.clear();
  vi.restoreAllMocks();
});

describe('enclave-isolation slug & path helpers', () => {
  it('validates slugs identically to nano-mssp/src/models.rs', () => {
    expect(isValidEnclaveSlug('acme')).toBe(true);
    expect(isValidEnclaveSlug('tenant-01')).toBe(true);
    expect(isValidEnclaveSlug('a1')).toBe(true);
    expect(isValidEnclaveSlug('a'.repeat(32))).toBe(true);

    // Invalid formats
    expect(isValidEnclaveSlug('')).toBe(false);
    expect(isValidEnclaveSlug('a')).toBe(false);
    expect(isValidEnclaveSlug('a'.repeat(33))).toBe(false);
    expect(isValidEnclaveSlug('Acme')).toBe(false);
    expect(isValidEnclaveSlug('-acme')).toBe(false);
    expect(isValidEnclaveSlug('acme-')).toBe(false);
    expect(isValidEnclaveSlug('ac--me')).toBe(false);
    expect(isValidEnclaveSlug('acme/evil')).toBe(false);
    expect(isValidEnclaveSlug('..')).toBe(false);

    // Reserved slugs
    for (const reserved of ['api', 'auth', 'admin', 'mssp', 'health', 'metrics', 'login', 't', 'well-known']) {
      expect(isValidEnclaveSlug(reserved)).toBe(false);
    }
  });

  it('keeps single-tenant `/` behavior completely unchanged', () => {
    expect(getEnclaveSlug()).toBeNull();
    expect(getEnclaveBasePath()).toBe('');
    expect(resolveEnclaveUrl('/api/alerts')).toBe('/api/alerts');
    expect(enclaveStorageKey('search_history')).toBe('search_history');
    expect(enclaveChannelName('nanosiem-auth-refresh')).toBe('nanosiem-auth-refresh');
    expect(enclaveLockName('nanosiem-auth-refresh-cookie')).toBe('nanosiem-auth-refresh-cookie');
  });

  it('activates strict isolation under /t/<slug> from pathname or meta tag', () => {
    window.history.replaceState(null, '', '/t/tenant1/search');
    expect(getEnclaveSlug()).toBe('tenant1');
    expect(getEnclaveBasePath()).toBe('/t/tenant1');
    expect(resolveEnclaveUrl('/api/alerts')).toBe('/t/tenant1/api/alerts');
    expect(resolveEnclaveUrl('/t/tenant1/api/alerts')).toBe('/t/tenant1/api/alerts');
    expect(resolveEnclaveUrl('/')).toBe('/t/tenant1/');

    // Side-by-side tenant1 vs tenant2 storage, BroadcastChannel, and Web Lock isolation
    expect(enclaveStorageKey('draft', 'tenant1')).toBe('nano:t:tenant1:draft');
    expect(enclaveStorageKey('draft', 'tenant2')).toBe('nano:t:tenant2:draft');
    expect(enclaveChannelName('nanosiem-auth-refresh', 'tenant1')).toBe('nanosiem-auth-refresh:t:tenant1');
    expect(enclaveChannelName('nanosiem-auth-refresh', 'tenant2')).toBe('nanosiem-auth-refresh:t:tenant2');
    expect(enclaveLockName('nanosiem-auth-refresh-cookie', 'tenant1')).toBe(
      'nanosiem-auth-refresh-cookie:t:tenant1',
    );
    expect(enclaveLockName('nanosiem-auth-refresh-cookie', 'tenant2')).toBe(
      'nanosiem-auth-refresh-cookie:t:tenant2',
    );

    // Meta tag takes precedence when present
    window.history.replaceState(null, '', '/');
    setMetaBasePath('/t/globex');
    expect(getEnclaveSlug()).toBe('globex');
    expect(getEnclaveBasePath()).toBe('/t/globex');
  });

  it('rejects protocol-relative, external, and path-traversal URLs (including percent-encoded)', () => {
    window.history.replaceState(null, '', '/t/acme/alerts');
    for (const bad of [
      '//evil.example/api',
      'https://evil.example/api',
      'javascript:alert(1)',
      '/api/../../etc/passwd',
      '/api/.%2e/secret',
      '/api/%2e%2e/secret',
      '/api/%252e%252e/secret',
      '/api/%5cevil',
      '/%2f%2fevil.example/api',
      '/api/crlf%0d%0aX-Injected:1',
      'api/no-leading-slash',
      '/api/with\\backslash',
    ]) {
      expect(() => resolveEnclaveUrl(bad)).toThrow();
    }
    for (const badTarget of [
      '/t/acme/.%2e/globex',
      '/t/acme/%2e%2e/globex',
      '/t/acme/%252e%252e/globex',
      '/t/acme%40evil.example/',
      '/%2f%2fevil.example/t/acme',
    ]) {
      expect(isValidCrossEnclaveTarget(badTarget)).toBe(false);
    }

    // Legitimate query/fragment filters containing emails, URLs, or percent-encoded spaces MUST pass
    expect(resolveEnclaveUrl('/search?q=user%3D%22alice%40acme.com%22&url=https%3A%2F%2Fevil.example')).toBe(
      '/t/acme/search?q=user%3D%22alice%40acme.com%22&url=https%3A%2F%2Fevil.example',
    );
    expect(isValidCrossEnclaveTarget('/t/acme/search?q=alice%40acme.com&ref=https%3A%2F%2Ffoo.bar')).toBe(
      true,
    );
  });

  it('isolates real application storage keys (pivt notebook, pinned searches, recent dashboards, add-feed samples) between /t/tenant1 and /t/tenant2', () => {
    // Single-tenant `/` uses unprefixed keys
    window.history.replaceState(null, '', '/search');
    expect(enclaveStorageKey('nano-pivt-notebook')).toBe('nano-pivt-notebook');
    expect(enclaveStorageKey('nanosiem_pinned_searches')).toBe('nanosiem_pinned_searches');
    expect(enclaveStorageKey('nanosiem_recently_viewed_dashboards')).toBe(
      'nanosiem_recently_viewed_dashboards',
    );

    // Tenant 1 writes its own pivt notebook, pinned searches, and local add-feed samples
    window.history.replaceState(null, '', '/t/tenant1/search');
    localStorage.setItem(enclaveStorageKey('nano-pivt-notebook'), 'nb-tenant1');
    localStorage.setItem(enclaveStorageKey('nanosiem_pinned_searches'), JSON.stringify(['t1-q1']));
    localStorage.setItem(
      enclaveStorageKey('nanosiem_recently_viewed_dashboards'),
      JSON.stringify([{ id: 'dash-t1', viewedAt: '2026-12-18T22:00:00Z' }]),
    );
    const snap = {
      version: 1 as const,
      stage: 'parse' as const,
      logSourceName: 'syslog',
      sampleText: 'tenant1-raw-sample',
      samplesTrimmed: false,
      fieldHints: [],
    };
    snapshotForServer(snap as never, 'sess-1', false);

    // Tenant 2 writes distinct values and NEVER reads Tenant 1's keys
    window.history.replaceState(null, '', '/t/tenant2/search');
    expect(localStorage.getItem(enclaveStorageKey('nano-pivt-notebook'))).toBeNull();
    expect(localStorage.getItem(enclaveStorageKey('nanosiem_pinned_searches'))).toBeNull();
    expect(localStorage.getItem(enclaveStorageKey('nanosiem_recently_viewed_dashboards'))).toBeNull();
    expect(withLocalSamples({ ...snap, sampleText: '' } as never, 'sess-1', false).sampleText).toBe('');

    localStorage.setItem(enclaveStorageKey('nano-pivt-notebook'), 'nb-tenant2');
    localStorage.setItem(enclaveStorageKey('nanosiem_pinned_searches'), JSON.stringify(['t2-q9']));

    // Verify Tenant 1's isolated values are completely intact
    window.history.replaceState(null, '', '/t/tenant1/search');
    expect(localStorage.getItem(enclaveStorageKey('nano-pivt-notebook'))).toBe('nb-tenant1');
    expect(localStorage.getItem(enclaveStorageKey('nanosiem_pinned_searches'))).toBe('["t1-q1"]');
    expect(withLocalSamples({ ...snap, sampleText: '' } as never, 'sess-1', false).sampleText).toBe(
      'tenant1-raw-sample',
    );

    // Verify VRL drafts are strictly tenant-scoped (enterprise playbook draft
    // isolation is covered in src/enterprise/components/playbooks/new/draft.enclave-isolation.test.ts
    // so open-core stripped builds do not import enterprise-only modules).
    window.history.replaceState(null, '', '/t/tenant1/log-sources/src-1');
    expect(vrlDraftKey('src-1')).toBe('nano:t:tenant1:nano:log-source-vrl-draft:src-1');

    window.history.replaceState(null, '', '/t/tenant2/log-sources/src-1');
    expect(vrlDraftKey('src-1')).toBe('nano:t:tenant2:nano:log-source-vrl-draft:src-1');
  });

  it('exchanges enclave JWT via POST /t/<slug>/api/mssp-enclave/exchange, persists non-secret banner metadata, and hard-reloads', async () => {
    sessionStorage.setItem('nano:t:globex:mssp_banner', JSON.stringify({ enclaveSlug: 'globex' }));
    const assignMock = vi.fn();
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));

    await exchangeEnclavePivotAndNavigate({
      enclaveSlug: 'acme',
      enclaveJwt: 'eyJhbGciOiJFZERTQSJ9.eyJhdWQiOiJlbmNsYXZlOmFjbWUifQ.sig123',
      redirectUrl: '/t/acme/alerts/a-1',
      sessionContext: {
        enclaveSlug: 'acme',
        msspOrg: 'shield-soc',
        grantId: 'grant-77',
        ticketRef: 'INC-77',
        roleGranted: 'soc_analyst',
        breakGlass: false,
        expiresAt: '2099-12-18T22:30:00Z',
      },
      fetchImpl: fetchMock as unknown as typeof fetch,
      assignImpl: assignMock,
    });

    expect(fetchMock).toHaveBeenCalledWith(
      '/t/acme/api/mssp-enclave/exchange',
      expect.objectContaining({
        method: 'POST',
        credentials: 'include',
        body: JSON.stringify({
          token: 'eyJhbGciOiJFZERTQSJ9.eyJhdWQiOiJlbmNsYXZlOmFjbWUifQ.sig123',
        }),
      }),
    );
    expect(assignMock).toHaveBeenCalledWith('/t/acme/alerts/a-1');
    // Other enclave's sessionStorage was purged while destination banner survived
    expect(sessionStorage.getItem('nano:t:globex:mssp_banner')).toBeNull();
    const storedBanner = sessionStorage.getItem(`nano:t:acme:${MSSP_BANNER_STORAGE_SUFFIX}`);
    expect(storedBanner).toBeTruthy();
    expect(storedBanner).toContain('INC-77');
    expect(storedBanner).not.toContain('eyJhbGciOiJFZERTQSJ9');
    expect(localStorage.length).toBe(0);

    // Failed exchange MUST throw and refuse navigation
    const failFetch = vi.fn(async () => new Response(JSON.stringify({ error: 'revoked' }), { status: 401 }));
    const failAssign = vi.fn();
    await expect(
      exchangeEnclavePivotAndNavigate({
        enclaveSlug: 'acme',
        enclaveJwt: 'eyJ.revoked.sig',
        redirectUrl: '/t/acme/',
        sessionContext: { enclaveSlug: 'acme', breakGlass: false },
        fetchImpl: failFetch as unknown as typeof fetch,
        assignImpl: failAssign,
      }),
    ).rejects.toThrow(/revoked/);
    expect(failAssign).not.toHaveBeenCalled();
  });

  it('purges module caches, SSE streams, React Query, pivot token, and fails closed on unscoped sessionStorage', () => {
    const cacheCleared = vi.fn();
    const queryCleared = vi.fn();
    const sseClosed = vi.fn();

    const offCache = registerEnclaveCleanup(cacheCleared);
    const offQuery = registerEnclaveQueryClient(queryCleared);
    const offSse = registerEnclaveSseCloser(sseClosed);

    setInMemoryPivotToken('eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1MSJ9.sig');
    sessionStorage.setItem('nano:t:tenant1:recent', 'secret-t1');
    sessionStorage.setItem('nano:t:tenant2:recent', 'secret-t2');
    sessionStorage.setItem('melod-session-search', 'unscoped-ai-session');
    sessionStorage.setItem('unrelated_key', 'must-purge');

    resetEnclaveClientState({ keepSlug: 'tenant2' });

    expect(cacheCleared).toHaveBeenCalledTimes(1);
    expect(queryCleared).toHaveBeenCalledTimes(1);
    expect(sseClosed).toHaveBeenCalledTimes(1);
    expect(getInMemoryPivotToken()).toBeNull();
    expect(sessionStorage.getItem('nano:t:tenant1:recent')).toBeNull();
    expect(sessionStorage.getItem('nano:t:tenant2:recent')).toBe('secret-t2');
    // Fail-closed: unscoped sessionStorage keys MUST NOT survive cross-enclave transitions
    expect(sessionStorage.getItem('melod-session-search')).toBeNull();
    expect(sessionStorage.getItem('unrelated_key')).toBeNull();
    // Never persists tokens to localStorage
    expect(localStorage.length).toBe(0);

    // One-time extend intent survives returning to `/` ONLY when explicitly preserved, never into another enclave
    const nonce = saveMsspExtendIntent('grant-1', 'tenant1');
    resetEnclaveClientState({ keepSlug: null, clearAllEnclaveSessionStorage: true, preserveExtendIntent: true });
    expect(sessionStorage.getItem(MSSP_EXTEND_INTENT_KEY)).toBeTruthy();
    expect(consumeMsspExtendIntent('grant-1', 'tenant1', nonce)).toBe(true);
    // Replaying the same nonce is rejected (one-time consumption)
    expect(consumeMsspExtendIntent('grant-1', 'tenant1', nonce)).toBe(false);

    const nonce2 = saveMsspExtendIntent('grant-2', 'tenant1');
    resetEnclaveClientState({ keepSlug: 'tenant2', preserveExtendIntent: true });
    expect(sessionStorage.getItem(MSSP_EXTEND_INTENT_KEY)).toBeNull();
    expect(consumeMsspExtendIntent('grant-2', 'tenant1', nonce2)).toBe(false);

    offCache();
    offQuery();
    offSse();
  });

  it('enforces hard document reload and blocks open redirects in navigateAcrossEnclaveBoundary', () => {
    const assignMock = vi.fn();

    for (const bad of [
      '//attacker.example/t/acme',
      'https://attacker.example/',
      '/t/admin/search',
      '/t/acme/../globex',
      '/t/ac--me/',
      '/search',
      '/t/acme@evil.com',
    ]) {
      expect(isValidCrossEnclaveTarget(bad)).toBe(false);
      expect(() => navigateAcrossEnclaveBoundary(bad, assignMock)).toThrow();
    }
    expect(assignMock).not.toHaveBeenCalled();

    setInMemoryPivotToken('eyJ.payload.sig');
    sessionStorage.setItem('nano:t:tenant1:foo', 'bar');
    navigateAcrossEnclaveBoundary('/t/tenant2/alerts', assignMock);
    expect(getInMemoryPivotToken()).toBeNull();
    expect(sessionStorage.getItem('nano:t:tenant1:foo')).toBeNull();
    expect(assignMock).toHaveBeenCalledWith('/t/tenant2/alerts');

    navigateAcrossEnclaveBoundary('/', assignMock);
    expect(assignMock).toHaveBeenLastCalledWith('/');
  });
});

describe('EnclaveContextBanner', () => {
  it('hides EnclaveContextBanner at `/` and for direct local customer logins inside `/t/<slug>`', () => {
    const { container } = render(React.createElement(EnclaveContextBanner));
    expect(container.firstChild).toBeNull();
    cleanup();

    // Direct local customer login inside `/t/globex` has NO MSSP session context -> strip stays hidden!
    window.history.replaceState(null, '', '/t/globex/alerts');
    const localRender = render(React.createElement(EnclaveContextBanner));
    expect(localRender.container.firstChild).toBeNull();
  });

  it('separates Portal (keeps session open) from End session (revokes grant & mirrors to Control Plane)', async () => {
    const assignMock = vi.fn();
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        new Response(
          JSON.stringify({
            grant_id: 'grant-9001',
            ended: true,
            revoked_at: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );
    window.history.replaceState(null, '', '/t/globex/alerts');
    setEnclaveSessionContext({
      enclaveSlug: 'globex',
      enclaveDisplayName: 'Globex Healthcare',
      complianceTags: ['HIPAA'],
      reason: 'Key policy change',
      msspOrg: 'nano-mssp-local',
      grantId: 'grant-9001',
      ticketRef: 'CASE-0413',
      roleGranted: 'soc_analyst',
      breakGlass: false,
      enteredAt: new Date(Date.now() - 60_000).toISOString(),
      expiresAt: new Date(Date.now() + 59 * 60_000).toISOString(),
    });

    render(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
      }),
    );

    const banner = screen.getByTestId('enclave-context-banner');
    expect(banner.getAttribute('aria-label')).toBe('MSSP session');
    expect(banner.getAttribute('data-state')).toBe('normal');
    expect(screen.getByTestId('enclave-banner-customer-name').textContent).toBe('Globex Healthcare');
    expect(screen.getByTestId('enclave-banner-compliance').textContent).toBe('HIPAA');
    expect(screen.getByTestId('enclave-banner-ticket').textContent).toContain('CASE-0413');
    expect(screen.getByTestId('enclave-banner-countdown').textContent).toMatch(/^\d+ min left$/);

    // 1. Clicking "Portal" navigates to `/` WITHOUT revoking or calling logout!
    fireEvent.click(screen.getByTestId('enclave-return-portal'));
    expect(assignMock).toHaveBeenCalledWith('/');
    expect(fetchSpy).not.toHaveBeenCalled();

    // 2. Re-hydrate with an active in-memory bearer and click "End session" -> calls
    //    POST /t/globex/api/mssp-enclave/session/end WITH Authorization: Bearer (required by
    //    auth_middleware CSRF guard on non-safe methods) and navigates to
    //    `/?end_grant=grant-9001&enclave=globex&nonce=...`.
    cleanup();
    assignMock.mockClear();
    setAccessToken('enclave-bearer-jwt-9001', 900, 'mssp-actor-1');
    setEnclaveSessionContext({
      enclaveSlug: 'globex',
      enclaveDisplayName: 'Globex Healthcare',
      complianceTags: ['HIPAA'],
      msspOrg: 'nano-mssp-local',
      grantId: 'grant-9001',
      ticketRef: 'CASE-0413',
      roleGranted: 'soc_analyst',
      breakGlass: false,
      enteredAt: new Date(Date.now() - 60_000).toISOString(),
      expiresAt: new Date(Date.now() + 59 * 60_000).toISOString(),
    });
    render(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
      }),
    );
    fireEvent.click(screen.getByTestId('enclave-end-session'));
    await waitFor(() => expect(assignMock).toHaveBeenCalledTimes(1));
    expect(fetchSpy).toHaveBeenCalledWith(
      '/t/globex/api/mssp-enclave/session/end',
      expect.objectContaining({
        method: 'POST',
        credentials: 'include',
        headers: expect.objectContaining({
          'X-Nano-Enclave-Slug': 'globex',
          Authorization: 'Bearer enclave-bearer-jwt-9001',
        }),
      }),
    );
    expect(getAccessToken()).toBeNull();
    const endTarget = new URL(String(assignMock.mock.calls[0]?.[0] ?? ''), 'http://localhost');
    expect(endTarget.pathname).toBe('/');
    expect(endTarget.searchParams.get('end_grant')).toBe('grant-9001');
    expect(endTarget.searchParams.get('enclave')).toBe('globex');
    const endNonce = endTarget.searchParams.get('nonce') ?? '';
    expect(consumeMsspEndIntent('grant-9001', 'globex', endNonce)).toBe(true);
  });

  it('opens Details popover from customer name with Path, Org, Role, House rules toggle, and portal links', async () => {
    const assignMock = vi.fn();
    window.history.replaceState(null, '', '/t/globex/alerts');
    persistEnclaveBannerContext({
      enclaveSlug: 'globex',
      enclaveDisplayName: 'Globex Healthcare',
      complianceTags: extractComplianceTagsFromEnclaveTags(['regulated:hipaa', 'tier:enterprise']),
      reason: 'Key policy change',
      msspOrg: 'nano-mssp-local',
      ticketRef: 'CASE-0413',
      roleGranted: 'soc_analyst',
      breakGlass: false,
      enteredAt: new Date(Date.now() - 5 * 60_000).toISOString(),
      expiresAt: new Date(Date.now() + 55 * 60_000).toISOString(),
    });
    setEnclaveSessionContext(null);
    expect(loadEnclaveBannerContext('globex')?.enclaveDisplayName).toBe('Globex Healthcare');

    render(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
      }),
    );
    const trigger = screen.getByTestId('enclave-customer-trigger');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(trigger);

    const panel = await screen.findByTestId('enclave-details-panel');
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    expect(within(panel).getByTestId('enclave-banner-slug').textContent).toBe('/t/globex');
    expect(within(panel).getByTestId('enclave-banner-org').textContent).toBe('nano-mssp-local');
    expect(within(panel).getByTestId('enclave-details-role').textContent).toBe('SOC analyst');
    expect(within(panel).getByTestId('enclave-details-reason').textContent).toContain('CASE-0413');
    // House rules hidden when none exist on the customer record
    expect(within(panel).queryByTestId('enclave-details-house-rules')).toBeNull();

    // Pressing Escape closes the details popover and returns focus to the trigger
    fireEvent.keyDown(panel, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByTestId('enclave-details-panel')).toBeNull());
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);

    // Re-open and click "Customer page" -> goes to `/#customer/globex` without ending session
    fireEvent.click(trigger);
    const panel2 = await screen.findByTestId('enclave-details-panel');
    fireEvent.click(within(panel2).getByTestId('enclave-details-customer-page'));
    expect(assignMock).toHaveBeenCalledWith('/#customer/globex');
  });

  it('shows House rules section in Details panel when customer house rules exist', async () => {
    window.history.replaceState(null, '', '/t/globex/');
    render(
      React.createElement(EnclaveContextBanner, {
        session: {
          enclaveSlug: 'globex',
          enclaveDisplayName: 'Globex Healthcare',
          complianceTags: ['HIPAA'],
          ticketRef: 'CASE-0413',
          reason: 'Key policy change',
          houseRules: [
            'Do not isolate clinical devices. Ask the IT desk first.',
            'Account lockouts are pre-approved, except on-call physicians.',
          ],
          msspOrg: 'nano-mssp-local',
          roleGranted: 'soc_analyst',
          breakGlass: false,
          enteredAt: new Date(Date.now() - 5 * 60_000).toISOString(),
          expiresAt: new Date(Date.now() + 55 * 60_000).toISOString(),
        },
      }),
    );
    fireEvent.click(screen.getByTestId('enclave-customer-trigger'));
    const rulesEl = await screen.findByTestId('enclave-details-house-rules');
    expect(rulesEl.textContent).toContain('Do not isolate clinical devices');
    expect(rulesEl.textContent).toContain('on-call physicians');
  });

  it('renders Low time (< 10 min), No case (Add a reason), and Ended states with milestone announcements', async () => {
    const assignMock = vi.fn();
    window.history.replaceState(null, '', '/t/globex/alerts/alrt-99');

    // 1. Low time (< 10 min): seconds appear, Extend is primary filled, 10m announcement fires once
    const { rerender } = render(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
        session: {
          enclaveSlug: 'globex',
          enclaveDisplayName: 'Globex Healthcare',
          complianceTags: ['HIPAA'],
          grantId: 'grant-low-1',
          ticketRef: 'CASE-0413',
          roleGranted: 'soc_analyst',
          breakGlass: false,
          enteredAt: new Date(Date.now() - 52 * 60_000).toISOString(),
          expiresAt: new Date(Date.now() + 8 * 60_000 + 12_000).toISOString(),
        },
      }),
    );
    expect(screen.getByTestId('enclave-context-banner').getAttribute('data-state')).toBe('low');
    expect(screen.getByTestId('enclave-banner-countdown').textContent).toMatch(/^8:1[12] left$/);
    expect(screen.getByTestId('enclave-extend-session').className).toContain('bg-primary');
    expect(screen.getByTestId('enclave-banner-live').textContent).toContain('Less than 10 minutes');

    fireEvent.click(screen.getByTestId('enclave-extend-session'));
    expect(assignMock).toHaveBeenCalledTimes(1);
    const parsed = new URL(String(assignMock.mock.calls[0]?.[0] ?? ''), 'http://localhost');
    expect(parsed.pathname).toBe('/');
    expect(parsed.searchParams.get('extend_grant')).toBe('grant-low-1');
    expect(parsed.searchParams.get('enclave')).toBe('globex');
    expect(parsed.searchParams.get('return')).toBe('/alerts/alrt-99');
    const nonce = parsed.searchParams.get('nonce') ?? '';
    expect(nonce.length).toBeGreaterThanOrEqual(16);
    expect(consumeMsspExtendIntent('grant-low-1', 'globex', nonce)).toBe(true);

    // 2. Opened without a case -> shows dashed "Add a reason" button
    rerender(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
        session: {
          enclaveSlug: 'globex',
          enclaveDisplayName: 'Globex Healthcare',
          grantId: 'grant-nocase-1',
          roleGranted: 'soc_analyst',
          breakGlass: false,
          enteredAt: new Date(Date.now() - 19 * 60_000).toISOString(),
          expiresAt: new Date(Date.now() + 41 * 60_000).toISOString(),
        },
      }),
    );
    expect(screen.getByTestId('enclave-context-banner').getAttribute('data-state')).toBe('normal');
    expect(screen.getByTestId('enclave-add-reason')).toBeTruthy();

    // 3. Ended state -> red strip, read-only message, Start again button, 0% progress bar
    assignMock.mockClear();
    rerender(
      React.createElement(EnclaveContextBanner, {
        onReturnToCommandPlane: assignMock,
        session: {
          enclaveSlug: 'globex',
          enclaveDisplayName: 'Globex Healthcare',
          grantId: 'grant-ended-1',
          roleGranted: 'soc_analyst',
          breakGlass: false,
          ended: true,
          endedReason: 'revoked',
        },
      }),
    );
    expect(screen.getByTestId('enclave-context-banner').getAttribute('data-state')).toBe('ended');
    expect(screen.getByTestId('enclave-ended-heading').textContent).toBe(
      'Session with Globex Healthcare ended',
    );
    expect(screen.getByTestId('enclave-ended-message').textContent).toContain('read-only');
    expect(screen.getByTestId('enclave-banner-progress').style.width).toBe('0%');
    fireEvent.click(screen.getByTestId('enclave-start-again'));
    expect(assignMock).toHaveBeenCalledWith('/?pivot_enclave=globex&return=%2Falerts%2Falrt-99');
  });

  it('transitions to Ended when another tab broadcasts session end for the same enclave', async () => {
    window.history.replaceState(null, '', '/t/globex/alerts');
    setEnclaveSessionContext({
      enclaveSlug: 'globex',
      enclaveDisplayName: 'Globex Healthcare',
      grantId: 'grant-tab-1',
      ticketRef: 'CASE-0413',
      roleGranted: 'soc_analyst',
      breakGlass: false,
      enteredAt: new Date(Date.now() - 5 * 60_000).toISOString(),
      expiresAt: new Date(Date.now() + 55 * 60_000).toISOString(),
    });
    render(React.createElement(EnclaveContextBanner));
    expect(screen.getByTestId('enclave-context-banner').getAttribute('data-state')).toBe('normal');

    broadcastEnclaveSessionEnded('globex', 'grant-tab-1');
    await waitFor(() =>
      expect(screen.getByTestId('enclave-context-banner').getAttribute('data-state')).toBe('ended'),
    );
  });

  it('hydrates bounded in-memory bearer token and authoritative banner from GET /t/<slug>/api/mssp-enclave/session', async () => {
    window.history.replaceState(null, '', '/t/acme/alerts');
    document.cookie = 'nano_session=; Max-Age=0; path=/';

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const hdrs = new Headers(init?.headers);
        if (url === '/t/acme/api/mssp-enclave/session') {
          expect(init?.credentials).toBe('include');
          expect(hdrs.get('X-Nano-Enclave-Slug')).toBe('acme');
          return new Response(
            JSON.stringify({
              grant_id: 'grant-hydrated-1',
              enclave_id: 'enc-acme',
              enclave_slug: 'acme',
              enclave_display_name: 'Acme Corp',
              compliance_tags: ['SOC2'],
              reason: 'Alert triage',
              mssp_org: 'shield-soc',
              role_granted: 'soc_analyst',
              ticket_ref: 'INC-HYDRATED-9',
              mfa_method: 'totp',
              break_glass: true,
              entered_at: '2026-12-18T22:00:00Z',
              expires_at: new Date(Date.now() + 25 * 60_000).toISOString(),
              server_now: new Date().toISOString(),
              access_token: 'enclave-hydrated-hs256-bearer',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === '/t/acme/api/auth/me') {
          expect(hdrs.get('Authorization')).toBe('Bearer enclave-hydrated-hs256-bearer');
          return new Response(
            JSON.stringify({
              id: 'mssp-actor-7',
              email: 'mssp-analyst@shield.example',
              name: 'Shield SOC Analyst',
              roles: ['mssp_soc_analyst'],
              permissions: ['alerts:view', 'search:execute'],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === '/t/acme/api/alerts') {
          expect(hdrs.get('Authorization')).toBe('Bearer enclave-hydrated-hs256-bearer');
          return new Response(JSON.stringify({ alerts: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        throw new Error(`Unexpected fetch URL: ${url}`);
      },
    );

    function AuthProbe() {
      const { isAuthenticated, isLoading, user } = useAuth();
      if (isLoading) return React.createElement('div', { 'data-testid': 'auth-loading' }, 'loading');
      return React.createElement(
        'div',
        { 'data-testid': 'auth-state' },
        `${String(isAuthenticated)}:${user?.email ?? 'none'}`,
      );
    }

    render(React.createElement(AuthProvider, null, React.createElement(AuthProbe)));

    const stateEl = await screen.findByTestId('auth-state');
    expect(stateEl.textContent).toBe('true:mssp-analyst@shield.example');
    expect(getAccessToken()).toBe('enclave-hydrated-hs256-bearer');
    expect(isCookieOnlySession()).toBe(false);
    expect(getEnclaveSessionContext()?.ticketRef).toBe('INC-HYDRATED-9');
    expect(getEnclaveSessionContext()?.enclaveDisplayName).toBe('Acme Corp');
    expect(getEnclaveSessionContext()?.complianceTags).toEqual(['SOC2']);
    expect(getEnclaveSessionContext()?.reason).toBe('Alert triage');
    expect(getEnclaveSessionContext()?.breakGlass).toBe(true);
    expect(getEnclaveSessionContext()?.msspOrg).toBe('shield-soc');

    // Subsequent authenticatedFetch sends the hydrated Bearer token (enabling mutations & nanosiem-search)
    const alertsResp = await authenticatedFetch('/api/alerts', '/t/acme/api/alerts');
    expect(alertsResp.status).toBe(200);
    expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('/api/auth/refresh'))).toBe(false);

    // If a subsequent request fails with 401 (admin kill-switch or expired grant),
    // AuthContext keeps the page mounted read-only and marks the MSSP session ended.
    sessionCredentials.expire();
    await waitFor(() => expect(getEnclaveSessionContext()?.ended).toBe(true));
    expect(screen.getByTestId('auth-state').textContent).toBe('true:mssp-analyst@shield.example');
    expect(getAccessToken()).toBeNull();
  });

  it('falls back to cookie-only GET /t/<slug>/api/auth/me when /api/mssp-enclave/session returns 404', async () => {
    window.history.replaceState(null, '', '/t/acme/alerts');
    document.cookie = 'nano_session=; Max-Age=0; path=/';

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === '/t/acme/api/mssp-enclave/session') {
          return new Response('Not Found', { status: 404 });
        }
        if (url === '/t/acme/api/auth/me') {
          expect(init?.credentials).toBe('include');
          return new Response(
            JSON.stringify({
              id: 'mssp-actor-7',
              email: 'mssp-analyst@shield.example',
              name: 'Shield SOC Analyst',
              role: 'soc_analyst',
              permissions: ['alerts:view', 'search:execute'],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === '/t/acme/api/alerts') {
          expect(init?.credentials).toBe('include');
          const hdrs = new Headers(init?.headers);
          expect(hdrs.get('Authorization')).toBeNull();
          return new Response(JSON.stringify({ alerts: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        throw new Error(`Unexpected fetch URL (should not probe /api/auth/refresh): ${url}`);
      },
    );

    function AuthProbe() {
      const { isAuthenticated, isLoading, user } = useAuth();
      if (isLoading) return React.createElement('div', { 'data-testid': 'auth-loading' }, 'loading');
      return React.createElement(
        'div',
        { 'data-testid': 'auth-state' },
        `${String(isAuthenticated)}:${user?.email ?? 'none'}`,
      );
    }

    render(React.createElement(AuthProvider, null, React.createElement(AuthProbe)));

    const stateEl = await screen.findByTestId('auth-state');
    expect(stateEl.textContent).toBe('true:mssp-analyst@shield.example');
    expect(isCookieOnlySession()).toBe(true);
    const alertsResp = await authenticatedFetch('/api/alerts', '/t/acme/api/alerts');
    expect(alertsResp.status).toBe(200);
    expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('/api/auth/refresh'))).toBe(false);
  });

  it('scopes demo session localStorage key per enclave slug', () => {
    window.history.replaceState(null, '', '/t/tenant1/search');
    persistDemoSession('tok-t1', 'ref-t1', 900, { id: 'demo-1' });
    expect(localStorage.getItem('nano:t:tenant1:nano_demo_session')).toBeTruthy();
    expect(localStorage.getItem('nano_demo_session')).toBeNull();

    window.history.replaceState(null, '', '/t/tenant2/search');
    expect(restoreDemoSession()).toBeNull();

    window.history.replaceState(null, '', '/t/tenant1/search');
    expect(restoreDemoSession()?.accessToken).toBe('tok-t1');
  });
});
