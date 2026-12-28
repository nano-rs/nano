// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6182 / NAN-6188 Wave 2:
 * Verify AuthContext hydrates user directly from POST /api/auth/refresh inline
 * `user` (skipping redundant GET /api/auth/me) and falls back to /api/auth/me
 * on N-1 servers when inline `user` is absent.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { AuthProvider, useAuth } from './AuthContext';
import { clearAccessToken } from '@/lib/auth-token';
import { sessionCredentials } from '@/lib/session-credentials';

function AuthProbe() {
  const { user, isAuthenticated, isLoading } = useAuth();
  if (isLoading) return <div data-testid="auth-state">loading</div>;
  return (
    <div data-testid="auth-state">
      {isAuthenticated ? `authed:${user?.email}` : 'unauthed'}
    </div>
  );
}

const originalFetch = globalThis.fetch;

beforeEach(() => {
  clearAccessToken();
  sessionCredentials.configure(null, null);
  sessionStorage.clear();
  localStorage.clear();
  document.cookie = 'nano_session=1; Path=/';
});

afterEach(() => {
  cleanup();
  globalThis.fetch = originalFetch;
  clearAccessToken();
  sessionCredentials.configure(null, null);
  document.cookie = 'nano_session=; Path=/; Max-Age=0';
  vi.restoreAllMocks();
});

describe('AuthContext inline-user refresh (NAN-6182 / NAN-6188)', () => {
  it('hydrates auth state from POST /api/auth/refresh inline user and skips GET /api/auth/me', async () => {
    const calledUrls: string[] = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString();
      calledUrls.push(url);
      if (url.endsWith('/api/auth/refresh')) {
        return new Response(
          JSON.stringify({
            access_token: 'eyJ-inline-token',
            refresh_token: '',
            expires_in: 900,
            user: {
              id: 'usr_inline_1',
              email: 'inline@nano.rs',
              name: 'Inline User',
              roles: ['admin'],
              permissions: ['log_sources:view'],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: 'unexpected' }), { status: 500 });
    }) as typeof fetch;

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() =>
      expect(screen.getByTestId('auth-state').textContent).toBe('authed:inline@nano.rs'),
    );
    expect(calledUrls.some((u) => u.endsWith('/api/auth/refresh'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/api/auth/me'))).toBe(false);
  });

  it('falls back to GET /api/auth/me when POST /api/auth/refresh omits inline user (N-1 compat)', async () => {
    const calledUrls: string[] = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString();
      calledUrls.push(url);
      if (url.endsWith('/api/auth/refresh')) {
        return new Response(
          JSON.stringify({
            access_token: 'eyJ-legacy-token',
            refresh_token: '',
            expires_in: 900,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/auth/me')) {
        return new Response(
          JSON.stringify({
            id: 'usr_legacy_1',
            email: 'legacy@nano.rs',
            name: 'Legacy User',
            roles: ['analyst'],
            permissions: ['search:view'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: 'unexpected' }), { status: 500 });
    }) as typeof fetch;

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() =>
      expect(screen.getByTestId('auth-state').textContent).toBe('authed:legacy@nano.rs'),
    );
    expect(calledUrls.some((u) => u.endsWith('/api/auth/refresh'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/api/auth/me'))).toBe(true);
  });
});
