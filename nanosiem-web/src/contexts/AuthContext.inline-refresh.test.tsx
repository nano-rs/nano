// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6182 / NAN-6188 Wave 2:
 * Verify AuthContext hydrates user directly from POST /api/auth/refresh inline
 * `user` (skipping redundant GET /api/auth/me) and falls back to /api/auth/me
 * on N-1 servers when inline `user` is absent.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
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

// NAN-6318: the sign-in response does not say whether the role hides log sources.
it('reads source_restricted from /api/auth/me after a password sign-in', async () => {
  const user = { id: 'u1', email: 'a@nano.rs', name: 'A', roles: [], permissions: ['hunts:manage'] };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith('/api/auth/login')) return json({ user, tokens: { access_token: 't', refresh_token: '', expires_in: 900 } });
    if (url.endsWith('/api/auth/me')) return json({ ...user, source_restricted: true });
    return json({ message: 'no' }, 401);
  }) as typeof fetch;
  let auth: ReturnType<typeof useAuth> | undefined;
  const Probe = () => {
    auth = useAuth();
    return null;
  };
  render(<AuthProvider><Probe /></AuthProvider>);
  await waitFor(() => expect(auth?.isLoading).toBe(false));
  await act(async () => { await auth!.login('a@nano.rs', 'pw'); });
  await waitFor(() => expect(auth?.user?.source_restricted).toBe(true));
});

// NAN-6321: the provider comes from the page address (`/auth/callback/:provider`).
describe('SSO provider in the request path', () => {
  const requests = async (run: (auth: ReturnType<typeof useAuth>) => Promise<unknown>) => {
    const urls: string[] = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      urls.push(String(input));
      return new Response(JSON.stringify({ message: 'no' }), { status: 401 });
    }) as typeof fetch;
    let auth: ReturnType<typeof useAuth> | undefined;
    const Probe = () => {
      auth = useAuth();
      return null;
    };
    render(<AuthProvider><Probe /></AuthProvider>);
    await waitFor(() => expect(auth?.isLoading).toBe(false));
    urls.length = 0;
    await act(async () => { await run(auth!).catch(() => {}); });
    return urls.map((url) => new URL(url, 'https://nano.example').pathname);
  };
  const callback = (provider: string) => {
    sessionStorage.setItem('nanosiem_oidc_state', JSON.stringify({ state: 's', providerSlug: provider, redirectUri: '/', returnTo: '/' }));
    return requests((auth) => auth.handleOidcCallback(provider, 'code', 's'));
  };

  it('stays one path segment', async () => {
    expect(await callback('okta')).toEqual(['/api/auth/oidc/okta/callback']);
    expect(await callback('../../cases/c1/close?x=')).toEqual(['/api/auth/oidc/..%2F..%2Fcases%2Fc1%2Fclose%3Fx%3D/callback']);
    expect(await requests((auth) => auth.loginWithOidc('okta'))).toEqual(['/api/auth/oidc/okta/authorize']);
  });

  it('is refused before any request when it leads elsewhere', async () => {
    expect(await callback('..')).toEqual([]);
    expect(await requests((auth) => auth.loginWithOidc('../../x?y='))).toEqual([]);
  });
});

// NAN-6308: a user of one tenant is not asked for, or shown, deployment pages.
describe('permissions of a user of one tenant', () => {
  const permissionsOf = async (user: object) => {
    globalThis.fetch = vi.fn(async () => new Response(
      JSON.stringify({
        access_token: 'eyJ-token', refresh_token: '', expires_in: 900,
        user: { id: 'usr_1', email: 'a@example.com', name: 'A', roles: ['Admin'], permissions: ['*'], ...user },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )) as typeof fetch;
    let auth: ReturnType<typeof useAuth> | undefined;
    const Probe = () => {
      auth = useAuth();
      return null;
    };
    render(<AuthProvider><Probe /></AuthProvider>);
    await waitFor(() => expect(auth?.isAuthenticated).toBe(true));
    return auth!;
  };

  it('leaves out settings and hunts, and keeps the rest', async () => {
    const auth = await permissionsOf({ tenant_limited: true });
    expect(auth.hasPermission('settings:system')).toBe(false);
    expect(auth.hasAnyPermission(['settings:view', 'hunts:view'])).toBe(false);
    expect(auth.hasAllPermissions(['alerts:view', 'settings:system'])).toBe(false);
    expect(auth.hasPermission('alerts:view')).toBe(true);
    expect(auth.hasAnyPermission(['settings:view', 'alerts:view'])).toBe(true);
  });

  it('changes nothing for other users', async () => {
    const auth = await permissionsOf({ tenant_limited: false });
    expect(auth.hasPermission('settings:system')).toBe(true);
    expect(auth.hasAnyPermission(['hunts:view'])).toBe(true);
    expect(auth.hasAllPermissions(['alerts:view', 'settings:system'])).toBe(true);
  });
});
