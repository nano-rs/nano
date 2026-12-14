// @vitest-environment jsdom

import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const mock = vi.hoisted(() => ({
  auth: {} as Record<string, unknown>,
  sso: true,
  providers: [] as Array<{ name: string; slug: string }>,
  localPassword: true,
  capabilitiesFallback: false,
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  // The real sanitizeReturnPath: Login must route `from` through it.
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => mock.auth,
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    capabilities: { sso: mock.sso },
    ...(mock.capabilitiesFallback ? { fallback: true } : {}),
  }),
}));

import { Login } from './Login';

const DEFAULT_KEY = 'nano-login-default';

/**
 * Real SSO brand marks live in the enterprise `SsoIcons`; the open-core stub
 * (`src/enterprise-stubs/`) renders a generic mark, so brand-colour checks
 * only apply to the enterprise edition. Behavior assertions run in both.
 */
const IS_ENTERPRISE = __EDITION__ !== 'open';
function expectBrandMark(el: Element, selector: string) {
  if (IS_ENTERPRISE) expect(el.querySelector(selector), selector).not.toBeNull();
}

function freshAuth() {
  return {
    login: vi.fn(async (): Promise<'authenticated' | 'mfa' | 'mfa_setup'> => 'authenticated'),
    loginWithOidc: vi.fn(async () => {}),
    verifyMfa: vi.fn(async () => {}),
    cancelMfa: vi.fn(),
    clearError: vi.fn(),
    isAuthenticated: false,
    isLoading: false,
    error: null as string | null,
    mfaPending: false,
    mfaSetupPending: false,
    challengeToken: null as string | null,
  };
}

function renderLogin(state?: Record<string, unknown>) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: '/login', state }]}>
      <Login />
    </MemoryRouter>,
  );
}

/** Records every heading text that ever reaches the DOM, commit by commit. */
function watchHeadings() {
  const seen = new Set<string>();
  const collect = (node: Node) => {
    if (node instanceof Element) {
      if (node.tagName === 'H1') seen.add(node.textContent ?? '');
      node.querySelectorAll('h1').forEach((h) => seen.add(h.textContent ?? ''));
    }
  };
  collect(document.body);
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      m.addedNodes.forEach(collect);
      const heading = m.target instanceof Element ? m.target.closest('h1') : m.target.parentElement?.closest('h1');
      if (heading) seen.add(heading.textContent ?? '');
    }
  });
  observer.observe(document.body, { childList: true, subtree: true, characterData: true });
  return { seen, stop: () => observer.disconnect() };
}

const jsonResponse = (body: unknown) =>
  ({ ok: true, status: 200, json: async () => body }) as unknown as Response;

beforeEach(() => {
  mock.auth = freshAuth();
  mock.sso = true;
  mock.providers = [];
  mock.localPassword = true;
  mock.capabilitiesFallback = false;
  window.localStorage.clear();
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (url.endsWith('/api/auth/oidc/providers')) return jsonResponse(mock.providers);
      if (url.endsWith('/api/auth/methods')) return jsonResponse({ localPassword: mock.localPassword });
      throw new Error(`unexpected fetch ${url}`);
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** The selector the Puppeteer e2e driver uses for the first login field. */
const firstFormInput = () => document.querySelector<HTMLInputElement>('form input:not([disabled])');

async function waitForEmailForm() {
  return screen.findByLabelText('Work email');
}

describe('email + password', () => {
  test('a fresh browser lands on the email form, first in the e2e driver selector', async () => {
    renderLogin();
    const emailInput = await waitForEmailForm();
    expect(screen.getByRole('heading', { name: 'Sign in to nano' })).toBeTruthy();
    expect(firstFormInput()).toBe(emailInput);
    expect(emailInput.getAttribute('autocomplete')).toBe('username');
    expect(emailInput.getAttribute('type')).toBe('email');
    expect(screen.queryByText('Welcome back')).toBeNull();
  });

  test('Enter on email advances to password; a failure shows attempt 1/5; show/hide toggles', async () => {
    const user = userEvent.setup();
    (mock.auth.login as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new Error('Invalid email or password'));
    renderLogin();
    await waitForEmailForm();

    await user.type(firstFormInput()!, 'analyst@example.com{Enter}');
    const pw = document.querySelector<HTMLInputElement>('form input[autocomplete="current-password"]:not([disabled])');
    expect(pw).not.toBeNull();
    expect(screen.getByRole('heading', { name: 'Enter your password' })).toBeTruthy();
    expect(screen.getByText('analyst@example.com')).toBeTruthy();

    // Show / hide password.
    expect(pw!.type).toBe('password');
    await user.click(screen.getByRole('button', { name: 'Show password' }));
    expect(pw!.type).toBe('text');
    await user.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(pw!.type).toBe('password');

    await user.type(pw!, 'wrong-password{Enter}');
    expect(mock.auth.login).toHaveBeenCalledWith('analyst@example.com', 'wrong-password');
    expect(await screen.findByText('attempt 1/5')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('Invalid email or password');

    // Second try succeeds → "Signed in".
    await user.clear(pw!);
    await user.type(pw!, 'right-password{Enter}');
    expect(await screen.findByRole('heading', { name: 'Signed in' })).toBeTruthy();
  });

  test('Back clears the password and resets show-password before another account', async () => {
    const user = userEvent.setup();
    renderLogin();
    await waitForEmailForm();
    await user.type(firstFormInput()!, 'first@example.com{Enter}');
    const pw = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
    await user.type(pw, 'secret');
    await user.click(screen.getByRole('button', { name: 'Show password' }));
    expect(pw.type).toBe('text');

    await user.click(screen.getByRole('button', { name: 'Back' }));
    const emailInput = (await waitForEmailForm()) as HTMLInputElement;
    await user.clear(emailInput);
    await user.type(emailInput, 'second@example.com{Enter}');
    const pw2 = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
    expect(pw2.value).toBe('');
    expect(pw2.type).toBe('password');
    expect(screen.getByRole('button', { name: 'Show password' })).toBeTruthy();
  });

  test('Change returns to the email step with the address kept', async () => {
    const user = userEvent.setup();
    renderLogin();
    await waitForEmailForm();
    await user.type(firstFormInput()!, 'analyst@example.com{Enter}');
    await user.click(screen.getByRole('button', { name: 'Change' }));
    const emailInput = (await waitForEmailForm()) as HTMLInputElement;
    expect(emailInput.value).toBe('analyst@example.com');
  });
});

describe('MFA', () => {
  async function reachMfa() {
    const user = userEvent.setup();
    const view = renderLogin();
    await waitForEmailForm();
    await user.type(firstFormInput()!, 'analyst@example.com{Enter}');
    const pw = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
    await user.type(pw, 'pw{Enter}');
    // AuthContext flips mfaPending once the server asks for a second factor.
    mock.auth = { ...mock.auth, mfaPending: true, challengeToken: 'challenge' };
    view.rerender(
      <MemoryRouter initialEntries={['/login']}>
        <Login />
      </MemoryRouter>,
    );
    await screen.findByRole('heading', { name: 'Two-step verification' });
    return user;
  }

  test('TOTP: numeric 6-digit code is submitted to verifyMfa', async () => {
    const user = await reachMfa();
    const codeInput = screen.getByLabelText('Authentication code') as HTMLInputElement;
    expect(codeInput.getAttribute('autocomplete')).toBe('one-time-code');
    expect(codeInput.getAttribute('inputmode')).toBe('numeric');
    await user.type(codeInput, '12a34 56');
    expect(codeInput.value).toBe('123456');
    await user.click(screen.getByRole('button', { name: 'Verify' }));
    expect(mock.auth.verifyMfa).toHaveBeenCalledWith('123456');
    expect(await screen.findByRole('heading', { name: 'Signed in' })).toBeTruthy();
  });

  test('backup code toggle switches the field and submits the backup code', async () => {
    const user = await reachMfa();
    await user.click(screen.getByRole('button', { name: 'Use a backup code' }));
    expect(((await screen.findByLabelText('Backup code')) as HTMLInputElement).getAttribute('inputmode')).toBe('text');
    // Toggles back and forth.
    await user.click(screen.getByRole('button', { name: 'Use authenticator code' }));
    expect(await screen.findByLabelText('Authentication code')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Use a backup code' }));
    const codeInput = (await screen.findByLabelText('Backup code')) as HTMLInputElement;
    await user.type(codeInput, 'abcd-efgh{Enter}');
    expect(mock.auth.verifyMfa).toHaveBeenCalledWith('abcd-efgh');
  });

  test.each(['mfa', 'mfa_setup'] as const)(
    'a %s login never renders "Signed in", not even for one commit',
    async (outcome) => {
      const user = userEvent.setup();
      (mock.auth.login as ReturnType<typeof vi.fn>).mockResolvedValueOnce(outcome);
      renderLogin();
      await waitForEmailForm();
      await user.type(firstFormInput()!, 'analyst@example.com{Enter}');
      const watch = watchHeadings();
      const pw = document.querySelector<HTMLInputElement>('input[autocomplete="current-password"]')!;
      await user.type(pw, 'pw{Enter}');
      await waitFor(() => expect(mock.auth.login).toHaveBeenCalled());
      if (outcome === 'mfa') {
        expect(await screen.findByRole('heading', { name: 'Two-step verification' })).toBeTruthy();
      } else {
        // Stays put until the /mfa-setup effect navigates away.
        await waitFor(() => expect(screen.getByRole('heading', { name: 'Enter your password' })).toBeTruthy());
      }
      watch.stop();
      expect(watch.seen.has('Signed in')).toBe(false);
      expect(screen.queryByText('Signed in')).toBeNull();
    },
  );

  test('the MFA code field is described by its inline error', async () => {
    const user = await reachMfa();
    expect(screen.getByLabelText('Authentication code').getAttribute('aria-describedby')).toBeNull();
    mock.auth = { ...mock.auth, error: 'Invalid code' };
    await user.click(screen.getByRole('button', { name: 'Use a backup code' }));
    await user.click(screen.getByRole('button', { name: 'Use authenticator code' }));
    const codeInput = screen.getByLabelText('Authentication code');
    expect(codeInput.getAttribute('aria-describedby')).toBe('login-mfa-error');
    expect(document.getElementById('login-mfa-error')?.textContent).toContain('Invalid code');
  });

  test('Back cancels the MFA challenge', async () => {
    const user = await reachMfa();
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(mock.auth.cancelMfa).toHaveBeenCalled();
  });
});

describe('single sign-on', () => {
  test('providers render with their brand logos alongside the email form', async () => {
    mock.providers = [
      { name: 'Google', slug: 'google' },
      { name: 'Microsoft Entra (local test)', slug: 'entra-local' },
      { name: 'Okta', slug: 'okta' },
      { name: 'Keycloak', slug: 'keycloak' },
    ];
    renderLogin();
    const google = await screen.findByRole('button', { name: 'Continue with Google' });
    expectBrandMark(google, 'path[fill="#4285F4"]');
    const entra = screen.getByRole('button', { name: 'Continue with Microsoft Entra (local test)' });
    expectBrandMark(entra, 'path[fill="#F1511B"]'); // four-tile Microsoft mark
    expect(within(entra).getByText('Microsoft Entra (local test)').className).toContain('truncate');
    const okta = screen.getByRole('button', { name: 'Continue with Okta' });
    expectBrandMark(okta, 'path[fill="#007DC1"]');
    const keycloak = screen.getByRole('button', { name: 'Continue with Keycloak' });
    expectBrandMark(keycloak, 'svg[stroke="currentColor"]');
    // Email is still offered, and stays first for the e2e driver.
    expect(firstFormInput()).toBe(await waitForEmailForm());
  });

  test('clicking a provider shows the redirect step and calls loginWithOidc', async () => {
    const user = userEvent.setup();
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    renderLogin();
    await user.click(await screen.findByRole('button', { name: 'Continue with Okta' }));
    expect(mock.auth.loginWithOidc).toHaveBeenCalledWith('okta', undefined);
    expect(screen.getByRole('heading', { name: 'Redirecting to Okta' })).toBeTruthy();
    expect(screen.getByRole('progressbar')).toBeTruthy();
  });

  test('two long provider names stack on narrow screens', async () => {
    mock.providers = [
      { name: 'Microsoft Entra ID', slug: 'entra' },
      { name: 'Okta Workforce', slug: 'okta' },
    ];
    renderLogin();
    await screen.findByRole('button', { name: 'Continue with Okta Workforce' });
    const grid = screen.getByRole('group', { name: 'Single sign-on providers' });
    expect(grid.className).toContain('grid-cols-1');
    expect(grid.className).toContain('sm:grid-cols-2');
  });

  test('the redirect step wraps a long unbroken provider name', async () => {
    const user = userEvent.setup();
    const name = 'Corporate-Identity-Provider-With-An-Unbroken-Name';
    mock.providers = [{ name, slug: 'corp' }];
    renderLogin();
    await user.click(await screen.findByRole('button', { name: `Continue with ${name}` }));
    const heading = screen.getByRole('heading', { name: `Redirecting to ${name}` });
    const wrapper = heading.parentElement!.parentElement!;
    expect(wrapper.className).toContain('min-w-0');
    expect(wrapper.className).toContain('break-words');
    expect(wrapper.parentElement!.className).toContain('min-w-0');
  });

  // Enterprise-only: open builds resolve SSO to off immediately (Login.tsx `capabilitiesPending`).
  test.skipIf(!IS_ENTERPRISE)('capabilities still loading on an SSO-only tenant shows loading, not "no method"', async () => {
    mock.localPassword = false;
    mock.sso = false; // the fail-closed fallback guess
    mock.capabilitiesFallback = true;
    const view = renderLogin();
    expect(await screen.findByText('Loading single sign-on providers…')).toBeTruthy();
    // Let /api/auth/methods settle; still no "unavailable" verdict.
    await act(async () => {});
    expect(screen.queryByText('No sign-in method is available')).toBeNull();

    // Capabilities answer → providers load → the SSO button shows.
    mock.sso = true;
    mock.capabilitiesFallback = false;
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    view.rerender(
      <MemoryRouter initialEntries={['/login']}>
        <Login />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('button', { name: 'Continue with Okta' })).toBeTruthy();
    expect(screen.queryByText('No sign-in method is available')).toBeNull();
  });

  // Enterprise-only: open builds resolve SSO to off immediately (Login.tsx `capabilitiesPending`).
  test.skipIf(!IS_ENTERPRISE)('capabilities still loading with a saved SSO default waits instead of flashing the list', async () => {
    mock.sso = false;
    mock.capabilitiesFallback = true;
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'okta');
    const watch = watchHeadings();
    const view = renderLogin();
    await act(async () => {});
    expect(screen.queryByRole('heading', { name: 'Sign in to nano' })).toBeNull();
    mock.sso = true;
    mock.capabilitiesFallback = false;
    view.rerender(
      <MemoryRouter initialEntries={['/login']}>
        <Login />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
    watch.stop();
    expect(watch.seen.has('Sign in to nano')).toBe(false);
  });

  test('SSO-only tenants never render a password form', async () => {
    mock.localPassword = false;
    mock.providers = [{ name: 'JumpCloud', slug: 'jumpcloud' }];
    renderLogin();
    const btn = await screen.findByRole('button', { name: 'Continue with JumpCloud' });
    expectBrandMark(btn, 'path[fill="#32BBB5"]');
    expect(screen.getByText('Your organization requires single sign-on.')).toBeTruthy();
    expect(document.querySelector('form')).toBeNull();
    expect(screen.queryByLabelText('Work email')).toBeNull();
  });

  test('open-core build: no SSO buttons and no default checkbox', async () => {
    mock.sso = false;
    renderLogin();
    await waitForEmailForm();
    expect(screen.queryAllByRole('button', { name: /^Continue with / })).toHaveLength(0);
    expect(screen.queryByLabelText('Make my choice the default on this device')).toBeNull();
  });

  test('a failed provider fetch offers Retry and keeps email working', async () => {
    const user = userEvent.setup();
    let fail = true;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.endsWith('/api/auth/oidc/providers')) {
          if (fail) return { ok: false, status: 503, json: async () => ({}) } as unknown as Response;
          return jsonResponse([{ name: 'Okta', slug: 'okta' }]);
        }
        return jsonResponse({ localPassword: true });
      }),
    );
    renderLogin();
    expect(await screen.findByText(/Single sign-on is unavailable right now/)).toBeTruthy();
    expect(firstFormInput()).not.toBeNull();
    fail = false;
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('button', { name: 'Continue with Okta' })).toBeTruthy();
  });
});

describe('remembered default method', () => {
  test('ticking the box saves the provider and the next visit opens on Welcome back', async () => {
    const user = userEvent.setup();
    mock.providers = [
      { name: 'Okta', slug: 'okta' },
      { name: 'Google', slug: 'google' },
    ];
    const first = renderLogin();
    await user.click(await screen.findByLabelText('Make my choice the default on this device'));
    await user.click(screen.getByRole('button', { name: 'Continue with Okta' }));
    expect(window.localStorage.getItem(DEFAULT_KEY)).toBe('okta');
    first.unmount();

    renderLogin();
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
    expect(screen.getByText('You usually sign in with Okta.')).toBeTruthy();
    const quick = screen.getByRole('button', { name: 'Continue with Okta' });
    expectBrandMark(quick, 'path[fill="#007DC1"]');

    // Use a different method → full list, with the DEFAULT pill on Okta.
    await user.click(screen.getByRole('button', { name: 'Use a different method' }));
    expect(await screen.findByRole('heading', { name: 'Sign in to nano' })).toBeTruthy();
    expect(within(screen.getByRole('button', { name: 'Continue with Okta' })).getByText('DEFAULT')).toBeTruthy();
    expect(window.localStorage.getItem(DEFAULT_KEY)).toBe('okta');
  });

  test('Continue with the default launches that provider', async () => {
    const user = userEvent.setup();
    mock.providers = [{ name: 'Google', slug: 'google' }];
    window.localStorage.setItem(DEFAULT_KEY, 'google');
    renderLogin();
    await screen.findByRole('heading', { name: 'Welcome back' });
    await user.click(screen.getByRole('button', { name: 'Continue with Google' }));
    expect(mock.auth.loginWithOidc).toHaveBeenCalledWith('google', undefined);
  });

  test('Clear default forgets it and shows the full list', async () => {
    const user = userEvent.setup();
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'okta');
    renderLogin();
    await screen.findByRole('heading', { name: 'Welcome back' });
    await user.click(screen.getByRole('button', { name: 'Clear default' }));
    expect(window.localStorage.getItem(DEFAULT_KEY)).toBeNull();
    expect(await screen.findByRole('heading', { name: 'Sign in to nano' })).toBeTruthy();
    expect(screen.queryByText('DEFAULT')).toBeNull();
  });

  test('an email default opens Welcome back with the email form, and saving email works', async () => {
    const user = userEvent.setup();
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    const first = renderLogin();
    await waitForEmailForm();
    await user.click(screen.getByLabelText('Make my choice the default on this device'));
    await user.type(firstFormInput()!, 'analyst@example.com{Enter}');
    expect(window.localStorage.getItem(DEFAULT_KEY)).toBe('email');
    first.unmount();

    renderLogin();
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
    expect(screen.getByText('You usually sign in with your work email.')).toBeTruthy();
    expect(firstFormInput()).toBe(screen.getByLabelText('Work email'));
  });

  test('a stored default that is no longer offered falls back to the full list', async () => {
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'retired-provider');
    renderLogin();
    expect(await screen.findByRole('heading', { name: 'Sign in to nano' })).toBeTruthy();
    expect(screen.queryByText('Welcome back')).toBeNull();
    expect(firstFormInput()).toBe(screen.getByLabelText('Work email'));
  });

  test('a single-provider SSO-only tenant shows no default checkbox and ignores a saved default', async () => {
    mock.localPassword = false;
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'okta');
    renderLogin();
    const btn = await screen.findByRole('button', { name: 'Continue with Okta' });
    expect(screen.queryByText('Welcome back')).toBeNull();
    expect(screen.queryByLabelText('Make my choice the default on this device')).toBeNull();
    expect(within(btn).queryByText('DEFAULT')).toBeNull();
  });

  test('an email-only tenant ignores a saved email default', async () => {
    mock.sso = false;
    window.localStorage.setItem(DEFAULT_KEY, 'email');
    renderLogin();
    await waitForEmailForm();
    expect(screen.getByRole('heading', { name: 'Sign in to nano' })).toBeTruthy();
    expect(screen.queryByText('Welcome back')).toBeNull();
    expect(screen.queryByText('DEFAULT')).toBeNull();
  });

  test('an email default on an SSO-only tenant is ignored', async () => {
    mock.localPassword = false;
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'email');
    renderLogin();
    expect(await screen.findByRole('button', { name: 'Continue with Okta' })).toBeTruthy();
    expect(screen.queryByText('Welcome back')).toBeNull();
  });
});

describe('return path', () => {
  test.each(['//evil.com', '/\\evil.com', '/login', '/login?next=/x', '/login#frag'])(
    'from=%s is sanitized to / on sign-in',
    async (from) => {
      const user = userEvent.setup();
      mock.providers = [{ name: 'Okta', slug: 'okta' }];
      renderLogin({ from });
      await user.click(await screen.findByRole('button', { name: 'Continue with Okta' }));
      expect(mock.auth.loginWithOidc).toHaveBeenCalledWith('okta', '/');
    },
  );

  test('a safe in-app path is kept', async () => {
    const user = userEvent.setup();
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    renderLogin({ from: '/alerts?status=open' });
    await user.click(await screen.findByRole('button', { name: 'Continue with Okta' }));
    expect(mock.auth.loginWithOidc).toHaveBeenCalledWith('okta', '/alerts?status=open');
  });
});

describe('session expired', () => {
  test('the notice shows on the full method list', async () => {
    renderLogin({ sessionExpired: true });
    await waitForEmailForm();
    expect(screen.getByText('Your session expired. Sign in again to continue.')).toBeTruthy();
  });

  test('the notice also shows on the Welcome back card', async () => {
    mock.providers = [{ name: 'Okta', slug: 'okta' }];
    window.localStorage.setItem(DEFAULT_KEY, 'okta');
    renderLogin({ sessionExpired: true, from: '/alerts' });
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
    expect(screen.getByText('Your session expired. Sign in again to continue.')).toBeTruthy();
  });
});

describe('chrome', () => {
  test('theme switcher, footer and hero render on /login', async () => {
    renderLogin();
    await waitForEmailForm();
    const strip = screen.getByTestId('login-theme');
    expect(within(strip).getByTestId('rail-light-dark-toggle')).toBeTruthy();
    expect(screen.getByText('Sessions are logged and tied to your identity for audit.')).toBeTruthy();
    expect(screen.getByText('Every event, one place.')).toBeTruthy();
    expect(screen.getByText(`v${__APP_VERSION__}`)).toBeTruthy();
  });

  test('initial auth probe shows a spinner, later loading cycles do not', async () => {
    mock.auth = { ...freshAuth(), isLoading: true };
    const view = renderLogin();
    expect(screen.queryByLabelText('Work email')).toBeNull();
    mock.auth = { ...mock.auth, isLoading: false };
    view.rerender(
      <MemoryRouter initialEntries={['/login']}>
        <Login />
      </MemoryRouter>,
    );
    await waitForEmailForm();
    mock.auth = { ...mock.auth, isLoading: true };
    await act(async () => {
      view.rerender(
        <MemoryRouter initialEntries={['/login']}>
          <Login />
        </MemoryRouter>,
      );
    });
    await waitFor(() => expect(screen.getByLabelText('Work email')).toBeTruthy());
  });
});
