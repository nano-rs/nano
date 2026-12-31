// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * Every open-core sign-in surface renders inside the shared `AuthSplitShell`
 * (two-column split card + theme strip + hero pane), uses semantic theme
 * tokens only, and keeps its auth behavior and e2e selectors.
 *
 * No `@/enterprise/*` imports: this file must pass under `VITE_EDITION=open`.
 * Enterprise surfaces (`/demo`, `/d/:token`, `/auth/callback`) are covered in
 * `src/enterprise/pages/EnterpriseAuthSurfaces.test.tsx`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const mock = vi.hoisted(() => ({
  auth: {} as Record<string, unknown>,
  setupMfa: vi.fn(),
  verifyMfaSetup: vi.fn(),
  previewInvite: vi.fn(),
  acceptInvite: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  // Real sanitizeReturnPath.
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => mock.auth,
}));
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: {
    previewInvite: mock.previewInvite,
    acceptInvite: mock.acceptInvite,
    auth: {
      setupMfa: mock.setupMfa,
      verifyMfaSetup: mock.verifyMfaSetup,
      previewInvite: mock.previewInvite,
      acceptInvite: mock.acceptInvite,
    },
  },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

import { AuthSplitShell } from '@/components/auth/AuthSplitShell';
import { expectKitClean, expectSplitShell, renderAt } from '@/components/auth/__tests__/auth-surface-test-utils';
import { AcceptInvite } from './AcceptInvite';
import { MfaSetup } from './MfaSetup';
import { Setup } from './Setup';

const PASSWORD = 'Setup-Unity-0001-ok!';

beforeEach(() => {
  vi.useRealTimers();
  sessionStorage.clear();
  mock.setupMfa.mockReset();
  mock.verifyMfaSetup.mockReset();
  mock.previewInvite.mockReset();
  mock.acceptInvite.mockReset();
  mock.auth = { isAuthenticated: false, isLoading: false };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('AuthSplitShell', () => {
  it('renders the split card, theme strip, hero copy, extra slot and footer', () => {
    render(
      <AuthSplitShell
        themeTestId="x-theme"
        contentClassName="max-w-[460px]"
        footer="Footer line"
        heroTitle="Hero title"
        heroSubtitle="Hero subtitle"
        heroExtra={<div>extra slot</div>}
      >
        <p>body</p>
      </AuthSplitShell>,
    );
    expectSplitShell('x-theme');
    expect(screen.getByText('Hero title')).toBeTruthy();
    expect(screen.getByText('Hero subtitle')).toBeTruthy();
    expect(screen.getByText('extra slot')).toBeTruthy();
    expect(screen.getByText('Footer line')).toBeTruthy();
    expect(screen.getByText('body').parentElement?.className).toContain('max-w-[460px]');
    // jsdom serves http: — the transport cell must flag it.
    expect(screen.getByText('HTTP').className).toContain('text-[var(--warning)]');
  });

  it('defaults to the /login hero copy and a 400px column', () => {
    render(
      <AuthSplitShell themeTestId="y-theme">
        <p>body</p>
      </AuthSplitShell>,
    );
    expect(screen.getByText('Every event, one place.')).toBeTruthy();
    expect(screen.getByText('body').parentElement?.className).toContain('max-w-[400px]');
  });
});

describe('Setup (/setup)', () => {
  function mockSetupFetch(status: Record<string, unknown>) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.endsWith('/api/setup/status')) {
          return new Response(JSON.stringify(status), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(JSON.stringify({ success: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }),
    );
  }

  it('keeps every e2e selector the driver uses (driver.mjs first_run_setup)', async () => {
    mockSetupFetch({ initialized: false, has_users: false, setup_token_required: true });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Setup token');
    expectSplitShell('setup-theme');
    expect(screen.getByText('Welcome to nano.')).toBeTruthy();
    for (const id of ['setupToken', 'name', 'email', 'password', 'confirmPassword']) {
      expect(container.querySelector(`#${id}`), `#${id}`).toBeTruthy();
    }
    expect(screen.getByRole('button', { name: 'Create Admin Account' })).toBeTruthy();
    expectKitClean(container);
  });

  it('validates password requirements with semantic tokens', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    fireEvent.change(container.querySelector('#password')!, { target: { value: 'short' } });
    const reqs = screen.getByTestId('setup-password-requirements');
    expect(reqs.textContent).toContain('Password requirements:');
    expect(reqs.querySelector('.text-destructive')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Create Admin Account' })).toHaveProperty('disabled', true);

    fireEvent.change(container.querySelector('#password')!, { target: { value: PASSWORD } });
    expect(screen.getByText('Password meets all requirements').className).toContain('text-[var(--success)]');
    fireEvent.change(container.querySelector('#confirmPassword')!, { target: { value: 'nope' } });
    expect(screen.getByText('Passwords do not match').className).toContain('text-destructive');
    expectKitClean(container);
  });

  it('show/hide toggles reveal each password field independently', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    const pw = container.querySelector('#password')!;
    const confirm = container.querySelector('#confirmPassword')!;
    expect(pw.getAttribute('type')).toBe('password');
    await userEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(pw.getAttribute('type')).toBe('text');
    expect(confirm.getAttribute('type')).toBe('password');
    await userEvent.click(screen.getByRole('button', { name: 'Show confirm password' }));
    expect(confirm.getAttribute('type')).toBe('text');
    await userEvent.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(pw.getAttribute('type')).toBe('password');
  });

  it('wires aria-invalid / aria-describedby on the password hints', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    const pw = container.querySelector('#password')!;
    const confirm = container.querySelector('#confirmPassword')!;
    expect(pw.getAttribute('aria-describedby')).toBeNull();
    fireEvent.change(pw, { target: { value: 'short' } });
    expect(pw.getAttribute('aria-invalid')).toBe('true');
    expect(pw.getAttribute('aria-describedby')).toBe('setup-password-hint');
    expect(container.querySelector('#setup-password-hint')?.textContent).toContain('Password requirements:');
    fireEvent.change(pw, { target: { value: PASSWORD } });
    expect(pw.getAttribute('aria-invalid')).toBe('false');
    fireEvent.change(confirm, { target: { value: 'nope' } });
    expect(confirm.getAttribute('aria-invalid')).toBe('true');
    expect(confirm.getAttribute('aria-describedby')).toBe('setup-confirm-password-hint');
    expect(container.querySelector('#setup-confirm-password-hint')?.textContent).toContain('Passwords do not match');
  });

  it('clears a submit error when a field is edited', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    fireEvent.submit(container.querySelector('form')!);
    expect((await screen.findByRole('alert')).textContent).toContain('Email is required');
    fireEvent.change(container.querySelector('#email')!, { target: { value: 'a@b.c' } });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('sends one initialize request on a rapid double submit', async () => {
    let resolveInit!: (r: Response) => void;
    const fetchMock = vi.fn((url: string) => {
      if (url.endsWith('/api/setup/status')) {
        return Promise.resolve(
          new Response(JSON.stringify({ initialized: false, has_users: false }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        );
      }
      return new Promise<Response>((r) => (resolveInit = r));
    });
    vi.stubGlobal('fetch', fetchMock);
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    fireEvent.change(container.querySelector('#name')!, { target: { value: 'Admin' } });
    fireEvent.change(container.querySelector('#email')!, { target: { value: 'admin@example.com' } });
    fireEvent.change(container.querySelector('#password')!, { target: { value: PASSWORD } });
    fireEvent.change(container.querySelector('#confirmPassword')!, { target: { value: PASSWORD } });
    const form = container.querySelector('form')!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    const initCalls = () => fetchMock.mock.calls.filter(([u]) => u.endsWith('/api/setup/initialize')).length;
    expect(initCalls()).toBe(1);
    await act(async () => {
      resolveInit(new Response(JSON.stringify({ success: true }), { status: 200 }));
    });
    expect(await screen.findByRole('heading', { name: 'Setup Complete!' })).toBeTruthy();
    expect(initCalls()).toBe(1);
  });

  it('cancels the pending /login redirect when unmounted', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container, unmount } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    fireEvent.change(container.querySelector('#name')!, { target: { value: 'Admin' } });
    fireEvent.change(container.querySelector('#email')!, { target: { value: 'admin@example.com' } });
    fireEvent.change(container.querySelector('#password')!, { target: { value: PASSWORD } });
    fireEvent.change(container.querySelector('#confirmPassword')!, { target: { value: PASSWORD } });
    vi.useFakeTimers();
    const clearSpy = vi.spyOn(window, 'clearTimeout');
    fireEvent.click(screen.getByRole('button', { name: 'Create Admin Account' }));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByRole('heading', { name: 'Setup Complete!' })).toBeTruthy();
    expect(vi.getTimerCount()).toBeGreaterThan(0);
    unmount();
    expect(clearSpy).toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
    clearSpy.mockRestore();
  });

  it('shows "Setup Complete!" and then redirects to /login', async () => {
    mockSetupFetch({ initialized: false, has_users: false });
    const { container } = renderAt('/setup', <Setup />, '/setup');
    await screen.findByLabelText('Full Name');
    fireEvent.change(container.querySelector('#name')!, { target: { value: 'Admin' } });
    fireEvent.change(container.querySelector('#email')!, { target: { value: 'admin@example.com' } });
    fireEvent.change(container.querySelector('#password')!, { target: { value: PASSWORD } });
    fireEvent.change(container.querySelector('#confirmPassword')!, { target: { value: PASSWORD } });
    vi.useFakeTimers();
    fireEvent.click(screen.getByRole('button', { name: 'Create Admin Account' }));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByRole('heading', { name: 'Setup Complete!' })).toBeTruthy();
    expectSplitShell('setup-theme');
    await act(async () => {
      vi.advanceTimersByTime(2100);
    });
    expect(screen.getByTestId('where').textContent).toBe('/login');
  });
});

describe('MfaSetup (/mfa-setup)', () => {
  it('renders in the split shell without the QR drop shadow and keeps scan → verify → backup', async () => {
    const cancelMfa = vi.fn();
    mock.auth = { isAuthenticated: false, challengeToken: 'chal-1', cancelMfa };
    mock.setupMfa.mockResolvedValue({ qr_code_base64: 'AAAA', secret: 'JBSWY3DPEHPK3PXP' });
    mock.verifyMfaSetup.mockResolvedValue({ backup_codes: ['aaaa-1111', 'bbbb-2222'] });

    const { container } = renderAt('/mfa-setup', <MfaSetup />, '/mfa-setup');
    await screen.findByAltText('TOTP QR Code');
    expectSplitShell('mfa-setup-theme');
    expect(screen.getByText('Protect your session.')).toBeTruthy();
    expect(mock.setupMfa).toHaveBeenCalledWith('chal-1');
    const qr = screen.getByTestId('mfa-qr');
    expect(qr.className).toContain('border-border');
    expect(qr.className).toContain('bg-white');
    expectKitClean(container);

    // Step 1 → 2
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    // Step 2: the code input is labelled; six digits auto-submit.
    const code = await screen.findByLabelText('Enter the 6-digit code from your authenticator app.');
    expect(code.getAttribute('aria-invalid')).toBe('false');
    expectKitClean(container);
    await userEvent.type(code, '123456');
    await waitFor(() => expect(mock.verifyMfaSetup).toHaveBeenCalledWith('123456', 'chal-1'));
    // Step 3: backup codes, Done gated on the checkbox.
    expect(await screen.findByText('aaaa-1111')).toBeTruthy();
    const done = screen.getByRole('button', { name: /Done/ });
    expect(done).toHaveProperty('disabled', true);
    expectKitClean(container);
    await userEvent.click(screen.getByRole('checkbox'));
    await userEvent.click(done);
    expect(cancelMfa).toHaveBeenCalled();
    expect((await screen.findByTestId('where')).textContent).toBe('/login');
  });

  it('announces a verify failure and ties it to the code input', async () => {
    mock.auth = { isAuthenticated: true, challengeToken: null, cancelMfa: vi.fn() };
    mock.setupMfa.mockResolvedValue({ qr_code_base64: 'AAAA', secret: 'S' });
    mock.verifyMfaSetup.mockRejectedValue(new Error('Invalid code'));
    renderAt('/mfa-setup', <MfaSetup />, '/mfa-setup');
    await userEvent.click(await screen.findByRole('button', { name: /Continue/ }));
    const code = await screen.findByLabelText('Enter the 6-digit code from your authenticator app.');
    await userEvent.type(code, '000111');
    const alert = await screen.findByRole('alert');
    expect(alert.id).toBe('mfa-setup-error');
    expect(alert.textContent).toContain('Invalid code');
    expect(code.getAttribute('aria-invalid')).toBe('true');
    expect(code.getAttribute('aria-describedby')).toBe('mfa-setup-error');
  });

  it('sanitizes an off-origin return path for voluntary enrolment', async () => {
    mock.auth = { isAuthenticated: true, challengeToken: null, cancelMfa: vi.fn() };
    mock.setupMfa.mockResolvedValue({ qr_code_base64: 'AAAA', secret: 'S' });
    mock.verifyMfaSetup.mockResolvedValue({ backup_codes: ['c1'] });
    renderAt('/mfa-setup', <MfaSetup />, '/mfa-setup', { from: '//evil.example' });
    await userEvent.click(await screen.findByRole('button', { name: /Continue/ }));
    await userEvent.type(await screen.findByPlaceholderText('000000'), '654321');
    await screen.findByText('c1');
    await userEvent.click(screen.getByRole('checkbox'));
    await userEvent.click(screen.getByRole('button', { name: /Done/ }));
    expect((await screen.findByTestId('where')).textContent).toBe('/');
  });
});

describe('AcceptInvite (/invite) split shell', () => {
  it('renders inside AuthSplitShell with clean semantic tokens', async () => {
    mock.previewInvite.mockResolvedValueOnce({
      email: 'invited@example.com',
      name: 'Invited User',
      expires_at: '2026-12-30T12:00:00Z',
    });
    const { container } = renderAt('/invite#token=tok_shell_test', <AcceptInvite />, '/invite');
    await screen.findByDisplayValue('invited@example.com');
    expectSplitShell('invite-theme');
    expect(screen.getByText('Join nano.')).toBeTruthy();
    expectKitClean(container);
  });
});
