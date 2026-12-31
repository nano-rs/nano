// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6301: Public `/invite` page tests.
 * - Extracts token from `#token=...` (and `?token=...` fallback) and immediately
 *   scrubs it from `window.location` via `history.replaceState`.
 * - Previews via `POST /api/auth/invite/preview` (JSON body, never GET query).
 * - Renders crisp error card on missing, invalid, or expired tokens.
 * - Validates password policy in lockstep with `@/lib/password`, supports
 *   independent show/hide toggles, guards against double submit, and navigates
 *   to `/login` with `inviteAccepted` + email prefill on success.
 */
import { StrictMode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { ApiClientError } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  previewInvite: vi.fn(),
  acceptInvite: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: {
    auth: {
      previewInvite: (...a: unknown[]) => mocks.previewInvite(...a),
      acceptInvite: (...a: unknown[]) => mocks.acceptInvite(...a),
    },
  },
}));

import { expectKitClean, expectSplitShell } from '@/components/auth/__tests__/auth-surface-test-utils';
import { AcceptInvite } from './AcceptInvite';

const VALID_PASSWORD = 'Invite-Strong-Pass-99!';

function LoginProbe() {
  const loc = useLocation();
  return (
    <div>
      <div data-testid="where">{loc.pathname}</div>
      <div data-testid="login-state">{JSON.stringify(loc.state ?? null)}</div>
    </div>
  );
}

function renderInvite(initialEntry = '/invite') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <Routes>
        <Route path="/invite" element={<AcceptInvite />} />
        <Route path="/login" element={<LoginProbe />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mocks.previewInvite.mockReset();
  mocks.acceptInvite.mockReset();
  window.history.replaceState(null, '', '/invite');
});

afterEach(() => {
  cleanup();
  window.history.replaceState(null, '', '/');
});

describe('AcceptInvite (/invite)', () => {
  it('extracts #token from hash, immediately scrubs the URL, previews, and activates account -> /login', async () => {
    window.history.replaceState(null, '', '/invite#token=secret_tok_abc');
    mocks.previewInvite.mockResolvedValueOnce({
      email: 'alice@acme.io',
      name: 'Alice Analyst',
      expires_at: '2026-12-30T12:00:00Z',
    });
    mocks.acceptInvite.mockResolvedValueOnce({
      message: 'Account activated. You can now sign in.',
      email: 'alice@acme.io',
    });

    const { container } = renderInvite('/invite#token=secret_tok_abc');

    // Token scrubbed immediately from browser address bar
    await waitFor(() => expect(window.location.hash).toBe(''));
    expect(window.location.pathname).toBe('/invite');
    expect(mocks.previewInvite).toHaveBeenCalledWith('secret_tok_abc');

    const emailInput = (await screen.findByLabelText('Email address')) as HTMLInputElement;
    expect(emailInput.value).toBe('alice@acme.io');
    expect(emailInput.readOnly).toBe(true);

    const nameInput = screen.getByLabelText('Display name') as HTMLInputElement;
    expect(nameInput.value).toBe('Alice Analyst');

    expectSplitShell('invite-theme');
    expectKitClean(container);

    // Weak password disables submit and lists requirements
    const pwInput = container.querySelector('#invite-password') as HTMLInputElement;
    const confirmInput = container.querySelector('#invite-confirm-password') as HTMLInputElement;
    fireEvent.change(pwInput, { target: { value: 'weak' } });
    expect(screen.getByTestId('invite-password-requirements').textContent).toContain('Password requirements:');
    expect(screen.getByRole('button', { name: 'Activate account' })).toHaveProperty('disabled', true);

    // Show/hide password toggles work independently
    expect(pwInput.type).toBe('password');
    await userEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(pwInput.type).toBe('text');
    expect(confirmInput.type).toBe('password');
    await userEvent.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(pwInput.type).toBe('password');

    // Valid password + matching confirm submits once and routes to /login with success state
    fireEvent.change(nameInput, { target: { value: 'Alice A.' } });
    fireEvent.change(pwInput, { target: { value: VALID_PASSWORD } });
    fireEvent.change(confirmInput, { target: { value: 'mismatch' } });
    expect(screen.getByText('Passwords do not match')).toBeTruthy();

    fireEvent.change(confirmInput, { target: { value: VALID_PASSWORD } });
    expect(screen.getByText('Passwords match')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Activate account' }));

    await waitFor(() => expect(mocks.acceptInvite).toHaveBeenCalledTimes(1));
    expect(mocks.acceptInvite).toHaveBeenCalledWith({
      token: 'secret_tok_abc',
      password: VALID_PASSWORD,
      name: 'Alice A.',
    });

    expect((await screen.findByTestId('where')).textContent).toBe('/login');
    expect(JSON.parse(screen.getByTestId('login-state').textContent || '{}')).toEqual({
      inviteAccepted: true,
      email: 'alice@acme.io',
    });
  });

  it('supports ?token= query fallback and immediately scrubs the query string', async () => {
    window.history.replaceState(null, '', '/invite?token=query_tok_xyz');
    mocks.previewInvite.mockResolvedValueOnce({
      email: 'bob@acme.io',
      name: 'Bob',
      expires_at: '2026-12-30T12:00:00Z',
    });

    renderInvite('/invite?token=query_tok_xyz');

    await waitFor(() => expect(window.location.search).toBe(''));
    expect(mocks.previewInvite).toHaveBeenCalledWith('query_tok_xyz');
    expect(await screen.findByDisplayValue('bob@acme.io')).toBeTruthy();
  });

  it('shows crisp error state with link to /login when token is missing', async () => {
    const { container } = renderInvite('/invite');
    expect(mocks.previewInvite).not.toHaveBeenCalled();
    expect(await screen.findByRole('heading', { name: 'Invite link unavailable' })).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('invalid or has expired');
    expect(screen.getByRole('link', { name: 'Back to sign in' }).getAttribute('href')).toBe('/login');
    expectKitClean(container);
  });

  it('shows crisp error state when preview rejects an expired or consumed invite', async () => {
    window.history.replaceState(null, '', '/invite#token=expired_tok');
    mocks.previewInvite.mockRejectedValueOnce(new Error('This invite link is invalid or has expired.'));

    renderInvite('/invite#token=expired_tok');

    expect(await screen.findByRole('heading', { name: 'Invite link unavailable' })).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('invalid or has expired');
    expect(window.location.hash).toBe('');
  });

  it('sends only one accept request on rapid double submit', async () => {
    window.history.replaceState(null, '', '/invite#token=single_flight_tok');
    mocks.previewInvite.mockResolvedValueOnce({
      email: 'carol@acme.io',
      name: 'Carol',
      expires_at: '2026-12-30T12:00:00Z',
    });
    let finishAccept!: (v: unknown) => void;
    mocks.acceptInvite.mockImplementationOnce(
      () => new Promise((resolve) => { finishAccept = resolve; }),
    );

    const { container } = renderInvite('/invite#token=single_flight_tok');
    await screen.findByLabelText('Display name');
    fireEvent.change(container.querySelector('#invite-password')!, { target: { value: VALID_PASSWORD } });
    fireEvent.change(container.querySelector('#invite-confirm-password')!, { target: { value: VALID_PASSWORD } });

    const form = container.querySelector('form')!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    expect(mocks.acceptInvite).toHaveBeenCalledTimes(1);

    await act(async () => {
      finishAccept({ message: 'Account activated. You can now sign in.', email: 'carol@acme.io' });
    });
    expect((await screen.findByTestId('where')).textContent).toBe('/login');
  });

  it('retries transient preview errors (e.g. 503) reusing the in-memory scrubbed token', async () => {
    window.history.replaceState({ idx: 2, key: 'rr-keep' }, '', '/invite#token=retry_tok_503');
    mocks.previewInvite
      .mockRejectedValueOnce(new ApiClientError('Service temporarily unavailable', 'service_unavailable', undefined, 503))
      .mockResolvedValueOnce({
        email: 'dana@acme.io',
        name: 'Dana',
        expires_at: '2026-12-30T12:00:00Z',
      });

    const { container } = renderInvite('/invite#token=retry_tok_503');

    // URL scrubbed immediately, preserving React Router history state
    await waitFor(() => expect(window.location.hash).toBe(''));
    expect(window.history.state).toEqual({ idx: 2, key: 'rr-keep' });

    // Transient 503 renders retryable error state (NOT terminal invalid state)
    expect(await screen.findByRole('heading', { name: 'Could not verify invite link' })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Invite link unavailable' })).toBeNull();
    expectKitClean(container);

    // Clicking "Try again" reuses the scrubbed in-memory token and succeeds
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByDisplayValue('dana@acme.io')).toBeTruthy();
    expect(mocks.previewInvite).toHaveBeenCalledTimes(2);
    expect(mocks.previewInvite).toHaveBeenNthCalledWith(1, 'retry_tok_503');
    expect(mocks.previewInvite).toHaveBeenNthCalledWith(2, 'retry_tok_503');
  });

  it('preserves the scrubbed invite token and history.state under React.StrictMode double-mount', async () => {
    window.history.replaceState({ idx: 7, key: 'strict-key' }, '', '/invite#token=strict_mode_tok');
    mocks.previewInvite.mockResolvedValue({
      email: 'strict@acme.io',
      name: 'Strict User',
      expires_at: '2026-12-30T12:00:00Z',
    });

    render(
      <StrictMode>
        <MemoryRouter initialEntries={['/invite#token=strict_mode_tok']}>
          <Routes>
            <Route path="/invite" element={<AcceptInvite />} />
            <Route path="/login" element={<LoginProbe />} />
          </Routes>
        </MemoryRouter>
      </StrictMode>,
    );

    expect(await screen.findByDisplayValue('strict@acme.io')).toBeTruthy();
    expect(window.location.hash).toBe('');
    expect(window.history.state).toEqual({ idx: 7, key: 'strict-key' });
    expect(mocks.previewInvite).toHaveBeenCalledWith('strict_mode_tok');
  });
});
