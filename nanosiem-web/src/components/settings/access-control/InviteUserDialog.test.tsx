// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6301: The one-time invite link sheet stays open while saving, calls
 * `POST /api/users/invite` (never generating a temporary password), displays
 * the copyable invite URL with enclave base path support, and refreshes on close.
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  inviteUser: vi.fn(),
  copyText: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: { inviteUser: (...a: unknown[]) => mocks.inviteUser(...a) },
}));
vi.mock('@/lib/clipboard', () => ({
  copyText: (...a: unknown[]) => mocks.copyText(...a),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));

import { InviteUserDialog } from './InviteUserDialog';
import { buildInviteUrl } from './invite-link';

beforeEach(() => {
  mocks.inviteUser.mockReset();
  mocks.copyText.mockReset();
  mocks.copyText.mockResolvedValue(true);
  mocks.toast.mockReset();
});

afterEach(cleanup);

test('stays open while saving, then shows the one-time invite link until the admin closes it', async () => {
  let finish!: (value: unknown) => void;
  mocks.inviteUser.mockImplementation(
    () => new Promise((resolve) => { finish = resolve; }),
  );
  const onClose = vi.fn();
  const onCreated = vi.fn();
  const groups: never[] = [];
  const { rerender } = render(<InviteUserDialog open groups={groups} onClose={onClose} onCreated={onCreated} />);

  const email = screen.getByPlaceholderText('person@acme.io');
  fireEvent.change(email, { target: { value: 'ana@acme.io' } });
  fireEvent.keyDown(email, { key: 'Enter' });
  expect(mocks.inviteUser).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: 'Create invite link' }));
  await waitFor(() => expect(mocks.inviteUser).toHaveBeenCalledTimes(1));
  expect(mocks.inviteUser.mock.calls[0][0]).toEqual({
    email: 'ana@acme.io',
    name: 'Ana',
    group_ids: [],
  });
  // Never closes mid-save on Escape.
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
  expect(onClose).not.toHaveBeenCalled();

  finish({
    user: {
      id: 'user_01ana',
      email: 'ana@acme.io',
      name: 'Ana',
      status: 'disabled',
      invite_pending: true,
      invite_expired: false,
      invite_expires_at: '2026-12-30T12:00:00Z',
      groups: [],
      created_at: '2026-12-28T12:00:00Z',
      updated_at: '2026-12-28T12:00:00Z',
    },
    groups: [],
    invite_token: 'tok_secret_256bit',
    invite_path: '/invite#token=tok_secret_256bit',
    expires_at: '2026-12-30T12:00:00Z',
  });

  const shown = await screen.findByTestId('invite-link');
  expect(shown.textContent).toBe(`${window.location.origin}/invite#token=tok_secret_256bit`);
  expect(screen.queryByRole('button', { name: 'Create invite link' })).toBeNull();

  // Parent rerendering with a fresh `groups` array reference must NOT wipe the displayed one-time link.
  rerender(<InviteUserDialog open groups={[]} onClose={onClose} onCreated={onCreated} />);
  expect(screen.getByTestId('invite-link').textContent).toBe(
    `${window.location.origin}/invite#token=tok_secret_256bit`,
  );

  fireEvent.submit(shown.closest('form')!);
  fireEvent.click(screen.getByRole('button', { name: 'Copy invite link' }));
  await waitFor(() => expect(mocks.copyText).toHaveBeenCalledWith(shown.textContent));
  expect(mocks.inviteUser).toHaveBeenCalledTimes(1);

  fireEvent.click(screen.getAllByRole('button', { name: 'Close' })[0]);
  await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  expect(onCreated).toHaveBeenCalledTimes(1);
});

test('buildInviteUrl handles root and /t/<slug> enclave base paths without double slashes', () => {
  expect(buildInviteUrl('abc', '/invite#token=abc')).toBe(`${window.location.origin}/invite#token=abc`);
  expect(buildInviteUrl('abc', '/t/acme/invite#token=abc')).toBe(`${window.location.origin}/t/acme/invite#token=abc`);
  expect(buildInviteUrl('abc', '//invite#token=abc')).toBe(`${window.location.origin}/invite#token=abc`);
});
