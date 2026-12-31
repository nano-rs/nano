// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-5707: no Disable / Delete on your own account (the server refuses both
 * with `cannot_modify_self`).
 * NAN-5708: each drawer action is gated on the permission its endpoint
 * checks: Edit / Unlock / Disable / Enable on `users:edit`, Delete on
 * `users:delete`, Generate new invite link on `users:create`.
 * NAN-6301: pending-invite and invite-expired status rendering, suppressed
 * Enable while invite is pending, and 1-click invite link regeneration.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { UserDetail } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  regenerateUserInvite: vi.fn(),
  copyText: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true, user: null }) }));
vi.mock('@/hooks/use-tier', () => ({ useTierContext: () => ({}) }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/lib/clipboard', () => ({ copyText: (...a: unknown[]) => mocks.copyText(...a) }));
vi.mock('@/lib/api', () => ({
  api: {
    regenerateUserInvite: (...a: unknown[]) => mocks.regenerateUserInvite(...a),
  },
}));

import { UserDrawer } from './UsersView';
import { userDrawerActions } from './user-drawer-actions';

beforeEach(() => {
  mocks.regenerateUserInvite.mockReset();
  mocks.copyText.mockReset();
  mocks.copyText.mockResolvedValue(true);
  mocks.toast.mockReset();
});

afterEach(cleanup);

function user(overrides: Partial<UserDetail> = {}): UserDetail {
  return {
    id: 'user_01other',
    email: 'other@example.com',
    name: 'Other User',
    status: 'active',
    groups: [],
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
    ...overrides,
  };
}

const noop = () => {};

function drawer(
  target: UserDetail,
  opts: {
    me?: string;
    canCreate?: boolean;
    canEdit?: boolean;
    canDelete?: boolean;
    onInviteRegenerated?: () => void;
  } = {},
) {
  render(
    <UserDrawer
      user={target}
      currentUserId={opts.me ?? 'user_01me'}
      canCreate={opts.canCreate ?? false}
      canEdit={opts.canEdit ?? true}
      canDelete={opts.canDelete ?? true}
      onClose={noop}
      onEdit={noop}
      onDisable={noop}
      onEnable={noop}
      onUnlock={noop}
      onDelete={noop}
      onInviteRegenerated={opts.onInviteRegenerated}
    />,
  );
  return (name: string) => screen.queryByRole('button', { name });
}

describe('user drawer actions (NAN-5707 / NAN-5708 / NAN-6301)', () => {
  it('an admin on another active user gets Edit, Disable and Delete', () => {
    const btn = drawer(user());
    expect(btn('Edit')).toBeTruthy();
    expect(btn('Disable')).toBeTruthy();
    expect(btn('Delete')).toBeTruthy();
  });

  it('your own account offers no Disable or Delete', () => {
    const btn = drawer(user({ id: 'user_01me' }), { me: 'user_01me' });
    expect(btn('Edit')).toBeTruthy();
    expect(btn('Disable')).toBeNull();
    expect(btn('Delete')).toBeNull();
  });

  it('a users:view-only viewer sees no action buttons', () => {
    for (const status of ['active', 'locked', 'disabled'] as const) {
      const btn = drawer(user({ status }), { canEdit: false, canDelete: false });
      for (const name of ['Edit', 'Disable', 'Enable', 'Unlock', 'Delete', 'Generate new invite link']) {
        expect(btn(name), `${name} on ${status}`).toBeNull();
      }
      cleanup();
    }
  });

  it('users:edit without users:delete hides only Delete', () => {
    const btn = drawer(user(), { canDelete: false });
    expect(btn('Edit')).toBeTruthy();
    expect(btn('Disable')).toBeTruthy();
    expect(btn('Delete')).toBeNull();
  });

  it('users:delete without users:edit offers only Delete', () => {
    const btn = drawer(user(), { canEdit: false });
    expect(btn('Edit')).toBeNull();
    expect(btn('Disable')).toBeNull();
    expect(btn('Delete')).toBeTruthy();
  });

  it('maps status to Unlock / Enable under users:edit and suppresses Enable on pending invites', () => {
    const base = { isSelf: false, canEdit: true, canDelete: true };
    expect(userDrawerActions({ ...base, status: 'locked' })).toMatchObject({ unlock: true, disable: false, enable: false });
    expect(userDrawerActions({ ...base, status: 'disabled' })).toMatchObject({ enable: true, disable: false, unlock: false });
    // Enabling yourself is not a lockout (and a disabled user has no session).
    expect(userDrawerActions({ ...base, isSelf: true, status: 'disabled' }).enable).toBe(true);
    // Pending invite: Enable is suppressed; regenerateInvite follows users:create.
    expect(
      userDrawerActions({ ...base, status: 'disabled', invitePending: true, canCreate: true }),
    ).toMatchObject({ enable: false, regenerateInvite: true });
    expect(
      userDrawerActions({ ...base, status: 'disabled', invitePending: true, canCreate: false }),
    ).toMatchObject({ enable: false, regenerateInvite: false });
  });

  it('shows Pending invite status, suppresses Enable, and regenerates one-time link inline when users:create is held', async () => {
    const onRegenerated = vi.fn();
    mocks.regenerateUserInvite.mockResolvedValueOnce({
      user: user({
        status: 'disabled',
        invite_pending: true,
        invite_expired: false,
        invite_expires_at: '2026-12-30T12:00:00Z',
      }),
      groups: [],
      invite_token: 'rotated_tok_123',
      invite_path: '/invite#token=rotated_tok_123',
      expires_at: '2026-12-30T12:00:00Z',
    });

    const btn = drawer(
      user({
        status: 'disabled',
        invite_pending: true,
        invite_expired: false,
        invite_expires_at: '2026-12-29T12:00:00Z',
      }),
      { canCreate: true, onInviteRegenerated: onRegenerated },
    );
    expect(screen.getByText('Pending invite')).toBeTruthy();
    expect(btn('Enable')).toBeNull();
    expect(btn('Generate new invite link')).toBeTruthy();

    fireEvent.click(btn('Generate new invite link')!);
    const link = await screen.findByTestId('regenerated-invite-link');
    expect(link.textContent).toBe(`${window.location.origin}/invite#token=rotated_tok_123`);
    expect(mocks.regenerateUserInvite).toHaveBeenCalledWith('user_01other');
    expect(onRegenerated).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Copy invite link' }));
    await waitFor(() => expect(mocks.copyText).toHaveBeenCalledWith(link.textContent));
  });

  it('shows Invite expired status and prominent regenerate prompt when invite has expired', () => {
    const btn = drawer(
      user({
        status: 'disabled',
        invite_pending: true,
        invite_expired: true,
        invite_expires_at: '2026-12-20T00:00:00Z',
      }),
      { canCreate: true },
    );
    expect(screen.getByText('Invite expired')).toBeTruthy();
    expect(screen.getByText(/This invite link has expired/i)).toBeTruthy();
    expect(btn('Generate new invite link')).toBeTruthy();
    expect(btn('Enable')).toBeNull();
  });

  it('hides Generate new invite link when caller lacks users:create', () => {
    const btn = drawer(
      user({
        status: 'disabled',
        invite_pending: true,
        invite_expired: true,
        invite_expires_at: '2026-12-20T00:00:00Z',
      }),
      { canCreate: false, canEdit: true, canDelete: true },
    );
    expect(screen.getByText('Invite expired')).toBeTruthy();
    expect(btn('Generate new invite link')).toBeNull();
  });

  it('never treats a missing current user id as self', () => {
    const btn = drawer(user({ id: '' }), { me: '' });
    expect(btn('Disable')).toBeTruthy();
  });
});
