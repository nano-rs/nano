// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchAllPaginated, fetchAllSessions, fetchAllUsers } from './pagination';
import { deviceFromUA } from './SessionsView';

const mocks = vi.hoisted(() => ({
  perms: new Set<string>(['users:view']),
  listUsers: vi.fn(),
  listGroups: vi.fn(),
  listRoles: vi.fn(),
  listAllSessions: vi.fn(),
  revokeSession: vi.fn(),
  getMfaStatus: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    listUsers: (...a: unknown[]) => mocks.listUsers(...a),
    listGroups: (...a: unknown[]) => mocks.listGroups(...a),
    listRoles: (...a: unknown[]) => mocks.listRoles(...a),
    listAllSessions: (...a: unknown[]) => mocks.listAllSessions(...a),
    terminateSession: (...a: unknown[]) => mocks.revokeSession(...a),
    scim: {
      groupSources: vi.fn().mockResolvedValue([]),
    },
    auth: {
      getMfaStatus: (...a: unknown[]) => mocks.getMfaStatus(...a),
    },
  },
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.perms.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mocks.perms.has(p)),
    user: { id: 'user_self', username: 'admin' },
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { sso: true } }),
  useCapabilitiesOptional: () => ({ capabilities: { sso: true } }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));

import { AccessSubnav } from './AccessSubnav';
import { GroupsView } from './GroupsView';
import { SessionsView } from './SessionsView';
import { MfaEnforcementPanel } from './MfaEnforcementPanel';

beforeEach(() => {
  vi.clearAllMocks();
  mocks.perms = new Set(['users:view']);
  mocks.listUsers.mockResolvedValue({ users: [], total: 0 });
  mocks.listGroups.mockResolvedValue({ groups: [], total: 0 });
  mocks.listRoles.mockResolvedValue({ roles: [] });
  mocks.listAllSessions.mockResolvedValue({ sessions: [], total: 0 });
  mocks.revokeSession.mockResolvedValue({});
  mocks.getMfaStatus.mockResolvedValue({ enabled: false, grace_period_days: 7, enforced_at: null, backup_codes_remaining: 0 });
});

afterEach(() => {
  cleanup();
});

describe('Access Control RBAC & Pagination (P1/P2)', () => {
  it('gates Sessions tab on sessions:admin instead of users:view', () => {
    mocks.perms = new Set(['users:view']);
    render(
      <MemoryRouter>
        <AccessSubnav activeTab="users" />
      </MemoryRouter>,
    );
    expect(screen.queryByText('Sessions')).toBeNull();

    cleanup();
    mocks.perms = new Set(['sessions:admin']);
    render(
      <MemoryRouter>
        <AccessSubnav activeTab="sessions" />
      </MemoryRouter>,
    );
    expect(screen.getByText('Sessions')).toBeTruthy();
  });

  it('GroupsView skips api.listRoles when user only holds groups:view', async () => {
    mocks.perms = new Set(['groups:view']);
    mocks.listGroups.mockResolvedValue({
      groups: [{ id: 'grp_1', name: 'SOC', description: 'Analysts', member_count: 2, roles: [], created_at: '2026-01-01T00:00:00Z' }],
      total: 1,
    });
    render(
      <MemoryRouter>
        <GroupsView />
      </MemoryRouter>,
    );
    expect((await screen.findAllByText('SOC')).length).toBeGreaterThan(0);
    expect(mocks.listRoles).not.toHaveBeenCalled();
  });

  it('fetchAllPaginated fetches all pages when total exceeds a single page (>50 users/sessions)', async () => {
    const allItems = Array.from({ length: 125 }, (_, i) => ({ id: `id_${i + 1}` }));
    const fetchPage = vi.fn(async ({ limit, offset }: { limit: number; offset: number }) => ({
      items: allItems.slice(offset, offset + limit),
      total: allItems.length,
    }));
    const result = await fetchAllPaginated(fetchPage);
    expect(result.items).toHaveLength(125);
    expect(result.total).toBe(125);
    expect(result.truncated).toBe(false);
    expect(fetchPage).toHaveBeenCalledTimes(2);
    expect(fetchPage).toHaveBeenNthCalledWith(1, { limit: 100, offset: 0 });
    expect(fetchPage).toHaveBeenNthCalledWith(2, { limit: 100, offset: 100 });

    // Smoke-check fetchAllUsers & fetchAllSessions wrappers
    mocks.listUsers
      .mockResolvedValueOnce({ users: Array.from({ length: 100 }, (_, i) => ({ id: `u_${i}` })), total: 110 })
      .mockResolvedValueOnce({ users: Array.from({ length: 10 }, (_, i) => ({ id: `u_${100 + i}` })), total: 110 });
    expect((await fetchAllUsers()).users).toHaveLength(110);

    mocks.listAllSessions
      .mockResolvedValueOnce({ sessions: Array.from({ length: 100 }, (_, i) => ({ id: `s_${i}` })), total: 105 })
      .mockResolvedValueOnce({ sessions: Array.from({ length: 5 }, (_, i) => ({ id: `s_${100 + i}` })), total: 105 });
    expect((await fetchAllSessions()).sessions).toHaveLength(105);
  });

  it('SessionsView skips listUsers without users:view and reports partial revoke failures', async () => {
    mocks.perms = new Set(['sessions:admin', 'users:edit']);
    mocks.listAllSessions.mockResolvedValue({
      sessions: [
        { id: 's1', user_id: 'u1', user_email: 'alice@example.com', ip_address: '1.2.3.4', user_agent: 'Mozilla/5.0 Chrome/120 Edg/120', is_current: false, created_at: '2026-01-01T00:00:00Z', last_used_at: '2026-01-01T00:00:00Z' },
        { id: 's2', user_id: 'u2', user_email: 'bob@example.com', ip_address: '5.6.7.8', user_agent: 'Mozilla/5.0 Chrome/120', is_current: false, created_at: '2026-01-01T00:00:00Z', last_used_at: '2026-01-01T00:00:00Z' },
      ],
      total: 2,
    });
    mocks.revokeSession.mockResolvedValueOnce({}).mockRejectedValueOnce(new Error('DB lock timeout'));

    render(
      <MemoryRouter>
        <SessionsView />
      </MemoryRouter>,
    );
    expect((await screen.findAllByTestId('session-row')).length).toBe(2);
    expect(mocks.listUsers).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: /Revoke all/i }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke all' }));

    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Revoked 1 of 2 sessions',
          variant: 'destructive',
          description: expect.stringContaining('DB lock timeout'),
        }),
      ),
    );
  });

  it('classifies Edge user agents before Chrome', () => {
    expect(
      deviceFromUA('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0'),
    ).toBe('Windows · Edge');
    expect(
      deviceFromUA('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36'),
    ).toBe('macOS · Chrome');
  });

  it('MfaEnforcementPanel displays an error state with Retry instead of an infinite spinner', async () => {
    mocks.perms = new Set(['settings:system']);
    mocks.getMfaStatus.mockRejectedValueOnce(new Error('MFA backend unavailable'));
    render(<MfaEnforcementPanel />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('MFA backend unavailable');
    expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
  });
});
