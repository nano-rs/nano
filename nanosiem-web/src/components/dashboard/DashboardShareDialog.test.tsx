// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
  permissions: new Set<string>(),
  listGroups: vi.fn(),
  shareDashboard: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuthOptional: () => ({
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/lib/api', () => ({
  api: {
    listGroups: (...args: unknown[]) => mocks.listGroups(...args),
    dashboards: {
      shareDashboard: (...args: unknown[]) => mocks.shareDashboard(...args),
    },
  },
}));

import { DashboardShareDialog } from './DashboardShareDialog';

const GROUPS = [
  { id: 'grp_b', name: 'SOC Tier 2', description: 'Escalations', is_system: false, member_count: 4, roles: [], created_at: '', updated_at: '' },
  { id: 'grp_a', name: 'Detection Eng', description: 'Rules & dashboards', is_system: false, member_count: 3, roles: [], created_at: '', updated_at: '' },
];

beforeEach(() => {
  vi.clearAllMocks();
  mocks.permissions = new Set(['dashboards:view', 'dashboards:edit']);
  mocks.listGroups.mockResolvedValue({ groups: GROUPS, total: GROUPS.length });
  mocks.shareDashboard.mockResolvedValue({
    dashboard: { id: 'dash_1', visibility: 'group', shared_groups: [] },
    users_who_lost_access: [],
  });
});

afterEach(cleanup);

describe('DashboardShareDialog (NAN-6253)', () => {
  it('toggles group selection once when clicking directly on the Checkbox (no duplicate IDs)', async () => {
    mocks.permissions.add('groups:view');
    const onShare = vi.fn();

    render(
      <DashboardShareDialog
        open
        onOpenChange={vi.fn()}
        dashboardId="dash_1"
        dashboardName="SOC Overview"
        currentVisibility="private"
        currentSharedGroups={[]}
        isOwner
        onShare={onShare}
      />,
    );

    await waitFor(() => expect(mocks.listGroups).toHaveBeenCalledTimes(1));

    // Switch to group visibility
    fireEvent.click(screen.getByText('Share with groups'));

    const socCheckbox = await screen.findByRole('checkbox', { name: 'SOC Tier 2' });
    const detCheckbox = screen.getByRole('checkbox', { name: 'Detection Eng' });

    // Click directly on Checkbox — must select ONCE, never appending a duplicate ID
    fireEvent.click(socCheckbox);
    expect(socCheckbox.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByText('1 group selected')).toBeTruthy();

    // Select a second group out of lexicographical order (verifies non-mutating sort in hasChanges)
    fireEvent.click(detCheckbox);
    expect(detCheckbox.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByText('2 groups selected')).toBeTruthy();

    // Clicking the checkbox again cleanly unchecks it
    fireEvent.click(socCheckbox);
    expect(socCheckbox.getAttribute('aria-checked')).toBe('false');
    expect(screen.getByText('1 group selected')).toBeTruthy();

    // Re-check via the row text (not the checkbox) — toggles once
    fireEvent.click(screen.getByText('SOC Tier 2'));
    expect(socCheckbox.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByText('2 groups selected')).toBeTruthy();

    // Save and verify no duplicate group_ids were sent
    fireEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(mocks.shareDashboard).toHaveBeenCalledTimes(1));
    expect(mocks.shareDashboard).toHaveBeenCalledWith('dash_1', {
      visibility: 'group',
      group_ids: ['grp_a', 'grp_b'],
    });
  });

  it('does not call listGroups or show a 403 error banner for a non-admin owner without groups:view', async () => {
    // Typical Editor role: owns dashboard, lacks groups:view
    mocks.permissions = new Set(['dashboards:view', 'dashboards:edit']);
    mocks.shareDashboard.mockResolvedValue({
      dashboard: { id: 'dash_1', visibility: 'public', shared_groups: [] },
      users_who_lost_access: [],
    });

    render(
      <DashboardShareDialog
        open
        onOpenChange={vi.fn()}
        dashboardId="dash_1"
        dashboardName="Editor Dashboard"
        currentVisibility="private"
        currentSharedGroups={[]}
        isOwner
        isAdmin={false}
        onShare={vi.fn()}
      />,
    );

    expect(screen.getByRole('dialog', { name: 'Dashboard Permissions' })).toBeTruthy();
    expect(mocks.listGroups).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();

    // Selecting "Share with groups" informs the owner without calling /api/groups
    fireEvent.click(screen.getByText('Share with groups'));
    expect(screen.getByText('You do not have permission to list groups.')).toBeTruthy();
    expect(mocks.listGroups).not.toHaveBeenCalled();

    // Owner can still change visibility between Private and Public and save
    fireEvent.click(screen.getByText('Public'));
    fireEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() =>
      expect(mocks.shareDashboard).toHaveBeenCalledWith('dash_1', {
        visibility: 'public',
        group_ids: undefined,
      }),
    );
  });

  it('skips loading groups and shows updated view-only copy when neither owner nor admin', () => {
    // Even if user holds groups:view, view-only dialog must not fetch groups
    mocks.permissions = new Set(['dashboards:view', 'groups:view']);

    render(
      <DashboardShareDialog
        open
        onOpenChange={vi.fn()}
        dashboardId="dash_1"
        dashboardName="Shared Dashboard"
        currentVisibility="public"
        currentSharedGroups={[]}
        isOwner={false}
        isAdmin={false}
        onShare={vi.fn()}
      />,
    );

    expect(screen.getByText('View only')).toBeTruthy();
    expect(
      screen.getByText('Only the dashboard owner or an administrator can change permissions.'),
    ).toBeTruthy();
    expect(mocks.listGroups).not.toHaveBeenCalled();
  });

  it('shows read-only currentSharedGroups names for an owner without groups:view', () => {
    mocks.permissions = new Set(['dashboards:view', 'dashboards:edit']);

    render(
      <DashboardShareDialog
        open
        onOpenChange={vi.fn()}
        dashboardId="dash_1"
        dashboardName="Group Shared Dashboard"
        currentVisibility="group"
        currentSharedGroups={[
          { id: 'grp_a', name: 'Detection Eng' },
          { id: 'grp_b', name: 'SOC Tier 2' },
        ]}
        isOwner
        isAdmin={false}
        onShare={vi.fn()}
      />,
    );

    expect(mocks.listGroups).not.toHaveBeenCalled();
    expect(screen.getByText('You do not have permission to list groups.')).toBeTruthy();
    expect(screen.getByText('Currently shared with')).toBeTruthy();
    expect(screen.getByText('Detection Eng')).toBeTruthy();
    expect(screen.getByText('SOC Tier 2')).toBeTruthy();
  });
});
