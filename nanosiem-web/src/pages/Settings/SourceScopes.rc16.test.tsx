// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  perms: new Set<string>(['source_scopes:view']),
  listRestrictedSources: vi.fn(),
  getSourceTypes: vi.fn(),
  listGroups: vi.fn(),
  listSourceGrants: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  EVERYONE_GROUP_ID: '00000000-0000-0000-0000-000000000001',
  EVERYONE_GROUP_TYPEID: 'group_00000000000000000000000001',
  api: {
    sourceScopes: {
      listRestricted: (...a: unknown[]) => mocks.listRestrictedSources(...a),
      listGrants: (...a: unknown[]) => mocks.listSourceGrants(...a),
    },
    getSourceTypes: (...a: unknown[]) => mocks.getSourceTypes(...a),
    listGroups: (...a: unknown[]) => mocks.listGroups(...a),
  },
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => mocks.perms.has(p) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));

import { SourceScopes } from './SourceScopes';

beforeEach(() => {
  vi.clearAllMocks();
  mocks.perms = new Set(['source_scopes:view']);
  mocks.listRestrictedSources.mockResolvedValue({ restricted: [] });
  mocks.getSourceTypes.mockResolvedValue([]);
  mocks.listGroups.mockResolvedValue({ groups: [], total: 0 });
  mocks.listSourceGrants.mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
});

describe('SourceScopes (P1/P2)', () => {
  it('does not call api.listGroups without groups:view and teaches OCSF metadata.log_source', async () => {
    mocks.listRestrictedSources.mockResolvedValue({
      restricted: [{ source_type: 'hr_audit', notes: 'HR only', created_at: '2026-01-01T00:00:00Z' }],
    });
    mocks.listSourceGrants.mockResolvedValue([
      { group_id: 'g1', group_name: 'HR Sec', source_type: 'hr_audit', created_at: '2026-01-01T00:00:00Z' },
    ]);

    render(
      <MemoryRouter>
        <SourceScopes />
      </MemoryRouter>,
    );

    expect((await screen.findAllByText('hr_audit')).length).toBeGreaterThan(0);
    expect(mocks.listGroups).not.toHaveBeenCalled();
    expect(document.body.textContent).toContain('metadata.log_source');
    expect(document.body.textContent).not.toContain('UDM');
    // Left-rail badge reflects eager-loaded grants (no false "Everyone" badge).
    await waitFor(() => expect(screen.queryByText('Everyone')).toBeNull());
  });

  it('surfaces getSourceTypes failure as an alert warning', async () => {
    mocks.perms = new Set(['source_scopes:view', 'source_scopes:manage']);
    mocks.getSourceTypes.mockRejectedValue(new Error('Schema catalog unavailable'));
    render(
      <MemoryRouter>
        <SourceScopes />
      </MemoryRouter>,
    );
    const status = await screen.findByRole('status');
    expect(status.textContent).toContain('Schema catalog unavailable');
  });

  it('recognizes Everyone grants encoded as a group_ TypeID or raw UUID', async () => {
    for (const everyoneId of [
      'group_00000000000000000000000001',
      '00000000-0000-0000-0000-000000000001',
    ]) {
      cleanup();
      mocks.listRestrictedSources.mockResolvedValue({
        restricted: [{ source_type: 'aws_cloudtrail', description: 'CloudTrail', created_at: '2026-01-01T00:00:00Z' }],
      });
      mocks.listSourceGrants.mockResolvedValue([
        { group_id: everyoneId, group_name: 'Everyone', source_type: 'aws_cloudtrail', created_at: '2026-01-01T00:00:00Z' },
      ]);

      render(
        <MemoryRouter>
          <SourceScopes />
        </MemoryRouter>,
      );

      expect(await screen.findByText('Visible to everyone')).toBeTruthy();
      expect(await screen.findByText('effectively un-restricted')).toBeTruthy();
    }
  });

  it('offers themed SuggestionInput options for un-restricted ingested log sources (NAN-6258)', async () => {
    mocks.perms = new Set(['source_scopes:view', 'source_scopes:manage']);
    mocks.listRestrictedSources.mockResolvedValue({
      restricted: [{ source_type: 'hr_audit', created_at: '2026-01-01T00:00:00Z' }],
    });
    mocks.getSourceTypes.mockResolvedValue([
      ['hr_audit', 12],
      ['aws_cloudtrail', 45],
      ['okta_system', 8],
    ]);

    render(
      <MemoryRouter>
        <SourceScopes />
      </MemoryRouter>,
    );

    const addBtn = await screen.findByTitle('Restrict a source');
    fireEvent.click(addBtn);

    const input = (await screen.findByPlaceholderText('e.g. aws_cloudtrail')) as HTMLInputElement;
    // Clicking the autoFocused input opens the themed suggestion listbox (filtering out already-restricted hr_audit).
    fireEvent.click(input);
    expect(screen.queryByRole('option', { name: 'hr_audit' })).toBeNull();
    const oktaOpt = await screen.findByRole('option', { name: 'okta_system' });
    fireEvent.click(oktaOpt);
    expect(input.value).toBe('okta_system');
  });
});
