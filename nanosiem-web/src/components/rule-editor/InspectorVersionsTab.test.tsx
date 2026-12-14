// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { RuleVersionResponse } from '@/lib/api/types';

const mock = vi.hoisted(() => ({
  versions: [] as RuleVersionResponse[],
  loading: false,
  refetch: vi.fn(),
  revert: vi.fn(),
  reverting: false,
  toastSuccess: vi.fn(),
  toastInfo: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock('@/hooks/use-api', () => ({
  useRuleVersions: () => ({
    data: mock.versions,
    loading: mock.loading,
    refetch: mock.refetch,
  }),
  useRevertRuleVersion: () => ({
    mutate: mock.revert,
    loading: mock.reverting,
  }),
}));

vi.mock('sonner', () => ({
  toast: {
    success: (...args: unknown[]) => mock.toastSuccess(...args),
    info: (...args: unknown[]) => mock.toastInfo(...args),
    error: (...args: unknown[]) => mock.toastError(...args),
  },
}));

import { InspectorVersionsTab } from './InspectorVersionsTab';

function makeVersion(
  overrides: Partial<RuleVersionResponse> & Pick<RuleVersionResponse, 'id' | 'version_number' | 'query'>,
): RuleVersionResponse {
  return {
    rule_id: 'rule_123',
    name: 'suspicious_powershell',
    severity: 'high',
    enabled: true,
    is_active: false,
    created_at: new Date(Date.now() - 60_000).toISOString(),
    change_reason: 'manual_edit',
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mock.versions = [];
  mock.loading = false;
  mock.reverting = false;
  mock.revert.mockResolvedValue({});
});

afterEach(cleanup);

describe('InspectorVersionsTab', () => {
  it('diffs CURRENT version against its predecessor (v2 -> v3) so edits are visible', () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="powershell.exe"',
      change_reason: 'initial_creation',
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=1007 process.name="powershell.exe" | where count > 1',
      change_reason: 'manual_edit',
    });
    const v3 = makeVersion({
      id: 3,
      version_number: 3,
      query: 'class_uid=1007 process.name="powershell.exe" | where count > 5',
      change_reason: 'Auto-tuning applied: raise threshold',
      is_active: true,
    });
    mock.versions = [v3, v2, v1];

    render(<InspectorVersionsTab ruleId="rule_123" currentQuery={v3.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v3'));

    expect(screen.getByTestId('version-diff-label').textContent).toBe('v2 → v3');
    const diffEl = screen.getByTestId('version-diff-view');
    expect(diffEl.textContent).toContain('| where count > 1');
    expect(diffEl.textContent).toContain('| where count > 5');
    // v3 equals currentQuery, so no comparison toggle or revert button is needed.
    expect(screen.queryByRole('group', { name: 'Diff comparison mode' })).toBeNull();
    expect(screen.queryByRole('button', { name: /Revert to v3/i })).toBeNull();
  });

  it('defaults older versions to vs prev and toggles cleanly to vs current', () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=3002 status_id=2',
      change_reason: 'initial_creation',
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=3002 status_id=2 user.name!="svc_health"',
      change_reason: 'manual_edit',
    });
    const v3 = makeVersion({
      id: 3,
      version_number: 3,
      query: 'class_uid=3002 status_id=2 user.name!="svc_health" | stats count by src_endpoint.ip',
      change_reason: 'Auto-tuning applied',
      is_active: true,
    });
    mock.versions = [v3, v2, v1];

    render(<InspectorVersionsTab ruleId="rule_123" currentQuery={v3.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v2'));

    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 → v2');
    const vsPrev = screen.getByRole('button', { name: 'vs prev' });
    const vsCurrent = screen.getByRole('button', { name: 'vs current' });
    expect(vsPrev.getAttribute('aria-pressed')).toBe('true');
    expect(vsCurrent.getAttribute('aria-pressed')).toBe('false');

    fireEvent.click(vsCurrent);
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v2 vs current');
    expect(vsCurrent.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('version-diff-view').textContent).toContain(
      '| stats count by src_endpoint.ip',
    );

    // Selecting another version resets the toggle back to vs prev.
    fireEvent.click(screen.getByTestId('rule-version-v3'));
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v2 → v3');
  });

  it('renders an active initial v1 cleanly as Initial snapshot with no misleading diff header', () => {
    const v1 = makeVersion({
      id: 10,
      version_number: 1,
      query: 'class_uid=4003 query.hostname="evil.example"',
      change_reason: 'initial_creation',
      is_active: true,
    });
    mock.versions = [v1];

    render(<InspectorVersionsTab ruleId="rule_123" currentQuery={v1.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v1'));

    const snapshot = screen.getByTestId('version-initial-snapshot');
    expect(snapshot.textContent).toContain('Initial snapshot');
    expect(snapshot.textContent).toContain('class_uid=4003 query.hostname="evil.example"');
    expect(snapshot.textContent).not.toContain('Removed');
    expect(snapshot.textContent).not.toContain('Added');
    expect(snapshot.textContent).not.toContain('selected vs current');
    expect(screen.queryByTestId('version-diff-view')).toBeNull();
  });

  it('renders non-active v1 that differs from currentQuery as v1 vs current with revert action', async () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="cmd.exe"',
      change_reason: 'initial_creation',
      is_active: false,
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=1007 process.name="cmd.exe" actor.user.name!="SYSTEM"',
      change_reason: 'Auto-tuning applied',
      is_active: true,
    });
    mock.versions = [v2, v1];
    const onReverted = vi.fn();

    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        currentQuery={v2.query}
        onReverted={onReverted}
      />,
    );
    fireEvent.click(screen.getByTestId('rule-version-v1'));

    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 vs current');
    expect(screen.queryByRole('group', { name: 'Diff comparison mode' })).toBeNull();
    expect(screen.getByTestId('version-diff-view').textContent).toContain('actor.user.name!="SYSTEM"');

    // Revert flow remains intact.
    fireEvent.click(screen.getByRole('button', { name: 'Revert to v1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Revert rule' }));

    await waitFor(() =>
      expect(mock.revert).toHaveBeenCalledWith({ ruleId: 'rule_123', versionId: 1 }),
    );
    expect(mock.refetch).toHaveBeenCalledTimes(1);
    expect(onReverted).toHaveBeenCalledTimes(1);
    expect(mock.toastSuccess).toHaveBeenCalledWith('Reverted to v1');
  });

  it('renders non-active v1 equal to currentQuery as Initial snapshot without empty diff chrome', () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="cmd.exe"',
      change_reason: 'initial_creation',
      is_active: false,
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=1007 process.name="cmd.exe"',
      change_reason: 'AI tuning triage hints approved',
      is_active: true,
    });
    mock.versions = [v2, v1];

    render(<InspectorVersionsTab ruleId="rule_123" currentQuery={v2.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v1'));

    expect(screen.getByTestId('version-initial-snapshot').textContent).toContain('Initial snapshot');
    expect(screen.getByRole('button', { name: 'Revert to v1' })).toBeTruthy();

    // Clicking v2 (hints update with identical query) clarifies no query changes occurred.
    fireEvent.click(screen.getByTestId('rule-version-v2'));
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 → v2');
    expect(screen.getByTestId('version-diff-view').textContent).toContain('No query changes');
  });

  it('focuses an externally requested version id and notifies caller', () => {
    const v1 = makeVersion({ id: 101, version_number: 1, query: 'class_uid=3002' });
    const v2 = makeVersion({
      id: 102,
      version_number: 2,
      query: 'class_uid=3002 status_id=2',
      is_active: true,
    });
    mock.versions = [v2, v1];
    const onFocusConsumed = vi.fn();

    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        currentQuery={v2.query}
        focusVersionId={102}
        onFocusConsumed={onFocusConsumed}
      />,
    );

    expect(onFocusConsumed).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 → v2');
  });

  it('shows v1 vs current diff when active v1 has unsaved editor edits', () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="powershell.exe"',
      change_reason: 'initial_creation',
      is_active: true,
    });
    mock.versions = [v1];

    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        currentQuery='class_uid=1007 process.name="powershell.exe" actor.user.name!="svc"'
      />,
    );
    fireEvent.click(screen.getByTestId('rule-version-v1'));

    expect(screen.queryByTestId('version-initial-snapshot')).toBeNull();
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 vs current');
    expect(screen.getByTestId('version-diff-view').textContent).toContain('actor.user.name!="svc"');
  });

  it('shows an informative toast when revert returns changed: false (hints/pause-only no-op)', async () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="cmd.exe"',
      change_reason: 'initial_creation',
      is_active: false,
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=1007 process.name="cmd.exe"',
      change_reason: 'AI tuning triage hints approved',
      is_active: true,
    });
    mock.versions = [v2, v1];
    mock.revert.mockResolvedValue({ success: true, changed: false, new_version_id: 2 });

    render(<InspectorVersionsTab ruleId="rule_123" currentQuery={v2.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v1'));
    fireEvent.click(screen.getByRole('button', { name: 'Revert to v1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Revert rule' }));

    await waitFor(() =>
      expect(mock.revert).toHaveBeenCalledWith({ ruleId: 'rule_123', versionId: 1 }),
    );
    expect(mock.toastSuccess).not.toHaveBeenCalled();
    expect(mock.toastInfo).toHaveBeenCalledWith(
      'Rule query and metadata already match v1 (triage hints and pause state are managed separately).',
    );
  });

  it('sorts versions descending and resets expanded selection when ruleId changes', () => {
    const v1 = makeVersion({ id: 1, version_number: 1, query: 'class_uid=3002' });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=3002 status_id=2',
      is_active: true,
    });
    // Intentionally pass ascending order to verify descending sort.
    mock.versions = [v1, v2];

    const { rerender } = render(<InspectorVersionsTab ruleId="rule_A" currentQuery={v2.query} />);
    fireEvent.click(screen.getByTestId('rule-version-v2'));
    expect(screen.getByTestId('version-diff-label').textContent).toBe('v1 → v2');

    rerender(<InspectorVersionsTab ruleId="rule_B" currentQuery={v2.query} />);
    expect(screen.queryByTestId('version-diff-view')).toBeNull();
  });
});
