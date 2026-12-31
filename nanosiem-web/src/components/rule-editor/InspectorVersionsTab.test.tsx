// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { RuleVersionResponse } from '@/lib/api/types';

const mock = vi.hoisted(() => ({
  versions: [] as RuleVersionResponse[],
  loading: false,
  error: null as { message: string } | null,
  refetch: vi.fn(),
}));

vi.mock('@/hooks/use-api', () => ({
  useRuleVersions: () => ({
    data: mock.versions,
    loading: mock.loading,
    error: mock.error,
    refetch: mock.refetch,
  }),
}));

import { InspectorVersionsTab } from './InspectorVersionsTab';

function makeVersion(
  overrides: Partial<RuleVersionResponse> & Pick<RuleVersionResponse, 'id' | 'version_number' | 'query'>,
): RuleVersionResponse {
  return {
    rule_id: 'rule_123',
    name: 'nano_threatfox_ioc_hit',
    severity: 'high',
    enabled: true,
    is_active: false,
    created_at: new Date(Date.now() - 5 * 86_400_000).toISOString(),
    created_by_name: 'nano demo admin',
    change_reason: 'manual_edit',
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mock.versions = [];
  mock.loading = false;
  mock.error = null;
});

afterEach(cleanup);

describe('InspectorVersionsTab (NAN-6288 plain version list)', () => {
  it('renders newest-first list with helper text, plain-English reasons, and zero inline diff or Revert buttons', () => {
    const v1 = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007',
      change_reason: 'initial_creation',
      created_by_name: 'nano.rs',
    });
    const v2 = makeVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=1007',
      change_reason: 'AI tuning triage hints approved: scanner filter',
      created_by_name: 'nano demo admin',
    });
    const v3 = makeVersion({
      id: 3,
      version_number: 3,
      query: 'class_uid=1007 action_id!=2',
      change_reason: 'manual_edit',
      created_by_name: 'nano demo admin',
      is_active: true,
    });
    // Pass ascending to verify newest-first sorting
    mock.versions = [v1, v2, v3];

    const onSelectVersion = vi.fn();
    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={mock.versions}
        selectedVersionId={null}
        onSelectVersion={onSelectVersion}
      />,
    );

    expect(screen.getByText('Select a version to compare it with current.')).toBeTruthy();

    const rows = screen.getAllByRole('button');
    expect(rows.map((r) => r.getAttribute('data-testid'))).toEqual([
      'rule-version-v3',
      'rule-version-v2',
      'rule-version-v1',
    ]);

    expect(rows[0].textContent).toContain('v3');
    expect(rows[0].textContent).toContain('Current');
    expect(rows[0].textContent).toContain('Query edited');
    expect(rows[0].textContent).toContain('nano demo admin');
    expect(rows[0].getAttribute('aria-current')).toBe('true');

    expect(rows[1].textContent).toContain('Triage hint approved from AI tuning');
    expect(rows[2].textContent).toContain('Rule created');
    expect(rows[2].textContent).toContain('nano.rs');

    // Selecting v2 emits v2 to parent; zero inline diff or Revert button in the rail.
    fireEvent.click(rows[1]);
    expect(onSelectVersion).toHaveBeenCalledWith(v2);
    expect(screen.queryByTestId('version-diff-view')).toBeNull();
    expect(screen.queryByRole('button', { name: /Revert|Restore/i })).toBeNull();
  });

  it('marks the compared version with "Comparing" and clicking Current returns to editor', () => {
    const v1 = makeVersion({ id: 1, version_number: 1, query: 'class_uid=3002', change_reason: 'initial_creation' });
    const v2 = makeVersion({ id: 2, version_number: 2, query: 'class_uid=3002 status_id=2', is_active: true });

    const onSelectVersion = vi.fn();
    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[v2, v1]}
        selectedVersionId={1}
        onSelectVersion={onSelectVersion}
      />,
    );

    const v1Row = screen.getByTestId('rule-version-v1');
    const v2Row = screen.getByTestId('rule-version-v2');
    expect(v1Row.textContent).toContain('Comparing');
    expect(v1Row.getAttribute('aria-current')).toBe('true');
    expect(v2Row.textContent).toContain('Current');
    expect(v2Row.getAttribute('aria-current')).toBeNull();

    fireEvent.click(v2Row);
    expect(onSelectVersion).toHaveBeenCalledWith(null);
  });

  it('shows Draft (unsaved) when dirty and allows comparing saved Current against draft', () => {
    const v1 = makeVersion({ id: 1, version_number: 1, query: 'class_uid=3002', is_active: true });
    const onSelectVersion = vi.fn();

    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[v1]}
        dirty
        selectedVersionId={null}
        onSelectVersion={onSelectVersion}
      />,
    );

    const draftRow = screen.getByTestId('rule-version-draft');
    expect(draftRow.textContent).toContain('Draft (unsaved)');
    expect(draftRow.getAttribute('aria-current')).toBe('true');

    // Clicking saved v1 while dirty opens v1 vs unsaved draft comparison
    fireEvent.click(screen.getByTestId('rule-version-v1'));
    expect(onSelectVersion).toHaveBeenCalledWith(v1);

    // Clicking Draft returns to editor
    fireEvent.click(draftRow);
    expect(onSelectVersion).toHaveBeenLastCalledWith(null);
  });

  it('shows "No earlier versions to compare." when only one version exists and not dirty', () => {
    const v1 = makeVersion({ id: 1, version_number: 1, query: 'class_uid=3002', is_active: true });
    render(<InspectorVersionsTab ruleId="rule_123" versions={[v1]} />);
    expect(screen.getByTestId('no-earlier-versions').textContent).toBe(
      'No earlier versions to compare.',
    );
  });

  it('renders loading and error states with Retry', () => {
    const onRetry = vi.fn();
    const { rerender } = render(
      <InspectorVersionsTab ruleId="rule_123" versions={[]} loading onRetry={onRetry} />,
    );
    expect(screen.getByText('Loading versions…')).toBeTruthy();

    rerender(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[]}
        loading={false}
        error={{ message: '503 Service Unavailable' }}
        onRetry={onRetry}
      />,
    );
    expect(screen.getByText('Could not load versions')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('supports keyboard ArrowDown/ArrowUp navigation and resolves focusVersionId deep link', () => {
    const v1 = makeVersion({ id: 101, version_number: 1, query: 'class_uid=3002' });
    const v2 = makeVersion({ id: 102, version_number: 2, query: 'class_uid=3002 status_id=2', is_active: true });
    const onSelectVersion = vi.fn();
    const onFocusConsumed = vi.fn();

    render(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[v2, v1]}
        onSelectVersion={onSelectVersion}
        focusVersionId={101}
        onFocusConsumed={onFocusConsumed}
      />,
    );

    expect(onSelectVersion).toHaveBeenCalledWith(v1);
    expect(onFocusConsumed).toHaveBeenCalledTimes(1);

    const v2Row = screen.getByTestId('rule-version-v2');
    const v1Row = screen.getByTestId('rule-version-v1');
    v2Row.focus();
    fireEvent.keyDown(v2Row.closest('ol')!, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(v1Row);
    fireEvent.keyDown(v1Row.closest('ol')!, { key: 'ArrowUp' });
    expect(document.activeElement).toBe(v2Row);
  });

  it('waits while loading and consumes focusVersionId even when the target ID is absent', () => {
    const v1 = makeVersion({ id: 101, version_number: 1, query: 'class_uid=3002', is_active: true });
    const onSelectVersion = vi.fn();
    const onFocusConsumed = vi.fn();

    const { rerender } = render(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[]}
        loading
        onSelectVersion={onSelectVersion}
        focusVersionId={999}
        onFocusConsumed={onFocusConsumed}
      />,
    );

    // Must not consume before versions finish loading
    expect(onFocusConsumed).not.toHaveBeenCalled();

    rerender(
      <InspectorVersionsTab
        ruleId="rule_123"
        versions={[v1]}
        loading={false}
        onSelectVersion={onSelectVersion}
        focusVersionId={999}
        onFocusConsumed={onFocusConsumed}
      />,
    );

    expect(onSelectVersion).not.toHaveBeenCalled();
    expect(onFocusConsumed).toHaveBeenCalledTimes(1);
  });
});
