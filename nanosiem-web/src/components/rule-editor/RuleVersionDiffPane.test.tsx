// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { RuleVersionResponse } from '@/lib/api/types';
import { buildDraftDiffSnapshot } from '@/lib/npl-condition-diff';

const mock = vi.hoisted(() => ({
  revert: vi.fn(),
  reverting: false,
  copyText: vi.fn(),
  toastSuccess: vi.fn(),
  toastInfo: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock('@/hooks/use-api', () => ({
  useRevertRuleVersion: () => ({
    mutate: mock.revert,
    loading: mock.reverting,
  }),
}));

vi.mock('@/lib/clipboard', () => ({
  copyText: (...args: unknown[]) => mock.copyText(...args),
}));

vi.mock('sonner', () => ({
  toast: {
    success: (...args: unknown[]) => mock.toastSuccess(...args),
    info: (...args: unknown[]) => mock.toastInfo(...args),
    error: (...args: unknown[]) => mock.toastError(...args),
  },
}));

import { RuleVersionDiffPane, type CompareTarget, type DiffLayout } from './RuleVersionDiffPane';

function makeVersion(
  overrides: Partial<RuleVersionResponse> & Pick<RuleVersionResponse, 'id' | 'version_number' | 'query'>,
): RuleVersionResponse {
  return {
    rule_id: 'rule_123',
    name: 'nano_threatfox_ioc_hit_on_app_stack',
    description: 'ThreatFox IOC alert',
    severity: 'high',
    enabled: true,
    is_active: false,
    created_at: new Date(Date.now() - 6 * 86_400_000).toISOString(),
    created_by_name: 'nano demo admin',
    change_reason: 'manual_edit',
    metadata_snapshot: {
      author: 'nano.rs',
      mode: 'alerting',
      detection_mode: 'realtime',
      dataset: 'logs',
      folder: 'nano-threat-intel',
      alert_mode: 'grouped',
      mitre_tactics: ['TA0001'],
      mitre_techniques: ['T1071.001'],
      tags: ['threatfox'],
      ai_triage_hints: {
        ignore_when: [],
        suspicious_when: [],
      },
    },
    ...overrides,
  };
}

const V1 = makeVersion({
  id: 1,
  version_number: 1,
  query:
    'enrichments.name="ioc_match" action_id!=2 (metadata.log_source IN ("audit", "gcp_audit") OR (http_response.code>=200 http_response.code<300))',
  created_at: new Date(Date.now() - 23 * 86_400_000).toISOString(),
});

const V2 = makeVersion({
  id: 2,
  version_number: 2,
  query: V1.query,
  metadata_snapshot: {
    ...V1.metadata_snapshot!,
    ai_triage_hints: {
      ignore_when: ['Known scanner IPs with no successful response are likely benign.'],
      suspicious_when: [],
    },
  },
});

const V3 = makeVersion({
  id: 3,
  version_number: 3,
  is_active: true,
  query:
    'enrichments.name="ioc_match" action_id!=2 (metadata.log_source IN ("audit", "gcp_audit", "cf_audit") OR (http_response.code>=200 http_response.code<300 http_request.url.hostname!="get.nano.rs" dst_endpoint.hostname!="get.nano.rs"))',
  created_at: new Date(Date.now() - 5 * 86_400_000).toISOString(),
  metadata_snapshot: V2.metadata_snapshot,
});

beforeEach(() => {
  vi.clearAllMocks();
  mock.reverting = false;
  mock.revert.mockResolvedValue({ success: true, changed: true, new_version_id: 4 });
  mock.copyText.mockResolvedValue(true);
});

afterEach(cleanup);

describe('RuleVersionDiffPane (NAN-6288)', () => {
  it('renders side-by-side condition diff with older version left, current right, signs, and summary', () => {
    const onClose = vi.fn();
    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        ruleMode="alerting"
        queryStartLine={17}
        settingsLineRange={[1, 15]}
        onClose={onClose}
      />,
    );

    expect(screen.getByTestId('diff-header-title').textContent).toBe('v2 and current');
    expect(screen.getByTestId('diff-header-summary').textContent).toBe(
      '1 condition changed, 2 added',
    );
    expect(screen.getByTestId('diff-column-headers').textContent).toContain('v2,');
    expect(screen.getByTestId('diff-column-headers').textContent).toContain('v3, current,');
    expect(screen.getByTestId('diff-compare-select')).toBeTruthy();

    const querySection = screen.getByTestId('diff-section-query');
    expect(querySection.textContent).toContain('Line 17, shown one condition per line');
    expect(querySection.textContent).toContain(', "cf_audit"');
    expect(querySection.textContent).toContain('http_request.url.hostname!="get.nano.rs"');

    // Screen reader labels present
    expect(screen.getAllByText('Changed:').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Added:').length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByTestId('diff-back-to-editor'));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('switches to inline layout with struck-through old value and supports Copy clause', async () => {
    const older = makeVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=1007 process.name="cmd.exe" actor.user.name!="svc"',
    });
    const current = makeVersion({
      id: 2,
      version_number: 2,
      is_active: true,
      query: 'class_uid=1007 process.name="powershell.exe"',
    });

    const onLayoutChange = vi.fn();
    const { rerender } = render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={older}
        currentVersion={current}
        previousVersion={null}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={onLayoutChange}
        canRestore
        onClose={vi.fn()}
      />,
    );

    // No predecessor and not dirty -> compare menu is hidden
    expect(screen.queryByTestId('diff-compare-select')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Inline' }));
    expect(onLayoutChange).toHaveBeenCalledWith('inline');

    rerender(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={older}
        currentVersion={current}
        previousVersion={null}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="inline"
        onLayoutChange={onLayoutChange}
        canRestore
        onClose={vi.fn()}
      />,
    );

    expect(screen.queryByTestId('diff-column-headers')).toBeNull();
    const struck = screen.getByText('"cmd.exe"');
    expect(struck.className).toContain('line-through');

    // Copy clause on removed condition uses plain-HTTP-safe copyText helper
    const copyBtn = screen.getByRole('button', {
      name: 'Copy clause: actor.user.name!="svc"',
    });
    fireEvent.click(copyBtn);
    await waitFor(() => expect(mock.copyText).toHaveBeenCalledWith('actor.user.name!="svc"'));
    expect(mock.toastSuccess).toHaveBeenCalledWith('Clause copied');
  });

  it('orders changed sections first when comparing v2 with v1 (triage hint added)', () => {
    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        dirty={false}
        compareTarget="prev"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={vi.fn()}
      />,
    );

    expect(screen.getByTestId('diff-header-title').textContent).toBe('v1 and v2');
    expect(screen.getByTestId('diff-header-summary').textContent).toBe('1 triage hint added');

    const sections = screen
      .getByTestId('rule-version-diff-pane')
      .querySelectorAll('section[data-testid^="diff-section-"]');
    expect(Array.from(sections).map((s) => s.getAttribute('data-testid'))).toEqual([
      'diff-section-triage_hints',
      'diff-section-query',
      'diff-section-settings',
    ]);
  });

  it('shows fallback notice and wrapped word diff when a query fails to parse', () => {
    const broken = makeVersion({ id: 1, version_number: 1, query: 'class_uid=3002 (status_id=2' });
    const current = makeVersion({
      id: 2,
      version_number: 2,
      is_active: true,
      query: 'class_uid=3002 status_id=1',
    });

    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={broken}
        currentVersion={current}
        previousVersion={null}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={vi.fn()}
      />,
    );

    expect(screen.getByTestId('diff-parse-fallback-notice').textContent).toContain(
      'Could not parse one of the queries',
    );
    expect(screen.getByTestId('diff-section-query').textContent).toContain('status_id=1');
  });

  it('hides Restore when !canRestore, warns about live mode & unsaved edits, and restores on confirm', async () => {
    const onClose = vi.fn();
    const onRestored = vi.fn();
    const draft = buildDraftDiffSnapshot({
      query: 'class_uid=3002 status_id=99',
      metadata: { title: 'nano_threatfox_ioc_hit_on_app_stack', severity: 'high', mode: 'alerting' },
      triageHints: { ignore_when: [], suspicious_when: [] },
    });

    const { rerender } = render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        draftSnapshot={draft}
        dirty
        compareTarget={'current' as CompareTarget}
        onCompareTargetChange={vi.fn()}
        layout={'split' as DiffLayout}
        onLayoutChange={vi.fn()}
        canRestore={false}
        ruleMode="alerting"
        onClose={onClose}
        onRestored={onRestored}
      />,
    );

    expect(screen.queryByTestId('diff-restore-button')).toBeNull();

    rerender(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        draftSnapshot={draft}
        dirty
        compareTarget="draft"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        ruleMode="alerting"
        onClose={onClose}
        onRestored={onRestored}
      />,
    );

    expect(screen.getByTestId('diff-header-title').textContent).toBe('v2 and unsaved draft');

    fireEvent.click(screen.getByTestId('diff-restore-button'));
    expect(screen.getByText('Restore v2?')).toBeTruthy();
    expect(
      screen.getByText(
        /restoring only the query, title, description, and severity from v2.*Triage hints, mode, and other YAML settings stay as currently configured\./,
      ),
    ).toBeTruthy();
    expect(screen.getByText(/This rule is currently alerting\./)).toBeTruthy();
    expect(screen.getByText(/Your unsaved edits in the editor will be discarded\./)).toBeTruthy();

    // Confirm restore in dialog
    const confirmButtons = screen.getAllByRole('button', { name: 'Restore v2' });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() =>
      expect(mock.revert).toHaveBeenCalledWith({ ruleId: 'rule_123', versionId: 2 }),
    );
    await waitFor(() => expect(onRestored).toHaveBeenCalledTimes(1));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(mock.toastSuccess).toHaveBeenCalledWith('Restored v2');
  });

  it('shows accurate no-op toast when backend reports changed: false and awaits async onRestored before closing', async () => {
    mock.revert.mockResolvedValueOnce({ success: true, changed: false });
    let resolveRefresh!: () => void;
    const onRestored = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveRefresh = resolve;
        }),
    );
    const onClose = vi.fn();

    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={onClose}
        onRestored={onRestored}
      />,
    );

    fireEvent.click(screen.getByTestId('diff-restore-button'));
    const confirmButtons = screen.getAllByRole('button', { name: 'Restore v2' });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() => expect(onRestored).toHaveBeenCalledTimes(1));
    // Must not close before refresh settles (avoids flashing stale edits)
    expect(onClose).not.toHaveBeenCalled();
    expect(mock.toastInfo).toHaveBeenCalledWith(
      'Query, title, description, and severity already match v2. Triage hints, mode, and other YAML settings stay as currently configured.',
    );

    resolveRefresh();
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  });

  it('keeps comparison open when onRestored returns false or fails transiently', async () => {
    const onClose = vi.fn();
    const onRestored = vi.fn().mockRejectedValueOnce(new Error('network blip'));

    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={V2}
        currentVersion={V3}
        previousVersion={V1}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={onClose}
        onRestored={onRestored}
      />,
    );

    fireEvent.click(screen.getByTestId('diff-restore-button'));
    const confirmButtons = screen.getAllByRole('button', { name: 'Restore v2' });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() => expect(mock.toastError).toHaveBeenCalled());
    expect(mock.toastError.mock.calls[0][0]).toContain('could not refresh the rule');
    expect(onClose).not.toHaveBeenCalled();
  });

  it('uses isCurrent consistently for legacy current rows without is_active: true', () => {
    const legacyCurrent = makeVersion({
      id: 3,
      version_number: 3,
      is_active: false, // legacy row missing is_active flag
      query: 'class_uid=3002 status_id=2',
    });
    const draft = buildDraftDiffSnapshot({
      query: 'class_uid=3002 status_id=99',
      metadata: { title: 'nano_threatfox_ioc_hit_on_app_stack', severity: 'high', mode: 'alerting' },
      triageHints: { ignore_when: [], suspicious_when: [] },
    });

    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={legacyCurrent}
        isCurrent
        currentVersion={legacyCurrent}
        previousVersion={V2}
        draftSnapshot={draft}
        dirty
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={vi.fn()}
      />,
    );

    // Must NOT expose Restore on the current version or self-diff "v3 and current"
    expect(screen.queryByTestId('diff-restore-button')).toBeNull();
    expect(screen.getByTestId('diff-header-title').textContent).toBe('v3 and unsaved draft');
    expect(screen.getByTestId('diff-column-headers').textContent).toContain('v3, current,');
  });

  it('floats CopyClauseButton and truncates aria-label for very long clauses', async () => {
    const longClause = `process.cmd_line="${'x'.repeat(140)}"`;
    const older = makeVersion({ id: 1, version_number: 1, query: `class_uid=1007 ${longClause}` });
    const current = makeVersion({ id: 2, version_number: 2, is_active: true, query: 'class_uid=1007' });

    render(
      <RuleVersionDiffPane
        ruleId="rule_123"
        selectedVersion={older}
        currentVersion={current}
        previousVersion={null}
        dirty={false}
        compareTarget="current"
        onCompareTargetChange={vi.fn()}
        layout="split"
        onLayoutChange={vi.fn()}
        canRestore
        onClose={vi.fn()}
      />,
    );

    const copyBtn = screen.getByRole('button', { name: /^Copy clause:/ });
    const label = copyBtn.getAttribute('aria-label') ?? '';
    expect(label.length).toBeLessThanOrEqual('Copy clause: '.length + 80);
    expect(label.endsWith('…')).toBe(true);
    expect(copyBtn.className).toContain('absolute');

    fireEvent.click(copyBtn);
    await waitFor(() => expect(mock.copyText).toHaveBeenCalledWith(longClause));
  });
});
