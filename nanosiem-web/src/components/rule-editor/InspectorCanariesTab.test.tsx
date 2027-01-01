// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useState } from 'react';
import { InspectorCanariesTab, MAX_CANARY_EVENTS } from './InspectorCanariesTab';
import type { CanaryEventFixture, CanaryReplaySummary } from '@/lib/api/types';

afterEach(cleanup);

function ControlledCanariesTab({
  initial = [],
  ruleId = 'rule_01h1234567890abcdefghjkmnp',
  initialQuery = 'process.name="powershell.exe" AND process.cmd_line="*-EncodedCommand*"',
  readOnly = false,
  onTestCanaries,
}: {
  initial?: CanaryEventFixture[];
  ruleId?: string;
  initialQuery?: string;
  readOnly?: boolean;
  onTestCanaries?: (args: {
    ruleId: string;
    query: string;
    canaryEvents: CanaryEventFixture[];
  }) => Promise<CanaryReplaySummary>;
}) {
  const [canaries, setCanaries] = useState<CanaryEventFixture[]>(initial);
  const [query, setQuery] = useState(initialQuery);
  return (
    <div>
      <input
        aria-label="mock-query"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
      <InspectorCanariesTab
        ruleId={ruleId}
        query={query}
        canaries={canaries}
        onChange={setCanaries}
        readOnly={readOnly}
        onTestCanaries={onTestCanaries}
      />
    </div>
  );
}

describe('InspectorCanariesTab', () => {
  it('supports adding, editing, validating, and deleting OCSF 1.10 canary fixtures', () => {
    render(<ControlledCanariesTab />);

    expect(screen.getByTestId('canary-empty-state')).toBeTruthy();
    expect((screen.getByTestId('test-canaries-button') as HTMLButtonElement).disabled).toBe(true);

    // Open add form
    fireEvent.click(screen.getByTestId('add-canary-button'));
    expect(screen.getByTestId('canary-editor-form')).toBeTruthy();

    // Empty name blocks save
    expect((screen.getByTestId('canary-save-button') as HTMLButtonElement).disabled).toBe(true);

    fireEvent.change(screen.getByTestId('canary-name-input'), {
      target: { value: 'Encoded PowerShell cradle' },
    });
    fireEvent.change(screen.getByTestId('canary-description-input'), {
      target: { value: 'Must always alert on encoded command execution' },
    });

    // Invalid JSON rejected inline
    fireEvent.change(screen.getByTestId('canary-json-input'), {
      target: { value: '{broken' },
    });
    expect(screen.getByTestId('canary-form-error').textContent).toMatch(/Invalid JSON/i);
    expect((screen.getByTestId('canary-save-button') as HTMLButtonElement).disabled).toBe(true);

    // Non-object JSON rejected
    fireEvent.change(screen.getByTestId('canary-json-input'), {
      target: { value: '["not-an-object"]' },
    });
    expect(screen.getByTestId('canary-form-error').textContent).toMatch(/JSON object/i);

    // Non-integer class_uid rejected
    fireEvent.change(screen.getByTestId('canary-json-input'), {
      target: { value: '{"class_uid": "1007", "process": {"name": "powershell.exe"}}' },
    });
    expect(screen.getByTestId('canary-form-error').textContent).toMatch(/positive integer/i);

    // Valid OCSF 1.10 JSON succeeds
    fireEvent.change(screen.getByTestId('canary-json-input'), {
      target: {
        value: JSON.stringify({
          class_uid: 1007,
          process: { name: 'powershell.exe', cmd_line: 'powershell.exe -EncodedCommand SQBFAFgA' },
          actor: { user: { name: 'alice' } },
        }),
      },
    });
    expect(screen.queryByTestId('canary-form-error')).toBeNull();
    expect((screen.getByTestId('canary-save-button') as HTMLButtonElement).disabled).toBe(false);

    fireEvent.click(screen.getByTestId('canary-save-button'));
    expect(screen.getByTestId('canary-fixture-item-0').textContent).toContain(
      'Encoded PowerShell cradle',
    );
    expect((screen.getByTestId('test-canaries-button') as HTMLButtonElement).disabled).toBe(false);

    // Edit existing fixture
    fireEvent.click(screen.getByTestId('edit-canary-button-0'));
    fireEvent.change(screen.getByTestId('canary-name-input'), {
      target: { value: 'Encoded PowerShell v2' },
    });
    fireEvent.click(screen.getByTestId('canary-save-button'));
    expect(screen.getByTestId('canary-fixture-item-0').textContent).toContain(
      'Encoded PowerShell v2',
    );

    // Delete fixture
    fireEvent.click(screen.getByTestId('delete-canary-button-0'));
    expect(screen.getByTestId('canary-empty-state')).toBeTruthy();
  });

  it('replays fixtures via Test Canaries and renders pass/fail summary and marks stale on query edit', async () => {
    const fixtures: CanaryEventFixture[] = [
      {
        id: 'ps-1',
        name: 'Encoded PowerShell cradle',
        event: {
          class_uid: 1007,
          process: { name: 'powershell.exe', cmd_line: 'powershell.exe -EncodedCommand SQBFAFgA' },
        },
      },
      {
        id: 'ps-2',
        name: 'DownloadString cradle',
        event: {
          class_uid: 1007,
          process: { name: 'powershell.exe', cmd_line: 'powershell.exe IEX DownloadString' },
        },
      },
    ];

    const onTestCanaries = vi
      .fn()
      .mockResolvedValueOnce({
        total: 2,
        passed: 2,
        failed: 0,
        all_passed: true,
        results: [
          { id: 'ps-1', name: 'Encoded PowerShell cradle', fired: true },
          { id: 'ps-2', name: 'DownloadString cradle', fired: true },
        ],
      })
      .mockResolvedValueOnce({
        total: 2,
        passed: 1,
        failed: 1,
        all_passed: false,
        results: [
          { id: 'ps-1', name: 'Encoded PowerShell cradle', fired: true },
          {
            id: 'ps-2',
            name: 'DownloadString cradle',
            fired: false,
            reason: 'Suppressed by exclusion clause (`NOT (...)` or negative filter)',
          },
        ],
      });

    render(<ControlledCanariesTab initial={fixtures} onTestCanaries={onTestCanaries} />);

    fireEvent.click(screen.getByTestId('test-canaries-button'));

    await waitFor(() => {
      const summary = screen.getByTestId('canary-replay-summary');
      expect(summary.textContent).toContain('2/2 canaries fired');
      expect(summary.getAttribute('data-canary-state')).toBe('passed');
    });
    expect(screen.getByTestId('canary-result-status-0').textContent).toContain('Fired');
    expect(screen.getByTestId('canary-result-status-1').textContent).toContain('Fired');

    // Editing the query marks the previous replay stale
    fireEvent.change(screen.getByLabelText('mock-query'), {
      target: {
        value: 'process.name="powershell.exe" AND NOT (process.cmd_line="*DownloadString*")',
      },
    });
    expect(screen.getByTestId('canary-replay-summary').textContent).toContain('Stale');

    // Re-running shows red blocking canary regression + failure reason
    fireEvent.click(screen.getByTestId('test-canaries-button'));
    await waitFor(() => {
      const summary = screen.getByTestId('canary-replay-summary');
      expect(summary.textContent).toContain('Canary regression (1/2 fired)');
      expect(summary.getAttribute('data-canary-state')).toBe('failed');
    });
    expect(screen.getByTestId('canary-result-status-1').textContent).toContain('Missed');
    expect(screen.getByTestId('canary-result-reason-1').textContent).toMatch(
      /Suppressed by exclusion/i,
    );
  });

  it('enforces max 10 fixtures cap and hides mutation controls when readOnly', () => {
    const tenFixtures: CanaryEventFixture[] = Array.from({ length: MAX_CANARY_EVENTS }, (_, i) => ({
      id: `f-${i}`,
      name: `Fixture ${i + 1}`,
      event: { class_uid: 1007, process: { name: 'cmd.exe' } },
    }));

    const { rerender } = render(
      <InspectorCanariesTab
        ruleId="rule_01h1234567890abcdefghjkmnp"
        query='process.name="cmd.exe"'
        canaries={tenFixtures}
        onChange={() => {}}
      />,
    );
    expect((screen.getByTestId('add-canary-button') as HTMLButtonElement).disabled).toBe(true);

    rerender(
      <InspectorCanariesTab
        ruleId="rule_01h1234567890abcdefghjkmnp"
        query='process.name="cmd.exe"'
        canaries={tenFixtures.slice(0, 1)}
        onChange={() => {}}
        readOnly
      />,
    );
    expect(screen.queryByTestId('add-canary-button')).toBeNull();
    expect(screen.queryByTestId('edit-canary-button-0')).toBeNull();
    expect(screen.queryByTestId('delete-canary-button-0')).toBeNull();
  });

  it('disambiguates duplicate fixture IDs (-2, -3), validates control chars and class_uid upper bound, and disables delete while editing (P1-5 & P2-5)', () => {
    const savedSnapshots: CanaryEventFixture[][] = [];
    function SpyCanariesTab() {
      const [canaries, setCanaries] = useState<CanaryEventFixture[]>([]);
      return (
        <InspectorCanariesTab
          ruleId="rule_01h1234567890abcdefghjkmnp"
          query='class_uid=1007 process.name="powershell.exe"'
          canaries={canaries}
          onChange={(next) => {
            savedSnapshots.push(next);
            setCanaries(next);
          }}
        />
      );
    }

    render(<SpyCanariesTab />);

    // Add three fixtures with identical names -> deterministic unique IDs (-2, -3)
    for (let i = 0; i < 3; i += 1) {
      fireEvent.click(screen.getByTestId('add-canary-button'));
      fireEvent.change(screen.getByTestId('canary-name-input'), {
        target: { value: 'Encoded PowerShell' },
      });
      fireEvent.click(screen.getByTestId('canary-save-button'));
    }

    const latest = savedSnapshots[savedSnapshots.length - 1];
    expect(latest.map((f) => f.id)).toEqual([
      'encoded-powershell',
      'encoded-powershell-2',
      'encoded-powershell-3',
    ]);

    // While editing fixture 1, delete buttons are disabled so indices cannot shift under draft
    fireEvent.click(screen.getByTestId('edit-canary-button-1'));
    expect((screen.getByTestId('delete-canary-button-0') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('delete-canary-button-1') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('delete-canary-button-2') as HTMLButtonElement).disabled).toBe(true);

    // Control characters in name rejected
    fireEvent.change(screen.getByTestId('canary-name-input'), {
      target: { value: 'Bad\u0007Name' },
    });
    expect(screen.getByTestId('canary-form-error').textContent).toMatch(/control characters/i);
    expect((screen.getByTestId('canary-save-button') as HTMLButtonElement).disabled).toBe(true);

    // Restore valid name, check class_uid > 9,999,999 rejected
    fireEvent.change(screen.getByTestId('canary-name-input'), {
      target: { value: 'Valid Name' },
    });
    fireEvent.change(screen.getByTestId('canary-json-input'), {
      target: { value: '{"class_uid": 10000000, "process": {"name": "powershell.exe"}}' },
    });
    expect(screen.getByTestId('canary-form-error').textContent).toMatch(/9,999,999/);
    expect((screen.getByTestId('canary-save-button') as HTMLButtonElement).disabled).toBe(true);
  });

  it('ignores stale in-flight replay responses after switching rules (P2-5)', async () => {
    let resolveRuleA!: (summary: CanaryReplaySummary) => void;
    const onTestCanaries = vi.fn(
      () =>
        new Promise<CanaryReplaySummary>((resolve) => {
          resolveRuleA = resolve;
        }),
    );

    const fixtureA: CanaryEventFixture[] = [
      {
        id: 'a-1',
        name: 'Rule A Attack',
        event: { class_uid: 1007, process: { name: 'powershell.exe' } },
      },
    ];
    const fixtureB: CanaryEventFixture[] = [
      {
        id: 'b-1',
        name: 'Rule B Attack',
        event: { class_uid: 3002, user: { name: 'mallory' } },
      },
    ];

    const { rerender } = render(
      <InspectorCanariesTab
        ruleId="rule_A"
        query='process.name="powershell.exe"'
        canaries={fixtureA}
        onChange={() => {}}
        onTestCanaries={onTestCanaries}
      />,
    );

    // Kick off in-flight replay on Rule A
    fireEvent.click(screen.getByTestId('test-canaries-button'));
    expect((screen.getByTestId('test-canaries-button') as HTMLButtonElement).disabled).toBe(true);

    // Switch to Rule B before Rule A settles
    rerender(
      <InspectorCanariesTab
        ruleId="rule_B"
        query='class_uid=3002 user.name="mallory"'
        canaries={fixtureB}
        onChange={() => {}}
        onTestCanaries={onTestCanaries}
      />,
    );

    // Testing spinner must clear immediately on rule switch
    expect((screen.getByTestId('test-canaries-button') as HTMLButtonElement).disabled).toBe(false);

    // Late resolution from Rule A must NOT bleed into Rule B's UI
    resolveRuleA({
      total: 1,
      passed: 0,
      failed: 1,
      all_passed: false,
      results: [{ id: 'a-1', name: 'Rule A Attack', fired: false, reason: 'stale rule A miss' }],
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(screen.queryByTestId('canary-replay-summary')).toBeNull();
    expect(screen.queryByTestId('canary-result-status-0')).toBeNull();
  });
});
