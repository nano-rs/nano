// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

// The rule test drawer forwards the editor's dataset / schedule / lookback on
// unsaved tests, says when a run failed instead of swallowing the error, and
// renders OCSF / risk / aggregate rows readably.

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { TestDetectionResult } from '@/lib/api/types';

// CodeMirror doesn't run in jsdom — a textarea keeps the same value/onChange
// contract (external value changes never fire onChange).
vi.mock('@/components/editor', () => ({
  QueryEditor: ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <textarea
      aria-label="test query"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  ),
}));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({
    isOcsf: true,
    field: (k: string) => ({ user: 'actor.user.name', host: 'device.hostname', srcIp: 'src_endpoint.ip' })[k] ?? k,
  }),
}));
vi.mock('@/components/ui/date-time-range-picker', () => ({ DateTimeRangePicker: () => null }));

import { TestDrawer } from './TestDrawer';

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
  if (!('ResizeObserver' in window)) {
    (window as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
});

afterEach(cleanup);

const RULE = 'metadata.log_source = "okta" | stats count by user.name';

function result(events: Record<string, unknown>[]): TestDetectionResult {
  return {
    total_matches: events.length,
    sample_events: events,
    execution_time_ms: 3,
    time_range: { start: '2026-12-05T00:00:00Z', end: '2026-12-05T01:00:00Z' },
  } as unknown as TestDetectionResult;
}

function renderDrawer(runUnsavedTest: ReturnType<typeof vi.fn>, extra: Record<string, unknown> = {}) {
  return render(
    <TestDrawer
      open
      onClose={() => {}}
      query={RULE}
      runSavedTest={vi.fn()}
      runUnsavedTest={runUnsavedTest as unknown as Parameters<typeof TestDrawer>[0]['runUnsavedTest']}
      {...extra}
    />,
  );
}

async function clickRun() {
  await act(async () => {
    fireEvent.click(screen.getByTestId('test-rule-run'));
  });
}

describe('TestDrawer run target', () => {
  it('sends the editor dataset, schedule and lookback with an unsaved test', async () => {
    const run = vi.fn().mockResolvedValue(result([]));
    renderDrawer(run, { dataset: 'risk', scheduleCron: '*/10 * * * *', lookbackMinutes: 60 });
    await clickRun();
    expect(run).toHaveBeenCalledTimes(1);
    expect(run.mock.calls[0][0]).toMatchObject({
      query: RULE,
      dataset: 'risk',
      scheduleCron: '*/10 * * * *',
      lookbackMinutes: 60,
    });
  });
});

describe('TestDrawer errors', () => {
  it('shows the failure in an alert and clears it on a successful retry', async () => {
    const run = vi
      .fn()
      .mockRejectedValueOnce(new Error('invalid dataset'))
      .mockResolvedValueOnce(result([]));
    renderDrawer(run);
    await clickRun();
    const alert = screen.getByTestId('test-rule-error');
    expect(alert.getAttribute('role')).toBe('alert');
    expect(alert.textContent).toContain('invalid dataset');
    expect(screen.getByText('No results: the last run failed.')).toBeTruthy();

    await clickRun();
    expect(screen.queryByTestId('test-rule-error')).toBeNull();
    expect(screen.getByText('No matches in this window.')).toBeTruthy();
  });
});

describe('TestDrawer rows', () => {
  it('previews OCSF identity and risk fields, formats arrays and times in UTC', async () => {
    const run = vi.fn().mockResolvedValue(
      result([
        {
          time: 1764892800000,
          'actor.user.email_addr': 'jdoe@example.com',
          'metadata.log_source': 'okta',
          'src_endpoint.ip': ['10.0.0.1', '10.0.0.2'],
          _match_entity: 'jdoe',
        },
      ]),
    );
    renderDrawer(run);
    await clickRun();
    const drawer = screen.getByRole('dialog', { name: 'Test rule drawer' });
    const text = drawer.textContent ?? '';
    expect(text).toContain('actor.user.email_addr:');
    expect(text).toContain('jdoe@example.com');
    expect(text).toContain('10.0.0.1, 10.0.0.2');
    expect(text).not.toContain('["10.0.0.1"');
    expect(text).toContain('2025-12-05 00:00:00 UTC');
    // Engine plumbing stays out of the field list.
    expect(text).not.toContain('_match_entity');
  });

  it('expands unmapped vendor fields with FieldName raw badges, formats preview keys, and hides empty unmapped: "{}"', async () => {
    const run = vi.fn().mockResolvedValue(
      result([
        {
          time: 1764892800000,
          'unmapped.gcp_resource_type': 'gce_firewall_rule',
          unmapped: {
            authorization_info: [
              { granted: true, permission: 'compute.firewalls.delete' },
              { granted: true, permission: 'compute.networks.updatePolicy' },
            ],
            user: 'shadow-vendor-user',
            origin_source_types: ['gcp_audit'],
          },
          ext: '{}',
        },
        {
          time: 1764892860000,
          'actor.user.name': 'alice',
          unmapped: '{}',
        },
      ]),
    );
    renderDrawer(run);
    await clickRun();

    const drawer = screen.getByRole('dialog', { name: 'Test rule drawer' });
    // EventRow preview strips `unmapped.` via FieldName and renders raw badge.
    expect(screen.getByText('gcp_resource_type:')).toBeTruthy();

    // Selected event #1 detail expands unmapped object + multi-element array without [0]/[1].
    expect(screen.getByText('authorization_info.permission')).toBeTruthy();
    expect(screen.getByText('compute.firewalls.delete, compute.networks.updatePolicy')).toBeTruthy();
    // Colliding vendor key stays prefixed.
    expect(screen.getByText('unmapped.user')).toBeTruthy();
    // Internal bookkeeping and empty `ext: "{}"` stay hidden.
    expect(drawer.textContent).not.toContain('origin_source_types');
    expect(drawer.textContent).not.toContain('authorization_info[0]');
    expect(screen.queryByText(/^ext$/)).toBeNull();
    expect(screen.getAllByTestId('vendor-field-badge').length).toBeGreaterThanOrEqual(4);

    // Selecting event #2 verifies empty `unmapped: "{}"` never shows in detail or Nested.
    fireEvent.click(screen.getByText('#2').closest('button') as HTMLElement);
    expect(screen.queryByText(/^unmapped$/)).toBeNull();
    expect(screen.queryByText('Nested')).toBeNull();
  });
});
