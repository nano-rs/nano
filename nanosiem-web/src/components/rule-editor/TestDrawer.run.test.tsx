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

  it('renders an inline caveat banner when result.warning is present and clears it on a subsequent warning-free run', async () => {
    const caveat =
      'Query uses | prevalence: inline *_first_seen conditions are anchored to each backtest window\'s end time against the current rolling prevalence snapshot.';
    const run = vi
      .fn()
      .mockResolvedValueOnce({ ...result([]), warning: caveat })
      .mockResolvedValueOnce(result([]));
    renderDrawer(run);

    await clickRun();
    const banner = screen.getByTestId('test-rule-warning');
    expect(banner.getAttribute('role')).toBe('status');
    expect(banner.textContent).toContain(caveat);

    await clickRun();
    expect(screen.queryByTestId('test-rule-warning')).toBeNull();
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

  it('expands unmapped vendor fields in their own section, supports Grouped and Events views, and hides empty unmapped: "{}"', async () => {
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
    // Default Grouped view puts the newest entity group (`alice`) first and expands it.
    expect(screen.getByTestId('test-view-grouped').getAttribute('aria-pressed')).toBe('true');
    const groupButtons = screen.getAllByTestId('test-event-group');
    expect(groupButtons).toHaveLength(2);

    // Switch to Events (flat) view and select event #1 to verify vendor field expansion.
    fireEvent.click(screen.getByTestId('test-view-events'));
    expect(screen.getByTestId('test-view-events').getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByText('#1').closest('button') as HTMLElement);

    // EventRow preview strips `unmapped.` via FieldName and renders raw badge.
    expect(screen.getByText('gcp_resource_type:')).toBeTruthy();

    // Selected event #1 detail places vendor fields in the dedicated Unmapped section (expanded when <= 6).
    expect(screen.getByTestId('test-detail-unmapped-section')).toBeTruthy();
    expect(screen.getByText('authorization_info.permission')).toBeTruthy();
    expect(screen.getByText('compute.firewalls.delete, compute.networks.updatePolicy')).toBeTruthy();
    // Colliding vendor key stays prefixed.
    expect(screen.getByText('unmapped.user')).toBeTruthy();
    // Internal bookkeeping and empty `ext: "{}"` stay hidden.
    expect(drawer.textContent).not.toContain('origin_source_types');
    expect(drawer.textContent).not.toContain('authorization_info[0]');
    expect(screen.queryByText(/^ext$/)).toBeNull();
    expect(screen.getAllByTestId('vendor-field-badge').length).toBeGreaterThanOrEqual(4);

    // Selecting event #2 verifies empty `unmapped: "{}"` never shows an Unmapped or Nested section.
    fireEvent.click(screen.getByText('#2').closest('button') as HTMLElement);
    expect(screen.queryByTestId('test-detail-unmapped-section')).toBeNull();
    expect(screen.queryByText(/^unmapped$/)).toBeNull();
    expect(screen.queryByText('Nested')).toBeNull();
  });

  it('groups events by entity sorted by count desc and auto-collapses large unmapped.* sections when OCSF fields exist', async () => {
    const run = vi.fn().mockResolvedValue(
      result([
        {
          time: 1764892800000,
          'actor.user.name': 'bob@corp.io',
          'metadata.log_source': 'cf_audit',
          activity_name: 'zone_delete',
        },
        {
          time: 1764892860000,
          'actor.user.name': 'alice@corp.io',
          'metadata.log_source': 'cf_audit',
          class_uid: 6003,
          activity_name: 'dns_record_delete',
          unmapped: {
            newValue: {
              a: '1',
              b: '2',
              c: '3',
              d: '4',
            },
            oldValue: {
              a: '0',
              b: '0',
              c: '0',
            },
          },
        },
        {
          time: 1764892920000,
          'actor.user.name': 'alice@corp.io',
          'metadata.log_source': 'cf_audit',
          class_uid: 6003,
          activity_name: 'token_revoke',
        },
      ]),
    );
    renderDrawer(run);
    await clickRun();

    const groups = screen.getAllByTestId('test-event-group');
    expect(groups).toHaveLength(2);
    // alice has 2 events -> sorted first and expanded by default.
    expect(groups[0].textContent).toContain('alice@corp.io');
    expect(groups[0].textContent).toContain('2 events');
    expect(groups[0].getAttribute('aria-expanded')).toBe('true');
    // bob has 1 event -> collapsed by default.
    expect(groups[1].textContent).toContain('bob@corp.io');
    expect(groups[1].textContent).toContain('1 event');
    expect(groups[1].getAttribute('aria-expanded')).toBe('false');

    // Selected event (alice's first event) has 7 unmapped.* leaves + OCSF fields:
    // OCSF fields are visible immediately; unmapped.* starts collapsed until toggled open.
    expect(screen.getByTestId('test-detail-ocsf-section')).toBeTruthy();
    const unmappedToggle = screen.getByTestId('test-unmapped-toggle');
    expect(unmappedToggle.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByText('newValue.a')).toBeNull();

    fireEvent.click(unmappedToggle);
    expect(unmappedToggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('newValue.a')).toBeTruthy();

    // Clicking bob's group expands it and switches detail to bob's event.
    fireEvent.click(groups[1]);
    expect(groups[1].getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByTestId('test-detail-ocsf-section').textContent).toContain('bob@corp.io');

    // Fable R1 P2-7: collapsing alice's group while bob's event is selected
    // MUST NOT jump the detail pane back to alice's now-hidden row.
    fireEvent.click(groups[0]);
    expect(groups[0].getAttribute('aria-expanded')).toBe('false');
    expect(screen.getByTestId('test-detail-ocsf-section').textContent).toContain('bob@corp.io');
  });

  it('preserves expanded groups, anchored event identity, and detail toggles across unchanged live polls, and resets when scope changes during live mode', async () => {
    vi.useFakeTimers();
    try {
      const initialSample = [
        {
          id: 'evt-alice-1',
          time: 1764892860000,
          'actor.user.name': 'alice@corp.io',
          'api.operation': 'dns_record_delete',
          'metadata.log_source': 'cf_audit',
          unmapped: {
            newValue: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7 },
          },
        },
        {
          id: 'evt-alice-2',
          time: 1764892920000,
          'actor.user.name': 'alice@corp.io',
          'api.operation': 'token_revoke',
          'metadata.log_source': 'cf_audit',
        },
        {
          id: 'evt-bob-1',
          time: 1764892980000,
          'actor.user.name': 'bob@corp.io',
          'api.operation': 'zone_delete',
          'metadata.log_source': 'cf_audit',
          unmapped: {
            newValue: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7 },
          },
        },
      ];
      // Live poll #1 prepends a brand-new event at index 0, shifting `evt-bob-1`
      // from index 2 -> index 3.
      const shiftedSample = [
        {
          id: 'evt-alice-0',
          time: 1764893040000,
          'actor.user.name': 'alice@corp.io',
          'api.operation': 'policy_delete',
          'metadata.log_source': 'cf_audit',
        },
        ...initialSample,
      ];
      // Live poll #2 runs after the analyst edits the query (scope change).
      const editedQuerySample = [
        {
          id: 'evt-carol-1',
          time: 1764893100000,
          'actor.user.name': 'carol@corp.io',
          'api.operation': 'key_revoke',
          'metadata.log_source': 'cf_audit',
          unmapped: {
            newValue: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7 },
          },
        },
        {
          id: 'evt-bob-1',
          time: 1764892980000,
          'actor.user.name': 'bob@corp.io',
          'api.operation': 'zone_delete',
          'metadata.log_source': 'cf_audit',
          unmapped: {
            newValue: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7 },
          },
        },
      ];
      const run = vi
        .fn()
        .mockResolvedValueOnce(result(initialSample))
        .mockResolvedValueOnce(result(shiftedSample))
        .mockResolvedValueOnce(result(editedQuerySample));
      renderDrawer(run);
      await clickRun();

      // Expand bob's group (selecting evt-bob-1), open Unmapped & Raw JSON toggles.
      const groupsBefore = screen.getAllByTestId('test-event-group');
      fireEvent.click(groupsBefore[1]);
      expect(groupsBefore[1].getAttribute('aria-expanded')).toBe('true');

      fireEvent.click(screen.getByTestId('test-unmapped-toggle'));
      fireEvent.click(screen.getByTestId('test-raw-json-toggle'));
      expect(screen.getByTestId('test-unmapped-toggle').getAttribute('aria-expanded')).toBe('true');
      expect(screen.getByTestId('test-raw-json-toggle').getAttribute('aria-expanded')).toBe('true');

      // Enable Live polling and advance 20s: unchanged scope keeps bob's group
      // expanded, keeps selection anchored to evt-bob-1 despite index shift (2->3),
      // and keeps Unmapped + Raw JSON toggles open.
      fireEvent.click(screen.getByRole('button', { name: 'Live' }));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(20_000);
      });

      expect(run).toHaveBeenCalledTimes(2);
      const groupsAfterShift = screen.getAllByTestId('test-event-group');
      expect(groupsAfterShift[1].getAttribute('aria-expanded')).toBe('true');
      expect(screen.getByTestId('test-detail-ocsf-section').textContent).toContain('bob@corp.io');
      expect(screen.getByTestId('test-unmapped-toggle').getAttribute('aria-expanded')).toBe('true');
      expect(screen.getByTestId('test-raw-json-toggle').getAttribute('aria-expanded')).toBe('true');

      // Fable R2 P2-B: editing the test query while Live is on MUST reset
      // groups, selection, and detail toggles on the next 20s poll.
      fireEvent.change(screen.getByLabelText('test query'), {
        target: { value: 'metadata.log_source="cf_audit" actor.user.name="carol@corp.io"' },
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(20_000);
      });

      expect(run).toHaveBeenCalledTimes(3);
      const groupsAfterScopeChange = screen.getAllByTestId('test-event-group');
      expect(groupsAfterScopeChange[0].getAttribute('aria-expanded')).toBe('true');
      expect(groupsAfterScopeChange[1].getAttribute('aria-expanded')).toBe('false');
      expect(screen.getByTestId('test-detail-ocsf-section').textContent).toContain('carol@corp.io');
      expect(screen.getByTestId('test-unmapped-toggle').getAttribute('aria-expanded')).toBe('false');
      expect(screen.getByTestId('test-raw-json-toggle').getAttribute('aria-expanded')).toBe('false');
    } finally {
      vi.useRealTimers();
    }
  });
});
