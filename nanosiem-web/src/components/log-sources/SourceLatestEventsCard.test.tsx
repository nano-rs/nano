// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  search: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    search: mocks.search,
  },
}));

import {
  SourceLatestEventsCard,
  formatUtcDateTime,
  parseEventDate,
  resolveEventAction,
  resolveEventActor,
  resolveEventOutcome,
} from './SourceLatestEventsCard';

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocks.search.mockReset();
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('SourceLatestEventsCard helpers (NAN-6201)', () => {
  const TARGET_MS = Date.UTC(2026, 11, 26, 14, 22, 3, 456); // 2026-12-26T14:22:03.456Z

  it('parses numeric epoch ms, numeric strings, seconds, microseconds, nanoseconds, and ISO timestamps', () => {
    expect(parseEventDate({ time: TARGET_MS })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ time: String(TARGET_MS) })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ time: Math.floor(TARGET_MS / 1000) })?.getTime()).toBe(
      Date.UTC(2026, 11, 26, 14, 22, 3),
    );
    expect(parseEventDate({ time: TARGET_MS * 1000 })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ time: TARGET_MS * 1_000_000 })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ time: '2026-12-26T14:22:03.456Z' })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ timestamp: '2026-12-26 14:22:03' })?.getTime()).toBe(
      Date.UTC(2026, 11, 26, 14, 22, 3),
    );
    expect(parseEventDate({ metadata: { logged_time: TARGET_MS } })?.getTime()).toBe(TARGET_MS);
    expect(parseEventDate({ event: { time: TARGET_MS } })?.getTime()).toBe(TARGET_MS);
    expect(formatUtcDateTime(new Date(TARGET_MS))).toBe('12-26 14:22:03');
  });

  it('returns null for missing, zero, epoch-zero, or invalid timestamps (never Invalid Date)', () => {
    expect(parseEventDate({})).toBeNull();
    expect(parseEventDate({ time: 0 })).toBeNull();
    expect(parseEventDate({ time: 'not-a-date' })).toBeNull();
    expect(parseEventDate({ timestamp: '1970-01-01T00:00:00Z' })).toBeNull();
  });

  it('skips generic OCSF placeholders (Other / Unknown) when informative fields exist', () => {
    const gcpRow = {
      time: TARGET_MS,
      activity_name: 'Other',
      class_name: 'Base Event',
      status: 'Unknown',
      severity: 'Informational',
      'device.hostname': 'gke-node-01',
      message: 'Container started cleanly',
    };
    expect(resolveEventActor(gcpRow)).toBe('gke-node-01');
    expect(resolveEventAction(gcpRow)).toBe('Container started cleanly');
    expect(resolveEventOutcome(gcpRow)).toBe('Informational');

    // Nested OCSF object with API operation and HTTP status code overrides placeholders.
    const nestedApiRow = {
      time: TARGET_MS,
      activity_name: 'Other',
      status: 'Unknown',
      event: {
        actor: { user: { email_addr: 'alice@example.com' } },
        api: { operation: 'storage.objects.get' },
        http_response: { code: 200 },
      },
    };
    expect(resolveEventActor(nestedApiRow)).toBe('alice@example.com');
    expect(resolveEventAction(nestedApiRow)).toBe('storage.objects.get');
    expect(resolveEventOutcome(nestedApiRow)).toBe('200');

    // ClickHouse zero default on http_response.code is skipped in favor of real severity.
    const zeroHttpRow = {
      status: 'Unknown',
      'http_response.code': 0,
      severity: 'Low',
    };
    expect(resolveEventOutcome(zeroHttpRow)).toBe('Low');

    // Falls back gracefully when only placeholders or nothing exist.
    expect(resolveEventActor({})).toBe('-');
    expect(resolveEventAction({ activity_name: 'Other' })).toBe('Other');
    expect(resolveEventOutcome({ status: 'Unknown' })).toBe('Unknown');
  });
});

describe('SourceLatestEventsCard component (NAN-6201)', () => {
  it('renders clean UTC timestamps and informative columns for OCSF numeric-epoch events', async () => {
    const ts1 = Date.UTC(2026, 11, 26, 14, 22, 3, 456);
    const ts2 = Date.UTC(2026, 11, 26, 14, 21, 59);
    mocks.search.mockResolvedValueOnce({
      results: [
        {
          time: ts1,
          activity_name: 'Other',
          status: 'Unknown',
          severity: 'Informational',
          'device.hostname': 'gke-prod-1',
          message: 'kube-apiserver healthz ok',
        },
        {
          time: String(Math.floor(ts2 / 1000)),
          activity_name: 'Other',
          status: 'Unknown',
          'actor.user.email_addr': 'sa@proj.iam.gserviceaccount.com',
          'api.operation': 'SetIamPolicy',
          'http_response.code': 200,
        },
        {
          time: 'not-a-timestamp',
          'cloud.project_uid': 'my-gcp-project',
          raw_data: '{"logName":"projects/my-gcp-project/logs/syslog"}',
          status_detail: 'PERMISSION_DENIED',
        },
      ],
      total_count: 3,
      execution_time_ms: 4,
      fields: [],
    });

    wrap(
      <SourceLatestEventsCard
        sourceSlugs={['gcp_logging']}
        searchField="metadata.log_source"
        canSearch
      />,
    );

    const section = await screen.findByTestId('source-latest-events');
    const rows = await within(section).findAllByRole('row');
    // Header + 3 data rows.
    expect(rows).toHaveLength(4);
    expect(section.textContent).not.toContain('Invalid date');

    expect(rows[1].textContent).toContain('12-26 14:22:03');
    expect(rows[1].textContent).toContain('gke-prod-1');
    expect(rows[1].textContent).toContain('kube-apiserver healthz ok');
    expect(rows[1].textContent).toContain('Informational');

    expect(rows[2].textContent).toContain('12-26 14:21:59');
    expect(rows[2].textContent).toContain('sa@proj.iam.gserviceaccount.com');
    expect(rows[2].textContent).toContain('SetIamPolicy');
    expect(rows[2].textContent).toContain('200');

    expect(rows[3].textContent).toContain('-');
    expect(rows[3].textContent).toContain('my-gcp-project');
    expect(rows[3].textContent).toContain('PERMISSION_DENIED');
  });
});
