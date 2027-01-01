// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
// NAN-6140: the Group toggle collapses consecutive identical events, the USER
// filter drops events with no user, and times carry a date and UTC.
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AssetStream } from './AssetStream';

const mocks = vi.hoisted(() => ({ events: vi.fn() }));
vi.mock('@/lib/api', () => ({ api: {
  fetchLog: vi.fn(), getAssetEvents: mocks.events,
  getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
} }));

const ev = (id: string, msg: string, user?: string) => ({
  id, timestamp: '2026-09-30T00:01:00Z', source_type: 'test', event_kind: 'EVENT',
  summary: { message: msg }, details: user ? { 'actor.user.name': user } : {},
});

beforeEach(() => {
  mocks.events.mockReset().mockResolvedValue({
    events: [ev('1', 'same', 'alice'), ev('2', 'same', 'alice'), ev('3', 'same', 'alice'), ev('4', 'other')],
    total_count: 4, total_count_exact: true, facets: {}, has_more: false, offset: 0,
  });
});
afterEach(cleanup);

function view() {
  return render(<QueryClientProvider client={new QueryClient()}>
    <AssetStream identifierField="device.hostname" identifierValue="ws-1" identities={[]}
      timeRange={{ start: '2026-09-30T00:00:00Z', end: '2026-09-30T01:00:00Z' }} />
  </QueryClientProvider>);
}

it('groups consecutive repeats with a ×N count', async () => {
  view();
  expect(await screen.findAllByRole('button', { name: /message=same/ })).toHaveLength(3);
  expect(screen.getAllByText('2026-09-30 00:01:00 UTC').length).toBeGreaterThan(0);
  fireEvent.click(screen.getByRole('button', { name: /Group/ }));
  expect(screen.getAllByRole('button', { name: /message=same/ })).toHaveLength(1);
  expect(screen.getByText('×3')).toBeTruthy();
});

it('a USER filter hides events that have no user', async () => {
  view();
  await screen.findAllByRole('button', { name: /message=same/ });
  expect(screen.getByRole('button', { name: /message=other/ })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: /^alice/ }));
  expect(screen.queryByRole('button', { name: /message=other/ })).toBeNull();
  expect(screen.getAllByRole('button', { name: /message=same/ })).toHaveLength(3);
});

it('renders message instead of event_kind for OCSF 1008 EVENT_LOG rows', async () => {
  mocks.events.mockResolvedValueOnce({
    events: [
      {
        id: 'ev-1008',
        timestamp: '2026-09-30T00:02:00Z',
        source_type: 'windows_security',
        event_kind: 'EVENT_LOG',
        summary: {},
        details: {
          class_uid: 1008,
          event_kind: 'EVENT_LOG',
          log_name: 'Filtering Platform Connection',
          message: 'WinSec 5156 task=Filtering Platform Connection host=ws07',
        },
      },
    ],
    total_count: 1,
    total_count_exact: true,
    facets: {},
    has_more: false,
    offset: 0,
  });

  view();
  expect(
    await screen.findByText('message=WinSec 5156 task=Filtering Platform Connection host=ws07'),
  ).toBeTruthy();
  expect(screen.queryByText(/event_kind=EVENT_LOG/)).toBeNull();
  expect(screen.queryByText(/event_kind=EVENT/)).toBeNull();
});

it('skips "-" placeholder in summarize fallback fields', async () => {
  mocks.events.mockResolvedValueOnce({
    events: [
      {
        id: 'ev-dash',
        timestamp: '2026-09-30T00:02:00Z',
        source_type: 'windows_security',
        event_kind: 'EVENT_LOG',
        summary: {},
        details: {
          class_uid: 1008,
          event_kind: 'EVENT_LOG',
          message: '-',
          log_name: 'Security',
        },
      },
    ],
    total_count: 1,
    total_count_exact: true,
    facets: {},
    has_more: false,
    offset: 0,
  });

  view();
  expect(await screen.findByText('log_name=Security')).toBeTruthy();
  expect(screen.queryByText('message=-')).toBeNull();
});

it('clears previous host events immediately when identifierValue changes', async () => {
  const client = new QueryClient();
  const tr = { start: '2026-09-30T00:00:00Z', end: '2026-09-30T01:00:00Z' };
  const renderFor = (host: string) => (
    <QueryClientProvider client={client}>
      <AssetStream identifierField="device.hostname" identifierValue={host} identities={[]} timeRange={tr} />
    </QueryClientProvider>
  );

  const mounted = render(renderFor('web01'));
  expect(await screen.findAllByRole('button', { name: /message=same/ })).toHaveLength(3);

  mocks.events.mockImplementationOnce(() => new Promise(() => {}));
  mounted.rerender(renderFor('ws06'));
  expect(screen.queryByRole('button', { name: /message=same/ })).toBeNull();
});
