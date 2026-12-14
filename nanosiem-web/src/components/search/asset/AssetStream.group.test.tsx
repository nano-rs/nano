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
