// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
// NAN-6183: raw event rows are memoized so typing and scrolling do not re-render
// them. Their menus must still act on the query as it is now, not as it was when
// the row last rendered.
import { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { buildEventRowLine } from './event-row-line';
import { SearchResults } from './SearchResults';

vi.mock('@/lib/api', () => ({ api: { getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }) } }));
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }));
vi.mock('@tanstack/react-virtual', () => ({
  useVirtualizer: ({ count }: { count: number }) => ({
    getVirtualItems: () => Array.from({ length: count }, (_, index) => ({ index, key: index, start: index * 120 })),
    getTotalSize: () => count * 120,
    measureElement: () => {},
  }),
}));
// Every row render builds its event line once, so this counts row renders.
vi.mock('./event-row-line', async (original) => {
  const real = await original<typeof import('./event-row-line')>();
  return { ...real, buildEventRowLine: vi.fn(real.buildEventRowLine) };
});

const row = (id: string, ip: string) => ({
  id,
  timestamp: new Date('2026-10-07T12:00:00Z'),
  source: 'test',
  fields: { message: `login ${id}`, 'src_endpoint.ip': ip },
});
const events = [row('evt-1', '192.0.2.1'), row('evt-2', '192.0.2.2')];

/** The Search page in miniature: callbacks are new closures over `query` on every render. */
function Page({ onQuery }: { onQuery: (query: string) => void }) {
  const [query, setQuery] = useState('start');
  const update = (next: string) => {
    setQuery(next);
    onQuery(next);
  };
  return (
    <>
      <input aria-label="query" value={query} onChange={(e) => setQuery(e.target.value)} />
      <SearchResults
        results={events}
        totalCount={2}
        isSearching={false}
        hasSearched
        isAggregateQuery={false}
        displayType="events"
        query={query}
        executedQuery="start"
        onAddToQuery={(field, value, exclude) => update(`${query} ${field}${exclude ? '!=' : '='}"${value}"`)}
        onSetQuery={update}
        onLoadMore={() => {}}
      />
    </>
  );
}

const onQuery = vi.fn();
const type = (value: string) => fireEvent.change(screen.getByLabelText('query'), { target: { value } });
const ip = (value: string) => screen.getAllByTestId('field-value').find((el) => el.textContent === value)!;
const lastQuery = () => onQuery.mock.lastCall?.[0];

describe('memoized raw event rows', () => {
  beforeEach(() => {
    onQuery.mockClear();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    client.setQueryData(['schema-fields'], { schema: 'ocsf', fields: [] });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <Page onQuery={onQuery} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    vi.mocked(buildEventRowLine).mockClear();
  });
  afterEach(cleanup);

  it('does not re-render rows while typing in the search box', () => {
    type('start m');
    type('start mo');
    expect(buildEventRowLine).not.toHaveBeenCalled();
  });

  it('adds a value to the query typed after the row rendered', async () => {
    type('typed later');
    await userEvent.click(ip('192.0.2.1'));
    await userEvent.click(screen.getByRole('menuitem', { name: /add to filter/i }));
    expect(lastQuery()).toBe('typed later src_endpoint.ip="192.0.2.1"');
  });

  it('acts on the new query when the same menu is opened a second time', async () => {
    await userEvent.click(ip('192.0.2.1'));
    await userEvent.keyboard('{Escape}');
    type('second');
    await userEvent.click(ip('192.0.2.1'));
    await userEvent.click(screen.getByRole('menuitem', { name: /exclude/i }));
    expect(lastQuery()).toBe('second src_endpoint.ip!="192.0.2.1"');
  });

  it('builds Group by from the query typed after the row rendered', async () => {
    type('other term');
    await userEvent.click(ip('192.0.2.2'));
    await userEvent.click(screen.getByRole('menuitem', { name: /group by/i }));
    expect(lastQuery()).toMatch(/^other term \| .*src_endpoint\.ip/);
  });

  it('opens a value menu from the keyboard and returns focus to the value on Escape', async () => {
    const value = ip('192.0.2.1');
    expect(value.getAttribute('aria-expanded')).toBe('false');
    value.focus();
    await userEvent.keyboard('{Enter}');
    expect(screen.getByRole('menu')).toBeTruthy();
    expect(value.getAttribute('aria-expanded')).toBe('true');
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('menu')).toBeNull();
    expect(document.activeElement).toBe(value);
  });

  it('re-renders only the row that expands', async () => {
    await userEvent.click(screen.getAllByRole('button', { name: 'Expand event' })[0]);
    expect(screen.getAllByRole('button', { name: 'Collapse event' })).toHaveLength(1);
    expect(vi.mocked(buildEventRowLine).mock.calls.every(([fields]) => (fields as { message?: string }).message === 'login evt-1')).toBe(true);
  });
});
