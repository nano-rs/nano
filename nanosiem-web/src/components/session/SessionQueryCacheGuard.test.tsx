// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Review finding on #10108 (NAN-5706): the notebook list moved into the
// tab-lifetime React Query cache. Logout does not reload the SPA, so the
// list must be dropped when the user signs out or changes.
import { cleanup, render } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';

const auth = vi.hoisted(() => ({ user: null as { id: string } | null }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ user: auth.user }) }));

import { SessionQueryCacheGuard } from './SessionQueryCacheGuard';
import { clearRetroPageCache, fetchRetroPage, prefetchRetro } from '@/components/search/retro/useRetro';
import { api } from '@/lib/api';
import { clearAccessToken, setAccessToken } from '@/lib/auth-token';
import {
  buildSearchCacheKey,
  clearSearchResultCache,
  getSearchResultCache,
  setSearchResultCache,
} from '@/lib/search-result-cache';

afterEach(cleanup);

// A user-keyed private list (shape of the enterprise notebooks list key). The
// guard clears every query, so the core test needs no enterprise import.
const PRIVATE_LIST_KEY = ['notebooks', 'list', 'u_a'] as const;

function setup(initialUser: string | null) {
  auth.user = initialUser ? { id: initialUser } : null;
  const client = new QueryClient();
  client.setQueryData(PRIVATE_LIST_KEY, [{ id: 'nb_private' }]);
  client.setQueryData(['detections'], ['rules']);
  client.setQueryData(['case-notebook', 'case_1'], { id: 'nb_case' });
  client.setQueryData(['notebook-entries', 'nb_case'], [{ id: 'e1' }]);
  const view = render(
    <QueryClientProvider client={client}>
      <SessionQueryCacheGuard />
    </QueryClientProvider>,
  );
  const rerenderAs = (id: string | null) => {
    auth.user = id ? { id } : null;
    view.rerender(
      <QueryClientProvider client={client}>
        <SessionQueryCacheGuard />
      </QueryClientProvider>,
    );
  };
  return { client, rerenderAs };
}

describe('SessionQueryCacheGuard', () => {
  // NAN-5729: an allowlist went stale (case notebooks, entries, case lists
  // leaked), and per-role data scoping makes any cached response private.
  it('drops EVERY cached query on logout', () => {
    const { client, rerenderAs } = setup('u_a');
    rerenderAs(null);
    expect(client.getQueryData(PRIVATE_LIST_KEY)).toBeUndefined();
    expect(client.getQueryData(['case-notebook', 'case_1'])).toBeUndefined();
    expect(client.getQueryData(['notebook-entries', 'nb_case'])).toBeUndefined();
    expect(client.getQueryData(['detections'])).toBeUndefined();
  });

  it('a late in-flight response cannot repopulate the cache for the next user', async () => {
    const { client, rerenderAs } = setup('u_a');
    let resolveFetch!: (v: unknown) => void;
    const inflight = client.fetchQuery({
      queryKey: ['case', 'case_1'],
      queryFn: () => new Promise(r => { resolveFetch = r; }),
    }).catch(() => 'cancelled');
    rerenderAs('u_b');
    resolveFetch({ title: 'A private case' });
    await inflight;
    expect(client.getQueryData(['case', 'case_1'])).toBeUndefined();
  });

  it('purges synchronously when the token changes hands, before React re-renders', () => {
    setAccessToken('token-a', 900, 'u_a');
    const { client } = setup('u_a');
    // refreshAuth installed B's token; auth state (and this guard) not re-rendered yet.
    setAccessToken('token-b', 900, 'u_b');
    expect(client.getQueryData(['case-notebook', 'case_1'])).toBeUndefined();
    expect(client.getQueryData(['detections'])).toBeUndefined();
    clearAccessToken();
  });

  it('a same-user token refresh keeps the cache', () => {
    setAccessToken('token-a', 900, 'u_a');
    const { client } = setup('u_a');
    setAccessToken('token-a2', 900, 'u_a');
    expect(client.getQueryData(['detections'])).toEqual(['rules']);
    clearAccessToken();
  });

  it('drops it when another user takes over the tab', () => {
    const { client, rerenderAs } = setup('u_a');
    rerenderAs('u_b');
    expect(client.getQueryData(PRIVATE_LIST_KEY)).toBeUndefined();
  });

  it('keeps it across re-renders of the same user and on first sign-in', () => {
    clearAccessToken();
    const { client, rerenderAs } = setup(null);
    setAccessToken('token-a', 900, 'u_a');
    rerenderAs('u_a');
    rerenderAs('u_a');
    expect(client.getQueryData(PRIVATE_LIST_KEY)).toEqual([{ id: 'nb_private' }]);
    expect(client.getQueryData(['detections'])).toEqual(['rules']);
    clearAccessToken();
  });

  it('clears the in-memory searchResultCache on logout and user switch (RC3 P1-1)', () => {
    clearSearchResultCache();
    const key = buildSearchCacheKey('*', {
      type: 'custom',
      start: new Date('2026-12-20T00:00:00.000Z'),
      end: new Date('2026-12-20T01:00:00.000Z'),
    }, 'piped', 'logs', { userId: 'u_a' });
    setSearchResultCache(key, {
      results: [{ id: 'ev-1' }],
      histogramData: [],
      serverFieldStats: null,
      fieldStatsReduced: null,
      totalCount: 1,
      executionTimeMs: 5,
      displayType: undefined,
      columnOrder: undefined,
      generatedSql: null,
      costScore: null,
      executedQuery: '*',
      isAggregateQuery: false,
      peakRowsScanned: 0,
      cachedAt: Date.now(),
    });
    expect(getSearchResultCache(key)).toBeDefined();

    const { rerenderAs } = setup('u_a');
    rerenderAs('u_b');
    expect(getSearchResultCache(key)).toBeUndefined();
  });

  // NAN-6321: the retro page cache is a module-level Map, not a query.
  it('drops cached retro pages, and a late retro response is not cached for the next user', async () => {
    const retro = (indicator: string) => ({ submode: 'summary', indicator: { value: indicator } }) as never;
    const spy = vi.spyOn(api, 'getRetro').mockResolvedValue(retro('a'));
    const page = { query: 'ioc="x" | retro', axis: 'indicator' as const, offset: 0, limit: 50 };
    const range = { start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:00Z' };
    const calls = () => spy.mock.calls.length;

    setAccessToken('token-a', 900, 'u_a');
    setup('u_a');
    await fetchRetroPage(page, range);
    prefetchRetro(page.query, range, page.axis);
    expect(calls()).toBe(1); // served from the cache

    let finish!: (v: never) => void;
    spy.mockReturnValueOnce(new Promise<never>((r) => { finish = r; }));
    const late = fetchRetroPage({ ...page, query: 'ioc="late" | retro' }, range);
    setAccessToken('token-b', 900, 'u_b');
    finish(retro('late'));
    await late;

    prefetchRetro(page.query, range, page.axis);
    prefetchRetro('ioc="late" | retro', range, page.axis);
    expect(calls()).toBe(4); // both fetched again for the new user
    clearAccessToken();
    clearRetroPageCache();
    spy.mockRestore();
  });
});
