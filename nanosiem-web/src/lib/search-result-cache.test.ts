// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSearchCacheKey,
  clearSearchResultCache,
  getSearchResultCache,
  setSearchResultCache,
  type CachedSearchResult,
} from './search-result-cache';
import type { TimeRangeValue } from './time-range';

function makeEntry(results: Array<{ id: string }>, cachedAt = 1000): CachedSearchResult<{ id: string }> {
  return {
    results,
    histogramData: [],
    serverFieldStats: null,
    fieldStatsReduced: null,
    totalCount: results.length,
    executionTimeMs: 10,
    displayType: undefined,
    columnOrder: undefined,
    generatedSql: null,
    costScore: null,
    executedQuery: '*',
    isAggregateQuery: false,
    peakRowsScanned: 0,
    cachedAt,
  };
}

const FIXED_RANGE: TimeRangeValue = {
  type: 'custom',
  start: new Date('2026-12-20T00:00:00.000Z'),
  end: new Date('2026-12-20T01:00:00.000Z'),
};

describe('search-result-cache (RC3 P1-1)', () => {
  afterEach(() => {
    clearSearchResultCache();
  });

  it('never caches empty results (results.length === 0) and evicts any stale entry', () => {
    const key = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', {
      prevalenceMax: 100,
      userId: 'u1',
      enclaveSlug: 'acme',
    });
    setSearchResultCache(key, makeEntry([]), 1000);
    expect(getSearchResultCache(key, 1001)).toBeUndefined();

    // Non-empty entry is cached, then evicted if overwritten by an empty run.
    setSearchResultCache(key, makeEntry([{ id: 'e1' }]), 1000);
    expect(getSearchResultCache(key, 1001)?.results).toHaveLength(1);

    setSearchResultCache(key, makeEntry([]), 2000);
    expect(getSearchResultCache(key, 2001)).toBeUndefined();
  });

  it('folds prevalenceMax, userId, and enclaveSlug into the cache key', () => {
    const base = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', {
      prevalenceMax: 100,
      userId: 'user-a',
      enclaveSlug: 'tenant-1',
    });
    const diffPrevalence = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', {
      prevalenceMax: 10,
      userId: 'user-a',
      enclaveSlug: 'tenant-1',
    });
    const diffUser = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', {
      prevalenceMax: 100,
      userId: 'user-b',
      enclaveSlug: 'tenant-1',
    });
    const diffEnclave = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', {
      prevalenceMax: 100,
      userId: 'user-a',
      enclaveSlug: 'tenant-2',
    });

    expect(new Set([base, diffPrevalence, diffUser, diffEnclave]).size).toBe(4);
  });

  it('clearSearchResultCache wipes all cached entries', () => {
    const key = buildSearchCacheKey('*', FIXED_RANGE, 'piped', 'logs', { userId: 'user-a' });
    setSearchResultCache(key, makeEntry([{ id: 'e1' }]), 1000);
    expect(getSearchResultCache(key, 1001)).toBeDefined();
    clearSearchResultCache();
    expect(getSearchResultCache(key, 1001)).toBeUndefined();
  });

  it('strictly caps fresh entries at 10 by evicting the oldest entries', () => {
    const keys: string[] = [];
    for (let i = 0; i < 12; i++) {
      const k = buildSearchCacheKey(`q=${i}`, FIXED_RANGE, 'piped', 'logs', { userId: 'u1' });
      keys.push(k);
      setSearchResultCache(k, makeEntry([{ id: `e-${i}` }], 1000 + i), 1000 + i);
    }
    expect(getSearchResultCache(keys[0], 1100)).toBeUndefined();
    expect(getSearchResultCache(keys[1], 1100)).toBeUndefined();
    for (let i = 2; i < 12; i++) {
      expect(getSearchResultCache<{ id: string }>(keys[i], 1100)?.results[0].id).toBe(`e-${i}`);
    }
  });
});
