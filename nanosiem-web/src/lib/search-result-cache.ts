// SPDX-License-Identifier: AGPL-3.0-or-later

import type { DisplayType, SearchDataset } from '@/lib/api/types';
import type { TimeRangeValue } from '@/lib/time-range';
import type { SearchTimingBreakdown } from '@/lib/search-timing';
import type { FieldStatsGap } from '@/components/search/field-buckets';

export interface CachedFieldStat {
  name: string;
  count: number;
  top_values: [string, number][];
  cardinality?: number;
}

export interface CachedSearchResult<TResult = unknown> {
  results: TResult[];
  histogramData: Array<{ time: string; count: number }>;
  serverFieldStats: CachedFieldStat[] | null;
  // NAN-1509: null = stats never landed; true/false = reduced-set flag of the
  // cached stats so a restore keeps the "Show all fields" teaser.
  fieldStatsReduced: boolean | null;
  // NAN-5485: how the cached server stats fall short (sampled/partial).
  fieldStatsGap?: FieldStatsGap | null;
  totalCount: number;
  executionTimeMs: number | null;
  timing?: SearchTimingBreakdown | null;
  displayType: DisplayType | undefined;
  columnOrder: string[] | undefined;
  generatedSql: string | null;
  costScore: number | null;
  executedQuery: string;
  isAggregateQuery: boolean;
  peakRowsScanned: number;
  cachedAt: number;
}

export const SEARCH_RESULT_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_CACHE_ENTRIES = 10;

const searchResultCache = new Map<string, CachedSearchResult>();

export interface SearchCacheKeyScope {
  prevalenceMax?: number;
  userId?: string | null;
  enclaveSlug?: string | null;
}

/**
 * Deterministic, collision-free cache key for in-memory back-navigation cache.
 *
 * Folds `mode`, `dataset`, `query`, resolved/preset `timeRange`, `prevalenceMax`,
 * `userId`, and `enclaveSlug` (RC3 P1-1) so rarity changes, user switches, and
 * MSSP enclave pivots can never collide or leak across sessions.
 */
export function buildSearchCacheKey(
  query: string,
  timeRange: TimeRangeValue,
  mode: string,
  dataset: SearchDataset = 'logs',
  scope: SearchCacheKeyScope = {},
): string {
  const timeKey =
    timeRange.type === 'custom' && timeRange.start && timeRange.end
      ? `${timeRange.start.toISOString()}_${timeRange.end.toISOString()}`
      : timeRange.preset ?? '';
  return JSON.stringify([
    mode,
    dataset,
    query,
    timeKey,
    scope.prevalenceMax ?? 100,
    scope.userId ?? '',
    scope.enclaveSlug ?? '',
  ]);
}

/**
 * Store a non-empty search response in the back-navigation cache.
 *
 * Never caches `results.length === 0` (RC3 P1-1) so late-arriving telemetry is
 * never hidden behind a cached empty result set.
 */
export function setSearchResultCache<TResult>(
  key: string,
  entry: CachedSearchResult<TResult>,
  nowMs: number = Date.now(),
): void {
  if (entry.results.length === 0) {
    searchResultCache.delete(key);
    return;
  }
  // Refresh insertion order on update so oldest-entry eviction drops the stalest key.
  searchResultCache.delete(key);
  searchResultCache.set(key, entry);
  if (searchResultCache.size > MAX_CACHE_ENTRIES) {
    for (const [k, v] of searchResultCache) {
      if (nowMs - v.cachedAt >= SEARCH_RESULT_CACHE_TTL_MS) {
        searchResultCache.delete(k);
      }
    }
    while (searchResultCache.size > MAX_CACHE_ENTRIES) {
      const oldestKey = searchResultCache.keys().next().value;
      if (oldestKey === undefined) break;
      searchResultCache.delete(oldestKey);
    }
  }
}

/**
 * Read a live, non-empty cached search result; returns `undefined` on miss,
 * expiration, or empty entry.
 */
export function getSearchResultCache<TResult>(
  key: string,
  nowMs: number = Date.now(),
): CachedSearchResult<TResult> | undefined {
  const cached = searchResultCache.get(key) as CachedSearchResult<TResult> | undefined;
  if (!cached) return undefined;
  if (cached.results.length === 0 || nowMs - cached.cachedAt >= SEARCH_RESULT_CACHE_TTL_MS) {
    searchResultCache.delete(key);
    return undefined;
  }
  return cached;
}

export function deleteSearchResultCache(key: string): void {
  searchResultCache.delete(key);
}

/**
 * Clear all in-memory search results (called by `SessionQueryCacheGuard.purge()`
 * on logout / user switch so the next user never sees the previous user's rows).
 */
export function clearSearchResultCache(): void {
  searchResultCache.clear();
}
