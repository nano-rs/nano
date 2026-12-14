// SPDX-License-Identifier: AGPL-3.0-or-later

// Pure helpers of the /alerts list: URL params → initial filters, the time
// range → the server's `created_after`, the server sort, and bulk chunking.

import type { AlertListSort } from '@/lib/api/types';

export type StatusFilter = 'all' | 'new' | 'acknowledged' | 'closed';
export type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type TimeRangeFilter = '1h' | '24h' | '7d' | '30d' | 'all';

const STATUSES: readonly StatusFilter[] = ['all', 'new', 'acknowledged', 'closed'];
const SEVERITIES: readonly SeverityFilter[] = ['all', 'critical', 'high', 'medium', 'low', 'informational'];
const RANGES: readonly TimeRangeFilter[] = ['1h', '24h', '7d', '30d', 'all'];

/** The most alert ids `POST /api/alerts/bulk` takes in one call. */
export const BULK_MAX_IDS = 100;

const RANGE_MS: Record<Exclude<TimeRangeFilter, 'all'>, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

/** Window length of a range in ms (null for all time). */
export function timeRangeMs(range: TimeRangeFilter): number | null {
  return range === 'all' ? null : RANGE_MS[range];
}

/** RFC 3339 `created_after` for the list request (undefined = all time). */
export function createdAfterFor(range: TimeRangeFilter, now: number = Date.now()): string | undefined {
  const ms = timeRangeMs(range);
  return ms == null ? undefined : new Date(now - ms).toISOString();
}

/**
 * The server-side order. Severity-first only when the analyst sorts by
 * severity (descending = critical first); every other column pages newest
 * first and is re-sorted on the loaded rows.
 */
export function serverSortFor(field: string, dir: 'asc' | 'desc'): AlertListSort {
  return field === 'severity' && dir === 'desc' ? 'severity' : 'newest';
}

export interface AlertsUrlState {
  status: StatusFilter;
  severity: SeverityFilter;
  /** Explicit time range from the URL, if any. */
  range?: TimeRangeFilter;
  /** `?selected=<alert id>`: open that alert. */
  selected?: string;
}

/**
 * Initial filters from the URL (`?status=new&severity=high&range=7d`,
 * `?selected=alert_…`). `status=open` is accepted as `new` (the dashboard's
 * word for it). Unknown values fall back to `all`.
 */
export function parseAlertsSearchParams(params: URLSearchParams): AlertsUrlState {
  const rawStatus = params.get('status')?.toLowerCase();
  const status = rawStatus === 'open' ? 'new' : rawStatus;
  const rawSeverity = params.get('severity')?.toLowerCase();
  const severity = rawSeverity === 'info' ? 'informational' : rawSeverity;
  const range = params.get('range') as TimeRangeFilter | null;
  const selected = params.get('selected')?.trim();
  return {
    status: STATUSES.includes(status as StatusFilter) ? (status as StatusFilter) : 'all',
    severity: SEVERITIES.includes(severity as SeverityFilter) ? (severity as SeverityFilter) : 'all',
    range: range && RANGES.includes(range) ? range : undefined,
    selected: selected || undefined,
  };
}

/** Split ids into bulk-sized chunks. */
export function chunkIds(ids: readonly string[], size: number = BULK_MAX_IDS): string[][] {
  const out: string[][] = [];
  for (let i = 0; i < ids.length; i += size) out.push(ids.slice(i, i + size));
  return out;
}

/** Merge a "Load more" page into the loaded rows, dropping ids already shown
 *  (a new alert arriving between pages shifts the OFFSET window by one). */
export function appendPage<T extends { id: string }>(loaded: readonly T[], page: readonly T[]): T[] {
  const seen = new Set(loaded.map((a) => a.id));
  return [...loaded, ...page.filter((a) => !seen.has(a.id))];
}

/** Whether another page of alerts may exist after receiving `returnedCount` rows.
 *  A server-side response byte budget can truncate a page below `pageSize`, in
 *  which case `X-Nano-Truncated: true` signals more rows remain at `offset + returnedCount`. */
export function hasMoreAlerts(
  returnedCount: number,
  pageSize: number,
  truncatedByBudget: boolean,
): boolean {
  return returnedCount > 0 && (returnedCount === pageSize || truncatedByBudget);
}
