// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Paging state of the Search results table (| table, | stats, SQL, background
// jobs). Page, page size and the global offset of the loaded rows are ONE
// record keyed on the identity of the `searchResults` array they describe.
// Anything that replaces the rows (fresh search, cache restore, stream batch,
// URL change, async job) therefore resets all three together: a stale page 3
// can never be shown against rows that start at 0, and the page size always
// matches the limit page 1 was fetched with (so `>` never skips rows).

export const DEFAULT_TABLE_PAGE_SIZE = 50;

export interface TableView<T = unknown> {
  /** The exact `searchResults` array this view describes. */
  results: readonly T[];
  /** Global 0-based offset of results[0]. */
  offset: number;
  /** 0-based page shown. */
  page: number;
  pageSize: number;
}

export interface ResolvedTableView {
  offset: number;
  page: number;
  pageSize: number;
}

/** The view for `results`, or the defaults when it describes other rows. */
export function resolveTableView<T>(view: TableView<T> | null, results: readonly T[]): ResolvedTableView {
  if (view && view.results === results) {
    return { offset: view.offset, page: view.page, pageSize: view.pageSize };
  }
  return { offset: 0, page: 0, pageSize: DEFAULT_TABLE_PAGE_SIZE };
}

export type TablePagePlan =
  /** Every needed row is loaded: just move the window (and maybe resize). */
  | { kind: 'client'; page: number; pageSize: number }
  /** Fetch `limit` rows at `offset`; commit `pageSize` only with those rows. */
  | { kind: 'fetch'; page: number; offset: number; limit: number; pageSize: number };

export interface PlanTablePageInput {
  newPage: number;
  /** A new page size (size selector), or the row count for "Load all". */
  overrideSize?: number;
  /** "Load all N rows": fetch N at offset 0 but keep paging at the current size. */
  loadAll?: boolean;
  current: ResolvedTableView;
  loadedCount: number;
  totalCount: number;
  /** Table-like display: pages come from the server when not all loaded. */
  serverPaged: boolean;
}

export function planTablePage(input: PlanTablePageInput): TablePagePlan {
  const { newPage, overrideSize, loadAll, current, loadedCount, totalCount, serverPaged } = input;
  const nextSize = !loadAll && overrideSize !== undefined ? overrideSize : current.pageSize;
  if (!serverPaged) return { kind: 'client', page: newPage, pageSize: nextSize };
  // All rows are loaded from offset 0 (aggregations stream every group):
  // page in the browser, including a page-size change. Load all always fetches.
  const allLoaded = current.offset === 0 && totalCount > 0 && loadedCount >= totalCount;
  if (allLoaded && !loadAll) return { kind: 'client', page: newPage, pageSize: nextSize };
  const limit = overrideSize ?? current.pageSize;
  return { kind: 'fetch', page: newPage, offset: newPage * limit, limit, pageSize: nextSize };
}

/**
 * What to do with a fetched page. An empty page past offset 0 (e.g. `>>` on an
 * over-estimated total) must not blank the table and its pager: keep the rows
 * on screen and lower the total so the pager stops offering that page.
 */
export function acceptFetchedPage(offset: number, rowCount: number, totalCount: number):
  | { kind: 'show' }
  | { kind: 'empty-keep'; clampedTotal: number } {
  if (offset > 0 && rowCount === 0) return { kind: 'empty-keep', clampedTotal: Math.min(totalCount, offset) };
  return { kind: 'show' };
}
