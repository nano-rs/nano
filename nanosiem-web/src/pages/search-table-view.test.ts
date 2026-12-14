// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_TABLE_PAGE_SIZE,
  acceptFetchedPage,
  planTablePage,
  resolveTableView,
  type TableView,
} from './search-table-view';

const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ i }));

describe('resolveTableView', () => {
  it('describes only the rows it was committed with', () => {
    const page2 = rows(50);
    const view: TableView<{ i: number }> = { results: page2, offset: 50, page: 1, pageSize: 50 };
    expect(resolveTableView(view, page2)).toEqual({ offset: 50, page: 1, pageSize: 50 });
  });

  it('resets page, size and offset together when the rows are swapped (fresh search, cache restore, stream)', () => {
    const view: TableView<{ i: number }> = { results: rows(10), offset: 100, page: 2, pageSize: 100 };
    expect(resolveTableView(view, rows(10))).toEqual({ offset: 0, page: 0, pageSize: DEFAULT_TABLE_PAGE_SIZE });
    expect(resolveTableView(null, rows(10))).toEqual({ offset: 0, page: 0, pageSize: DEFAULT_TABLE_PAGE_SIZE });
  });
});

describe('planTablePage', () => {
  const serverPage2 = { offset: 50, page: 1, pageSize: 50 };

  it('page size 50 -> 100 on page 2 refetches page 1 and commits the size with those rows', () => {
    expect(
      planTablePage({ newPage: 0, overrideSize: 100, current: serverPage2, loadedCount: 50, totalCount: 500, serverPaged: true }),
    ).toEqual({ kind: 'fetch', page: 0, offset: 0, limit: 100, pageSize: 100 });
  });

  it('page size 50 -> 10 on page 2 refetches rows 1-10', () => {
    expect(
      planTablePage({ newPage: 0, overrideSize: 10, current: serverPage2, loadedCount: 50, totalCount: 500, serverPaged: true }),
    ).toEqual({ kind: 'fetch', page: 0, offset: 0, limit: 10, pageSize: 10 });
  });

  it('next page at the current size fetches the right offset', () => {
    expect(
      planTablePage({ newPage: 2, current: serverPage2, loadedCount: 50, totalCount: 500, serverPaged: true }),
    ).toEqual({ kind: 'fetch', page: 2, offset: 100, limit: 50, pageSize: 50 });
  });

  it('pages and resizes in the browser when every row is loaded', () => {
    const all = { offset: 0, page: 0, pageSize: 50 };
    expect(planTablePage({ newPage: 1, current: all, loadedCount: 120, totalCount: 120, serverPaged: true })).toEqual({
      kind: 'client',
      page: 1,
      pageSize: 50,
    });
    expect(
      planTablePage({ newPage: 0, overrideSize: 10, current: all, loadedCount: 120, totalCount: 120, serverPaged: true }),
    ).toEqual({ kind: 'client', page: 0, pageSize: 10 });
  });

  it('never treats a server page as "all loaded"', () => {
    const plan = planTablePage({ newPage: 0, current: { offset: 450, page: 9, pageSize: 50 }, loadedCount: 50, totalCount: 50, serverPaged: true });
    expect(plan.kind).toBe('fetch');
  });

  it('Load all fetches every row but keeps paging at the current size', () => {
    expect(
      planTablePage({ newPage: 0, overrideSize: 120, loadAll: true, current: { offset: 0, page: 0, pageSize: 50 }, loadedCount: 50, totalCount: 120, serverPaged: true }),
    ).toEqual({ kind: 'fetch', page: 0, offset: 0, limit: 120, pageSize: 50 });
  });
});

describe('acceptFetchedPage', () => {
  it('keeps the current page when >> comes back empty, and lowers the total', () => {
    expect(acceptFetchedPage(450, 0, 500)).toEqual({ kind: 'empty-keep', clampedTotal: 450 });
  });
  it('shows a non-empty page, and an empty first page', () => {
    expect(acceptFetchedPage(450, 12, 500)).toEqual({ kind: 'show' });
    expect(acceptFetchedPage(0, 0, 0)).toEqual({ kind: 'show' });
  });
});
