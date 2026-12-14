// SPDX-License-Identifier: AGPL-3.0-or-later


import { describe, expect, it, vi } from 'vitest';
import { DashboardsApi, DASHBOARD_LIST_MAX_PAGES, DASHBOARD_LIST_PAGE_SIZE } from './dashboards';

// Fable rc15 P2-4: the dashboard list is paged server-side; the client must walk
// every page so a tenant with more than one page of dashboards loses none.
const rows = (n: number, from = 0) =>
  Array.from({ length: n }, (_, i) => ({ id: `d${from + i}` }));

describe('DashboardsApi.listDashboards paging', () => {
  it('walks offset until a short page and returns every dashboard', async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce(rows(DASHBOARD_LIST_PAGE_SIZE))
      .mockResolvedValueOnce(rows(7, DASHBOARD_LIST_PAGE_SIZE));
    const api = new DashboardsApi(request as never);
    const all = await api.listDashboards('all');
    expect(all).toHaveLength(DASHBOARD_LIST_PAGE_SIZE + 7);
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls[0][0]).toBe(
      `/api/dashboards?filter=all&limit=${DASHBOARD_LIST_PAGE_SIZE}&offset=0`
    );
    expect(request.mock.calls[1][0]).toBe(
      `/api/dashboards?filter=all&limit=${DASHBOARD_LIST_PAGE_SIZE}&offset=${DASHBOARD_LIST_PAGE_SIZE}`
    );
  });

  it('makes one request for a small list', async () => {
    const request = vi.fn().mockResolvedValueOnce(rows(3));
    const api = new DashboardsApi(request as never);
    expect(await api.listDashboards()).toHaveLength(3);
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0][0]).toContain('filter=my');
  });

  it('stops at the page bound', async () => {
    const request = vi.fn().mockImplementation(async () => rows(DASHBOARD_LIST_PAGE_SIZE));
    const api = new DashboardsApi(request as never);
    const all = await api.listDashboards('all');
    expect(request).toHaveBeenCalledTimes(DASHBOARD_LIST_MAX_PAGES);
    expect(all).toHaveLength(DASHBOARD_LIST_MAX_PAGES * DASHBOARD_LIST_PAGE_SIZE);
  });
});
